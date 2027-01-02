package peer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

type handler struct {
	replica  *generation.Replica
	journal  *Journal
	policy   Policy
	limits   Limits
	slots    chan struct{}
	selfCert *x509.Certificate
}

// NewServer does not listen or change host networking. The caller explicitly
// provides an admitted replica/journal and TLS credentials before serving.
func NewServer(replica *generation.Replica, journal *Journal, policy Policy, cert tls.Certificate, roots *x509.CertPool, limits Limits) (*http.Server, error) {
	if replica == nil || journal == nil || !limits.valid() {
		return nil, ErrDenied
	}
	if e := policy.validate(replica.Trust()); e != nil {
		return nil, e
	}
	if journal.identity.Self != policy.Self || journal.identity.Domain != policy.Domain || journal.identity.Repository != policy.Repository || journal.identity.Epoch != policy.Epoch {
		return nil, ErrDenied
	}
	config, e := serverTLS(cert, roots, policy.Self)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return nil, ErrDenied
	}
	h := &handler{replica, journal, clonePolicy(policy), limits, make(chan struct{}, limits.Concurrency), leaf}
	return &http.Server{Handler: h, TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: limits.Timeout, WriteTimeout: limits.Timeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}

func (h *handler) bind(op, peer, id, kind string) Binding {
	return Binding{Operation: op, Kind: kind, Domain: h.policy.Domain, Repository: h.policy.Repository, Epoch: h.policy.Epoch, Generation: id, Peer: peer, Executor: h.policy.Self, Expected: id}
}
func leasePin(b Binding) string {
	return generation.Hash([]byte(Format + "/lease/" + b.Executor + "/" + b.Peer + "/" + b.Operation + "/" + b.Generation))
}

func (h *handler) serveLease(ctx context.Context, w http.ResponseWriter, r *http.Request, binding Binding) {
	if _, err := body(ctx, w, r, 0, nil); err != nil {
		fail(w, err)
		return
	}
	// Serialize the two durable writes and the reply across handlers sharing
	// this journal. Use at most 16 lock files, even for unknown operations.
	// Catalog and object reads never wait on these locks.
	unlock, err := lockFile(ctx, h.journal.root, ".lease-"+jobKey(binding)[:1])
	if err != nil {
		fail(w, err)
		return
	}
	defer unlock()
	id := binding.Generation
	if r.Method == http.MethodPost {
		if _, err = h.journal.begin(ctx, binding, true); err != nil {
			fail(w, err)
			return
		}
		if err = h.replica.Pin(ctx, leasePin(binding), id, "generation"); err != nil {
			fail(w, err)
			return
		}
		if err = h.journal.Update(ctx, binding, "TRANSFERRING", nil, Counters{}); err != nil {
			fail(w, err)
			return
		}
		respond(w, map[string]string{"generation": id, "state": "PINNED"})
		return
	}
	job, err := h.journal.Read(ctx, binding)
	if err != nil {
		fail(w, err)
		return
	}
	if job.Phase != "PENDING" && job.Phase != "TRANSFERRING" && job.Phase != "RELEASED" {
		fail(w, ErrDenied)
		return
	}
	// An interrupted POST can leave a durable pin in PENDING, or in
	// RELEASED when resuming an incomplete request from a legacy server.
	if err = h.replica.ReleaseGenerationPin(ctx, id, leasePin(binding)); err != nil {
		fail(w, err)
		return
	}
	if job.Phase != "RELEASED" {
		if err = h.journal.Update(ctx, binding, "RELEASED", nil, Counters{}); err != nil {
			fail(w, err)
			return
		}
	}
	respond(w, map[string]string{"generation": id, "state": "RELEASED"})
}

func body(ctx context.Context, w http.ResponseWriter, r *http.Request, max int, budget *storage.HTTPBodyBudget) ([]byte, error) {
	if r.ContentLength > int64(max) || r.Header.Get("Content-Encoding") != "" {
		return nil, ErrProtocol
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(max))
	b, e := io.ReadAll(budget.PaceResponse(ctx, r.Body))
	if e != nil {
		if ctxErr := ctx.Err(); budget != nil && ctxErr != nil {
			return nil, ctxErr
		}
		return nil, ErrProtocol
	}
	return b, nil
}
func respond(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

const catalogStatusHeader = "Outpost-Catalog-Status"
const catalogUpgradeRequired = "UPGRADE_REQUIRED"

// WriteCatalogUpgrade reports an authenticated but unsupported catalog
// envelope without reflecting any identifiers, fields or payload bytes.
func WriteCatalogUpgrade(w http.ResponseWriter) {
	w.Header().Set(catalogStatusHeader, catalogUpgradeRequired)
	http.Error(w, http.StatusText(http.StatusUnprocessableEntity), http.StatusUnprocessableEntity)
}

// HasCatalogUpgrade checks the exact marker on a catalog HTTP 422 response.
func HasCatalogUpgrade(header http.Header) bool {
	values := header.Values(catalogStatusHeader)
	return len(values) == 1 && values[0] == catalogUpgradeRequired
}

func failCatalog(w http.ResponseWriter, err error) {
	if errors.Is(err, generation.ErrUpgradeRequired) {
		WriteCatalogUpgrade(w)
		return
	}
	fail(w, err)
}

func fail(w http.ResponseWriter, e error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(e, ErrDenied):
		status = http.StatusForbidden
	case errors.Is(e, ErrCapacity), errors.Is(e, syscall.ENOSPC), errors.Is(e, syscall.EDQUOT):
		status = http.StatusInsufficientStorage
	case IsConflict(e), errors.Is(e, generation.ErrProtected):
		status = http.StatusConflict
	case errors.Is(e, generation.ErrIncomplete):
		status = http.StatusPreconditionFailed
	case errors.Is(e, ErrUnavailable), errors.Is(e, context.DeadlineExceeded), errors.Is(e, context.Canceled):
		status = http.StatusServiceUnavailable
	}
	http.Error(w, http.StatusText(status), status)
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.TLS.Version < tls.VersionTLS13 {
		fail(w, ErrDenied)
		return
	}
	if !certCurrent(h.selfCert, time.Now()) || !certCurrent(r.TLS.PeerCertificates[0], time.Now()) {
		fail(w, ErrDenied)
		return
	}
	peer := Identity(r.TLS.PeerCertificates[0])
	mode := r.Header.Get("Outpost-Mode")
	op := r.Header.Get("Outpost-Operation")
	if !validID(op) || (mode != "push" && mode != "pull") {
		fail(w, ErrDenied)
		return
	}
	push := mode == "push"
	repair := r.Header.Get("Outpost-Repair")
	if repair != "" && (!validID(repair) || !h.policy.Peers[peer].Repair) {
		fail(w, ErrDenied)
		return
	}
	window := r.Header.Get(windowHeader)
	if window != "" && window != "1" {
		fail(w, ErrProtocol)
		return
	}
	if e := h.policy.grant(peer, push, time.Now()); e != nil {
		fail(w, e)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Path != r.URL.EscapedPath() {
		fail(w, ErrProtocol)
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if (len(parts) != 6 && len(parts) != 7) || parts[1] != "v1" || parts[2] != h.policy.Domain || parts[3] != "generations" || !validID(parts[4]) {
		fail(w, ErrDenied)
		return
	}
	id, resource := parts[4], parts[5]
	history := r.Header.Get("Outpost-History")
	if history != "" && (history != "1" || !push || r.Method != http.MethodPut || resource != "catalog" || !h.policy.Peers[peer].History) {
		fail(w, ErrDenied)
		return
	}
	if (resource == "objects" && len(parts) != 7) || (resource != "objects" && len(parts) != 6) {
		fail(w, ErrProtocol)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	deadline := time.Now().Add(h.limits.Timeout)
	for _, expiry := range []time.Time{time.Unix(h.policy.Peers[peer].ExpiresUnix, 0), h.selfCert.NotAfter, r.TLS.PeerCertificates[0].NotAfter} {
		if expiry.Before(deadline) {
			deadline = expiry
		}
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if repair != "" && push {
		if e := h.replica.CheckRepair(ctx, id, repair); e != nil {
			fail(w, e)
			return
		}
	}
	kind := "serve"
	if push {
		kind = "receive"
	}
	binding := h.bind(op, peer, id, kind)
	binding.Repair = repair
	if push && r.Method == http.MethodPut && resource == "catalog" {
		raw, e := body(ctx, w, r, generation.MaxCatalog, h.limits.Bodies.Receive)
		if e != nil {
			fail(w, e)
			return
		}
		if generation.Hash(raw) != id {
			fail(w, ErrProtocol)
			return
		}
		var refs []generation.Object
		if h.limits.CheckPublication != nil {
			refs, e = generation.Dependencies(raw, h.replica.Trust())
		} else {
			_, e = generation.VerifyCatalog(raw, h.replica.Trust())
		}
		if e != nil {
			failCatalog(w, e)
			return
		}
		if e = h.policy.grant(peer, true, time.Now()); e != nil {
			fail(w, e)
			return
		}
		if _, e = h.journal.begin(ctx, binding, true); e != nil {
			// A refused operation must not admit a generation or replace the
			// journal binding. An authenticated fork still fences the replica.
			if observed := h.replica.ObserveCatalog(ctx, raw); observed != nil {
				e = observed
			} else if repair == "" && h.limits.CheckPublication != nil {
				failCatalogCapacity(w, h.limits.admitPublication(ctx, h.replica, id, raw, refs, e))
				return
			}
			fail(w, e)
			return
		}
		if repair != "" {
			if e = h.replica.RepairCatalogFor(ctx, id, repair, raw); e == nil {
				e = h.limits.admitRepairPublication(ctx, h.replica, id, repair, raw, refs)
			}
			if e != nil {
				fail(w, e)
				return
			}
		} else {
			_, e = h.replica.Begin(ctx, raw)
			if errors.Is(e, generation.ErrRollback) && history == "1" {
				_, e = h.replica.BeginHistorical(ctx, raw)
			}
			if e = h.limits.admitPublication(ctx, h.replica, id, raw, refs, e); e != nil {
				failCatalogCapacity(w, e)
				return
			}
		}
		if e = h.journal.Update(ctx, binding, "TRANSFERRING", nil, Counters{}); e != nil {
			fail(w, e)
			return
		}
		respond(w, map[string]string{"generation": id, "state": "RECEIVING"})
		return
	}
	if !push && resource == "lease" && (r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		h.serveLease(ctx, w, r, binding)
		return
	}
	job, e := h.journal.Read(ctx, binding)
	if e != nil {
		fail(w, e)
		return
	}
	// A refused catalog leaves a durable binding, not permission to
	// upload objects. Retry the same catalog to obtain a fresh observation.
	if push && h.limits.CheckPublication != nil && job.Phase == "PENDING" {
		fail(w, ErrDenied)
		return
	}
	if !push && job.Phase != "TRANSFERRING" {
		fail(w, ErrDenied)
		return
	}
	if r.Method == http.MethodGet {
		// Push receipts are audited by GET, which needs explicit read authority.
		if e = h.policy.grant(peer, false, time.Now()); e != nil {
			fail(w, e)
			return
		}
		raw, e := h.replica.Catalog(ctx, id)
		if e != nil {
			if resource == "catalog" {
				failCatalog(w, e)
			} else {
				fail(w, e)
			}
			return
		}
		if resource == "catalog" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			_ = h.limits.Bodies.Send.WriteBody(ctx, w, raw)
			return
		}
		if resource == "objects" && validID(parts[6]) {
			refs, e := generation.Dependencies(raw, h.replica.Trust())
			if e != nil {
				fail(w, e)
				return
			}
			for _, ref := range refs {
				if ref.ID == parts[6] {
					b, e := h.replica.ReadObject(ctx, id, ref)
					if e != nil {
						fail(w, e)
						return
					}
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", strconv.Itoa(len(b)))
					w.Header().Set("ETag", `"`+ref.ID+`"`)
					_ = h.limits.Bodies.Send.WriteBody(ctx, w, b)
					return
				}
			}
		}
		fail(w, ErrDenied)
		return
	}
	if !push {
		fail(w, ErrDenied)
		return
	}
	if resource == "objects" && r.Method == http.MethodPut && validID(parts[6]) {
		b, e := body(ctx, w, r, generation.MaxObject, h.limits.Bodies.Receive)
		if e != nil {
			fail(w, e)
			return
		}
		if e = h.policy.grant(peer, true, time.Now()); e != nil {
			fail(w, e)
			return
		}
		var alreadyPresent bool
		if repair != "" {
			e = h.replica.RepairPutFor(ctx, id, parts[6], repair, b)
		} else {
			alreadyPresent, e = h.replica.PutWithPresence(ctx, id, parts[6], b)
		}
		if e != nil {
			fail(w, e)
			return
		}
		if repair == "" {
			w.Header().Set(objectAlreadyPresentHeader, strconv.FormatBool(alreadyPresent))
		}
		respond(w, map[string]string{"object": parts[6], "state": "HASH_VERIFIED_DURABLE"})
		return
	}
	if r.Method != http.MethodPost {
		fail(w, ErrProtocol)
		return
	}
	if _, e = body(ctx, w, r, 0, nil); e != nil {
		fail(w, e)
		return
	}
	switch resource {
	case "missing":
		var refs []generation.Object
		var e error
		if repair != "" {
			refs, e = h.replica.RepairMissing(ctx, id)
		} else if window == "1" {
			refs, e = h.replica.MissingMetadata(ctx, id)
		} else {
			refs, e = h.replica.Missing(ctx, id)
		}
		if e != nil {
			fail(w, e)
			return
		}
		respond(w, refs)
	case "complete":
		if e = h.policy.grant(peer, true, time.Now()); e != nil {
			fail(w, e)
			return
		}
		ctx = generation.WithPublication(ctx, generation.PublicationIntent{Actor: peer, Peer: peer, Target: h.policy.Self, Operation: op, Reason: "PEER_PUSH"})
		receipt := Receipt{Format, h.policy.Self, id, id, op, "target-full-read", time.Now().Unix()}
		if window == "1" {
			var result generation.BatchResult
			var e error
			if repair != "" {
				result, e = h.replica.RepairWindowFor(ctx, id, verificationWindow(binding), repair, windowObjects, windowBytes, nil)
			} else {
				result, e = h.replica.VerifyWindow(ctx, id, verificationWindow(binding), windowObjects, windowBytes)
			}
			if e != nil {
				fail(w, e)
				return
			}
			if !result.Complete {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(windowProgress{windowProgressFormat, op, id, result.VerifiedObjects, result.TotalObjects})
				return
			}
			receipt.Format = WindowReceiptFormat
			receipt.Verification = "target-window-read"
			receipt.ObservedUnix = result.VerifiedAt
		} else {
			if e = h.replica.Complete(ctx, id); e != nil {
				fail(w, e)
				return
			}
			receipt.ObservedUnix = time.Now().Unix()
		}
		if e = h.journal.Update(ctx, binding, "COMPLETE", &receipt, Counters{}); e != nil {
			fail(w, e)
			return
		}
		respond(w, receipt)
	default:
		fail(w, ErrProtocol)
	}
}
