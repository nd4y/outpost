package ingress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/volume"
)

var ErrUnavailable = errors.New("source ingress unavailable or retry required")
var ErrProtocol = errors.New("invalid source ingress response")

type finishReply struct {
	Progress generation.BatchResult `json:"progress"`
	Receipt  *Receipt               `json:"receipt,omitempty"`
}

func route(i Intent) string {
	return "/v1/tenants/" + i.Tenant + "/domains/" + i.Domain + "/captures/" + i.Operation
}
func limitsOK(l peer.Limits) bool {
	return l.Concurrency >= 1 && l.Concurrency <= 4 && l.Timeout >= 100*time.Millisecond && l.Timeout <= 5*time.Minute && l.Attempts >= 1 && l.Attempts <= 3
}
func statusError(e error) int {
	switch {
	case errors.Is(e, ErrDenied):
		return http.StatusForbidden
	case errors.Is(e, diskbudget.ErrBusy):
		return http.StatusServiceUnavailable
	case errors.Is(e, volume.ErrUnavailable), errors.Is(e, ErrUnavailable):
		// Losing a mount marker can wrap ENOENT. It says nothing about
		// whether the requested object exists on the bound volume.
		return http.StatusServiceUnavailable
	case errors.Is(e, generation.ErrUpgradeRequired):
		return http.StatusUnprocessableEntity
	case errors.Is(e, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(e, ErrConflict), errors.Is(e, generation.ErrConflict), errors.Is(e, generation.ErrRollback):
		return http.StatusConflict
	case errors.Is(e, statefile.ErrCapacity):
		return http.StatusInsufficientStorage
	case errors.Is(e, ErrIncomplete), errors.Is(e, generation.ErrIncomplete):
		return http.StatusPreconditionFailed
	case errors.Is(e, context.Canceled), errors.Is(e, context.DeadlineExceeded):
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadRequest
	}
}
func fail(w http.ResponseWriter, e error) {
	status := statusError(e)
	if status == http.StatusServiceUnavailable && errors.Is(e, diskbudget.ErrBusy) {
		w.Header().Set("Retry-After", "1")
	}
	if status == http.StatusUnprocessableEntity {
		peer.WriteCatalogUpgrade(w)
		return
	}
	var detail *diskbudget.PeakError
	if status == http.StatusInsufficientStorage && errors.As(e, &detail) {
		jsonReply(w, status, detail)
		return
	}
	http.Error(w, http.StatusText(status), status)
}
func readBody(w http.ResponseWriter, r *http.Request, max int) ([]byte, error) {
	return readPacedBody(r.Context(), w, r, max, nil, nil)
}

// Only authenticated capture routes pass their admitted session. Check the
// slot without holding its lock while waiting for bandwidth or network I/O.
// The operation still checks its full authority again before committing.
func (s *Session) activeCapture() bool {
	// A busy session retains ordinary pacing. A long-running commit
	// must not block cancellation of the incoming read.
	if !s.mu.TryLock() {
		return false
	}
	defer s.mu.Unlock()
	now := time.Now().Unix()
	return !s.inspection && !s.poisoned && !s.state.slotClosed() && !s.state.Complete && !s.state.Acknowledged &&
		now >= s.state.LastObserved && now >= s.intent.NotBefore && now < s.intent.ExpiresUnix
}

func readPacedBody(ctx context.Context, w http.ResponseWriter, r *http.Request, max int, budget *storage.HTTPBodyBudget, admitted *Session) ([]byte, error) {
	if r.ContentLength > int64(max) || r.Header.Get("Content-Encoding") != "" {
		return nil, ErrProtocol
	}
	pace := budget.PaceResponse
	if budget != nil && admitted != nil && admitted.activeCapture() {
		pace = budget.PaceIngressResponse
	}
	b, e := io.ReadAll(pace(ctx, http.MaxBytesReader(w, r.Body, int64(max))))
	if e != nil {
		if ctxErr := ctx.Err(); budget != nil && ctxErr != nil {
			return nil, ctxErr
		}
		return nil, ErrProtocol
	}
	return b, nil
}
func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// NewServer serves one admitted session. It never listens itself or grants a
// new session; a worker registry must admit and route dynamic capture intents.
func NewServer(s *Session, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits) (*http.Server, error) {
	// Return useful durable progress within the same bounded request window
	// used to upload one object. A large batch can time out on synchronous
	// storage before its verification checkpoint is saved, even though some
	// payload has already been written. The client continues through HTTP 202.
	return newServer(s, cert, roots, limits, 256, generation.MaxObject)
}

func newServer(s *Session, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits, batchObjects int, batchBytes int64) (*http.Server, error) {
	if s == nil || !limitsOK(limits) {
		return nil, ErrDenied
	}
	config, e := peer.AuthenticatedServerTLS(cert, roots, s.intent.Ingress)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return nil, e
	}
	slots := make(chan struct{}, limits.Concurrency)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		now := time.Now()
		if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || peer.Identity(r.TLS.PeerCertificates[0]) != s.intent.Source || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			fail(w, ErrDenied)
			return
		}
		remote := r.TLS.PeerCertificates[0]
		if now.Before(remote.NotBefore) || !now.Before(remote.NotAfter) || r.Header.Get("Outpost-Authority") != s.intent.Authority {
			fail(w, ErrDenied)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Path != r.URL.EscapedPath() {
			fail(w, ErrDenied)
			return
		}
		prefix := route(s.intent) + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			fail(w, ErrDenied)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, prefix)
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		deadline := now.Add(limits.Timeout)
		expiries := []time.Time{leaf.NotAfter, remote.NotAfter}
		if resource != "ack" || r.Method != http.MethodPut {
			expiries = append(expiries, time.Unix(s.intent.ExpiresUnix, 0))
		}
		for _, expiry := range expiries {
			if expiry.Before(deadline) {
				deadline = expiry
			}
		}
		ctx, cancel, e := requestLifetime(w, r.Context(), deadline)
		if e != nil {
			fail(w, ErrUnavailable)
			return
		}
		defer cancel()
		if resource == "ack" && r.Method == http.MethodPut {
			raw, e := readBody(w, r, MaxReceiptDocument)
			var receipt Receipt
			if e != nil || decodeReply(raw, &receipt) != nil {
				fail(w, ErrProtocol)
				return
			}
			result, e := s.Acknowledge(ctx, receipt, batchObjects)
			if e != nil {
				fail(w, e)
				return
			}
			jsonReply(w, http.StatusOK, result)
			return
		}
		if resource == "catalog" && r.Method == http.MethodPut {
			raw, e := readPacedBody(ctx, w, r, generation.MaxCatalog, limits.Bodies.Receive, s)
			if e != nil {
				fail(w, e)
				return
			}
			if values := r.Header.Values(catalogResumeHeader); len(values) != 0 {
				if len(values) != 1 || len(raw) != 0 {
					fail(w, ErrProtocol)
					return
				}
				raw, e = s.resumeCatalog(ctx, values[0])
				if e != nil {
					fail(w, e)
					return
				}
			}
			allowParentReads := batchBytes == generation.MaxObject && (batchObjects == 1 || batchObjects == 256)
			progress, receipt, e := s.finishBatch(ctx, raw, batchObjects, batchBytes, allowParentReads, false)
			if e != nil {
				fail(w, e)
				return
			}
			reply := finishReply{Progress: progress}
			status := http.StatusAccepted
			if progress.Complete {
				reply.Receipt = &receipt
				status = http.StatusOK
			} else {
				w.Header().Set(catalogResumeHeader, storage.Hash(raw))
			}
			jsonReply(w, status, reply)
			return
		}
		if resource == "catalog" && r.Method == http.MethodGet {
			s.mu.Lock()
			defer s.mu.Unlock()
			if e := s.guard(ctx); e != nil {
				fail(w, e)
				return
			}
			if !s.state.Complete || s.state.Acknowledged {
				fail(w, ErrIncomplete)
				return
			}
			raw, e := s.replica.Catalog(ctx, storage.Hash(s.state.Catalog))
			if e != nil {
				fail(w, e)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = limits.Bodies.Send.WriteIngressBody(ctx, w, raw)
			return
		}
		if !strings.HasPrefix(resource, "objects/") {
			fail(w, ErrDenied)
			return
		}
		id := strings.TrimPrefix(resource, "objects/")
		length := r.Header.Get("Outpost-Bytes")
		size, e := strconv.Atoi(length)
		ref := filekit.Object{ID: id, Bytes: size}
		if e != nil || strconv.Itoa(size) != length || !validObject(ref) {
			fail(w, ErrDenied)
			return
		}
		switch r.Method {
		case http.MethodPut:
			b, e := readPacedBody(ctx, w, r, generation.MaxObject, limits.Bodies.Receive, s)
			if e != nil {
				fail(w, e)
				return
			}
			created, e := s.Write(ctx, ref, b)
			if e != nil {
				fail(w, e)
				return
			}
			jsonReply(w, http.StatusOK, struct {
				Created bool `json:"created"`
			}{created})
			if s.observeObjectBody != nil {
				s.observeObjectBody(len(b), !created)
			}
		case http.MethodGet:
			b, e := s.Read(ctx, ref)
			if e != nil {
				fail(w, e)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			_ = limits.Bodies.Send.WriteIngressBody(ctx, w, b)
		case http.MethodHead:
			if e := s.Check(ctx, ref); e != nil {
				fail(w, e)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(ref.Bytes))
			w.WriteHeader(http.StatusOK)
		default:
			fail(w, ErrDenied)
		}
	})
	return &http.Server{Handler: handler, TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: limits.Timeout, WriteTimeout: limits.Timeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}

type catalogContinuation struct {
	id      string
	objects int
}

type Client struct {
	http                         *http.Client
	endpoint                     *url.URL
	intent                       Intent
	cert                         *x509.Certificate
	authority, intentRaw         []byte
	owner                        ed25519.PublicKey
	cleanup                      bool
	stagingReader                bool
	peerPublicationDeadline      time.Time
	peerPublicationGrant         []byte
	inspection                   bool
	settlement                   []byte
	bodyBudgets                  peer.BodyBudgets
	catalogResume                atomic.Pointer[catalogContinuation]
	UploadedBytes, ReadbackBytes atomic.Int64
	// ObserveObjectWrite is set before use and must return without waiting.
	ObserveObjectWrite func(ObjectWriteObservation)
}
type countedBody struct {
	r     *bytes.Reader
	count *atomic.Int64
}

func (r countedBody) Read(b []byte) (int, error) {
	n, e := r.r.Read(b)
	r.count.Add(int64(n))
	return n, e
}
func (c *Client) peerCurrent(s *tls.ConnectionState) bool {
	if s == nil || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
		return false
	}
	leaf := s.PeerCertificates[0]
	now := time.Now()
	return peer.Identity(leaf) == c.intent.Ingress && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}
func NewClient(endpoint string, authority, intent []byte, owner ed25519.PublicKey, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits) (*Client, error) {
	return newClient(endpoint, authority, intent, owner, cert, roots, limits, false)
}

// NewCleanupClient admits acknowledgement and signed slot reclamation. It
// cannot begin, read, upload or publish an operation, including before expiry.
func NewCleanupClient(endpoint string, authority, intent []byte, owner ed25519.PublicKey, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits) (*Client, error) {
	return newClient(endpoint, authority, intent, owner, cert, roots, limits, true)
}
func newClient(endpoint string, authority, intent []byte, owner ed25519.PublicKey, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits, cleanup bool) (*Client, error) {
	if !limitsOK(limits) {
		return nil, ErrDenied
	}
	i, _, e := VerifyIntent(intent, authority, owner, time.Now())
	if cleanup {
		e = canonicalIntent(intent, authority, owner, &i)
	}
	if e != nil {
		return nil, e
	}
	return clientWithIdentity(endpoint, i.Source, i, authority, intent, owner, cert, roots, limits, cleanup)
}

func clientWithIdentity(endpoint, self string, i Intent, authority, intent []byte, owner ed25519.PublicKey, cert tls.Certificate, roots *x509.CertPool, limits peer.Limits, cleanup bool) (*Client, error) {
	h, u, e := peer.AuthenticatedHTTP(endpoint, cert, roots, self, i.Ingress, limits)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		h.CloseIdleConnections()
		return nil, e
	}
	return &Client{http: h, endpoint: u, intent: i, cert: leaf, authority: bytes.Clone(authority), intentRaw: bytes.Clone(intent), owner: bytes.Clone(owner), cleanup: cleanup, bodyBudgets: limits.Bodies}, nil
}
func (c *Client) IntentID() string { return storage.Hash(c.intentRaw) }

func (c *Client) ValidReceipt(r Receipt) bool {
	return r.VerifiedAt <= time.Now().Unix() && VerifyReceipt(r, c.intent, c.authority, c.intentRaw, c.owner)
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// SetPayloadBudget attaches the process's common data-body budget. Set it
// before using the client concurrently. Nil preserves the unpaced behavior.
func (c *Client) SetPayloadBudget(budget *storage.HTTPBodyBudget) {
	c.bodyBudgets = peer.BodyBudgets{Receive: budget, Send: budget}
}
func (c *Client) request(ctx context.Context, method, resource string, ref *filekit.Object, payload []byte, max int) (int, http.Header, []byte, error) {
	return c.requestCatalog(ctx, method, resource, ref, payload, max, "")
}

func (c *Client) requestCatalog(ctx context.Context, method, resource string, ref *filekit.Object, payload []byte, max int, catalogID string) (int, http.Header, []byte, error) {
	return c.requestObserved(ctx, method, resource, ref, payload, max, catalogID, nil)
}

func (c *Client) requestObserved(ctx context.Context, method, resource string, ref *filekit.Object, payload []byte, max int, catalogID string, observation *objectWriteAttempt) (int, http.Header, []byte, error) {
	if catalogID != "" && (resource != "catalog" || method != http.MethodPut || len(payload) != 0 || !storage.ID(catalogID)) {
		return 0, nil, nil, ErrDenied
	}
	now := time.Now()
	ack := resource == "ack" && method == http.MethodPut
	retiring := resource == "retire" && method == http.MethodPut
	reclaim := c.cleanup && !c.inspection && resource == "reclaim" && method == http.MethodPut
	settling := len(c.settlement) != 0
	if c.stagingReader && (method != http.MethodGet || !strings.HasPrefix(resource, "staged/")) {
		return 0, nil, nil, ErrDenied
	}
	if c.inspection {
		if !retiring && (resource != "reconcile" || method != http.MethodGet) {
			return 0, nil, nil, ErrDenied
		}
	} else if (c.cleanup || settling) && !ack && !reclaim && !(settling && resource == "receipt" && method == http.MethodGet) {
		return 0, nil, nil, ErrDenied
	}
	var grant Settlement
	if settling {
		var e error
		grant, e = VerifySettlement(c.settlement, c.authority, c.intentRaw, c.owner, now)
		if e != nil {
			return 0, nil, nil, e
		}
	}
	if retiring && grant.Purpose != SettlementRetireUnsealed {
		return 0, nil, nil, ErrDenied
	}
	if !ack && !reclaim && !settling && c.peerPublicationDeadline.IsZero() {
		if _, _, e := VerifyIntent(c.intentRaw, c.authority, c.owner, now); e != nil {
			return 0, nil, nil, e
		}
	}
	if now.Before(c.cert.NotBefore) || !now.Before(c.cert.NotAfter) {
		return 0, nil, nil, ErrDenied
	}
	deadline := time.Unix(c.intent.ExpiresUnix, 0)
	if !c.peerPublicationDeadline.IsZero() {
		if !c.stagingReader || !now.Before(c.peerPublicationDeadline) {
			return 0, nil, nil, ErrDenied
		}
		deadline = c.peerPublicationDeadline
	}
	if ack || reclaim || settling {
		deadline = c.cert.NotAfter
	}
	if settling && time.Unix(grant.ExpiresUnix, 0).Before(deadline) {
		deadline = time.Unix(grant.ExpiresUnix, 0)
	}
	if c.cert.NotAfter.Before(deadline) {
		deadline = c.cert.NotAfter
	}
	object := strings.HasPrefix(resource, "objects/")
	paceUpload := c.bodyBudgets.Send != nil && method == http.MethodPut &&
		(object || resource == "catalog" || resource == "coverage" || resource == "partition")
	paceDownload := c.bodyBudgets.Receive != nil && method == http.MethodGet &&
		(object || resource == "catalog" || strings.HasPrefix(resource, "staged/"))
	if (paceUpload || paceDownload) && c.http.Timeout > 0 {
		// Body allowance waits must honor the client deadline even before net/http reads.
		if rpcDeadline := time.Now().Add(c.http.Timeout); rpcDeadline.Before(deadline) {
			deadline = rpcDeadline
		}
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	u := *c.endpoint
	u.Path = route(c.intent) + "/" + resource
	r, e := http.NewRequestWithContext(bounded, method, u.String(), countedBody{bytes.NewReader(payload), &c.UploadedBytes})
	if e != nil {
		return 0, nil, nil, e
	}
	r.ContentLength = int64(len(payload))
	if len(payload) == 0 {
		r.Body = http.NoBody
	}
	r.Header.Set("Outpost-Authority", c.intent.Authority)
	if catalogID != "" {
		r.Header.Set(catalogResumeHeader, catalogID)
	}
	if len(c.peerPublicationGrant) != 0 {
		r.Header.Set("Outpost-Publication-Grant", base64.RawStdEncoding.EncodeToString(c.peerPublicationGrant))
	}
	if settling {
		r.Header.Set("Outpost-Settlement", storage.Hash(c.settlement))
	}
	if ref != nil {
		r.Header.Set("Outpost-Bytes", strconv.Itoa(ref.Bytes))
	}
	if paceUpload {
		c.bodyBudgets.Send.PaceRequest(r)
	}
	if observation != nil {
		observation.track(r, time.Now())
	}
	response, e := c.http.Do(r)
	if e != nil {
		return 0, nil, nil, e
	}
	defer response.Body.Close()
	if !c.peerCurrent(response.TLS) {
		return 0, nil, nil, ErrDenied
	}
	if response.Header.Get("Content-Encoding") != "" {
		return 0, nil, nil, ErrProtocol
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		if response.StatusCode == http.StatusInsufficientStorage && response.Header.Get("Content-Type") == "application/json" {
			body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
			c.ReadbackBytes.Add(int64(len(body)))
			var detail diskbudget.PeakError
			if err == nil && len(body) < 4096 && decodeReply(body, &detail) == nil && detail.Shortfall() {
				return 0, nil, nil, &detail
			}
			return 0, nil, nil, statefile.ErrCapacity
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		c.ReadbackBytes.Add(n)
		switch response.StatusCode {
		case http.StatusForbidden, http.StatusUnauthorized:
			return 0, nil, nil, ErrDenied
		case http.StatusNotFound:
			return 0, nil, nil, os.ErrNotExist
		case http.StatusConflict:
			return 0, nil, nil, ErrConflict
		case http.StatusInsufficientStorage:
			return 0, nil, nil, statefile.ErrCapacity
		case http.StatusPreconditionFailed:
			return 0, nil, nil, ErrIncomplete
		case http.StatusUnprocessableEntity:
			if ((resource == "catalog" && (method == http.MethodPut || method == http.MethodGet)) ||
				(method == http.MethodPut && (resource == "coverage" || resource == "partition" || reclaim))) && peer.HasCatalogUpgrade(response.Header) {
				return 0, nil, nil, generation.ErrUpgradeRequired
			}
			return 0, nil, nil, ErrProtocol
		default:
			if c.stagingReader && response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
				return 0, nil, nil, ErrProtocol
			}
			return 0, nil, nil, ErrUnavailable
		}
	}
	if method == http.MethodHead {
		return response.StatusCode, response.Header, nil, nil
	}
	if response.ContentLength > int64(max) {
		return 0, nil, nil, ErrProtocol
	}
	var reader io.Reader = response.Body
	if paceDownload {
		pace := c.bodyBudgets.Receive.PaceResponse
		// Only the local staging fetcher sets stagingReader. Its route, grant
		// and authenticated peer have been checked before reading the body.
		if c.stagingReader && response.StatusCode == http.StatusOK {
			pace = c.bodyBudgets.Receive.PaceIngressResponse
		}
		reader = pace(bounded, reader)
	}
	body, e := io.ReadAll(io.LimitReader(reader, int64(max)+1))
	c.ReadbackBytes.Add(int64(len(body)))
	if e != nil {
		return 0, nil, nil, e
	}
	if len(body) > max {
		return 0, nil, nil, ErrProtocol
	}
	if !c.peerCurrent(response.TLS) {
		return 0, nil, nil, ErrDenied
	}
	if settling {
		if _, e = VerifySettlement(c.settlement, c.authority, c.intentRaw, c.owner, time.Now()); e != nil {
			return 0, nil, nil, e
		}
	}
	if observation != nil {
		observation.acknowledged = time.Now()
	}
	return response.StatusCode, response.Header, body, nil
}
func decodeReply(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrProtocol
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrProtocol
	}
	return nil
}
func (c *Client) Read(ctx context.Context, ref filekit.Object) ([]byte, error) {
	return c.readObjectResource(ctx, ref, "objects/")
}

func (c *Client) readObjectResource(ctx context.Context, ref filekit.Object, prefix string) ([]byte, error) {
	if !validObject(ref) {
		return nil, ErrDenied
	}
	status, _, b, e := c.request(ctx, http.MethodGet, prefix+ref.ID, &ref, nil, ref.Bytes)
	if e != nil {
		return nil, e
	}
	if status != http.StatusOK || len(b) != ref.Bytes || storage.Hash(b) != ref.ID {
		return nil, ErrProtocol
	}
	return b, nil
}
func (c *Client) Check(ctx context.Context, ref filekit.Object) error {
	if !validObject(ref) {
		return ErrDenied
	}
	status, headers, _, e := c.request(ctx, http.MethodHead, "objects/"+ref.ID, &ref, nil, 0)
	if e != nil {
		return e
	}
	if status != http.StatusOK || headers.Get("Content-Length") != strconv.Itoa(ref.Bytes) {
		return ErrProtocol
	}
	return nil
}
func (c *Client) Write(ctx context.Context, ref filekit.Object, b []byte) (bool, error) {
	if !validObject(ref) || len(b) != ref.Bytes || storage.Hash(b) != ref.ID {
		return false, ErrDenied
	}
	var attempt *objectWriteAttempt
	if c.ObserveObjectWrite != nil {
		attempt = &objectWriteAttempt{}
	}
	status, _, raw, e := c.requestObserved(ctx, http.MethodPut, "objects/"+ref.ID, &ref, b, 4096, "", attempt)
	if e != nil {
		return false, e
	}
	var result struct {
		Created bool `json:"created"`
	}
	if status != http.StatusOK || decodeReply(raw, &result) != nil {
		return false, ErrProtocol
	}
	readback, e := c.Read(ctx, ref)
	if e != nil {
		return false, e
	}
	if !bytes.Equal(readback, b) {
		return false, ErrProtocol
	}
	if attempt != nil && ctx.Err() == nil {
		if sample, ok := attempt.confirmed(raw, ref.Bytes, time.Now()); ok {
			c.ObserveObjectWrite(sample)
		}
	}
	return result.Created, nil
}

// FinishStep performs one bounded verification batch. The source journal must
// retain the operation and retry incomplete progress; it must release nothing
// until the returned receipt matches a published complete catalog.
func (c *Client) FinishStep(ctx context.Context, raw []byte) (result generation.BatchResult, receipt *Receipt, err error) {
	a, e := VerifyAuthority(c.authority, c.owner, time.Now())
	if e != nil {
		return result, nil, e
	}
	if len(raw) == 0 || len(raw) > generation.MaxCatalog {
		return result, nil, ErrDenied
	}
	id := storage.Hash(raw)
	payload, resumeID := raw, ""
	cue := c.catalogResume.Load()
	var objects int
	if cue != nil && cue.id == id {
		// This digest was verified with this client's immutable intent and
		// authority before the receiver confirmed partial progress.
		objects = cue.objects
		payload, resumeID = nil, id
	} else {
		catalog, e := generation.VerifyCatalog(raw, a.Trust)
		if errors.Is(e, generation.ErrUpgradeRequired) {
			return result, nil, e
		}
		if e != nil || !c.intent.matches(catalog) {
			return result, nil, ErrDenied
		}
		refs, e := generation.Dependencies(raw, a.Trust)
		if e != nil {
			return result, nil, e
		}
		objects = len(refs)
	}
	defer func() {
		if err != nil && cue != nil {
			// Include malformed progress and failed final readback. Another
			// concurrent successful request may have installed a newer hint.
			c.catalogResume.CompareAndSwap(cue, nil)
		}
	}()
	status, headers, body, e := c.requestCatalog(ctx, http.MethodPut, "catalog", nil, payload, 8192, resumeID)
	if e != nil {
		return result, nil, e
	}
	var reply finishReply
	if decodeReply(body, &reply) != nil || reply.Progress.Generation != id || reply.Progress.TotalObjects != objects || reply.Progress.VerifiedObjects < 0 || reply.Progress.VerifiedObjects > reply.Progress.TotalObjects || reply.Progress.ReadBytes < 0 || reply.Progress.ReadBytes > 256<<20 || reply.Progress.WrittenBytes < 0 || reply.Progress.WrittenBytes > 256<<20 {
		return result, nil, ErrProtocol
	}
	if status == http.StatusAccepted {
		if reply.Progress.Complete || reply.Receipt != nil {
			return result, nil, ErrProtocol
		}
		if hints := headers.Values(catalogResumeHeader); len(hints) == 1 && hints[0] == id {
			c.catalogResume.Store(&catalogContinuation{id: id, objects: objects})
		}
		return reply.Progress, nil, nil
	}
	r := reply.Receipt
	i := c.intent
	if !reply.Progress.Complete || reply.Progress.VerifiedObjects != reply.Progress.TotalObjects || r == nil || r.Operation != i.Operation || r.Ingress != i.Ingress || r.Tenant != i.Tenant || r.Domain != i.Domain || r.Generation != id || r.NewBytes < 0 || r.NewBytes > i.MaxBytes || r.NewObjects < 0 || r.NewObjects > i.MaxObjects || r.VerifiedAt < i.NotBefore || r.VerifiedAt > time.Now().Unix() {
		return result, nil, ErrProtocol
	}
	_, _, published, e := c.request(ctx, http.MethodGet, "catalog", nil, nil, generation.MaxCatalog)
	if e != nil {
		return result, nil, e
	}
	if !bytes.Equal(published, raw) {
		return result, nil, ErrProtocol
	}
	return reply.Progress, r, nil
}

// AcknowledgeStep is called only after the source durably saves the verified
// receipt. A lost reply is retried with that identical receipt, never FinishStep.
func (c *Client) AcknowledgeStep(ctx context.Context, receipt Receipt) (Acknowledgement, error) {
	var result Acknowledgement
	if !VerifyReceipt(receipt, c.intent, c.authority, c.intentRaw, c.owner) || receipt.VerifiedAt > time.Now().Unix() {
		return result, ErrDenied
	}
	raw, e := json.Marshal(receipt)
	if e != nil {
		return result, e
	}
	status, _, body, e := c.request(ctx, http.MethodPut, "ack", nil, raw, MaxReceiptDocument+1024)
	if e != nil {
		return result, e
	}
	if status != http.StatusOK || decodeReply(body, &result) != nil || result.Receipt != receipt || result.RemainingObjects < 0 || result.RemainingObjects > receipt.NewObjects || result.RemainingBytes < 0 || result.RemainingBytes > receipt.NewBytes || result.Clean != (result.RemainingObjects == 0) || (result.RemainingObjects == 0 && result.RemainingBytes != 0) {
		return Acknowledgement{}, ErrProtocol
	}
	return result, nil
}
