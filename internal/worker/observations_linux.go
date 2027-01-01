package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func observationName(grant, id, target string) string {
	return "observation-" + storage.Hash([]byte(grant+"/"+id+"/"+target)) + ".json"
}
func (w *Worker) readObservation(ctx context.Context, grant []byte, id, target string) ([]byte, error) {
	var raw []byte
	e := w.state.WithLock(ctx, func() error {
		var e error
		raw, e = w.state.Read(observationName(storage.Hash(grant), id, target))
		return e
	})
	if e != nil {
		return nil, e
	}
	p, e := observation.VerifyProofDocument(raw, grant, w.owner, id)
	if e != nil || p.Target != target {
		return nil, observation.ErrDenied
	}
	return raw, nil
}
func (w *Worker) saveObservation(ctx context.Context, grant, raw []byte) ([]byte, error) {
	var p observation.Proof
	if storage.Decode(raw, &p, observation.MaxDocument) != nil {
		return nil, observation.ErrDenied
	}
	p, e := observation.VerifyProof(raw, grant, w.owner, p.Generation, time.Now())
	if e != nil {
		return nil, e
	}
	result := raw
	e = w.state.WithLock(ctx, func() error {
		name := observationName(p.Grant, p.Generation, p.Target)
		old, e := w.state.Read(name)
		if e == nil {
			previous, err := observation.VerifyProofDocument(old, grant, w.owner, p.Generation)
			if err != nil || previous.Target != p.Target {
				return observation.ErrDenied
			}
			if previous.ObservedUnix > p.ObservedUnix {
				return observation.ErrDenied
			}
			if previous.ObservedUnix == p.ObservedUnix {
				if !bytes.Equal(old, raw) {
					return observation.ErrDenied
				}
				result = old
				return nil
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return w.state.Write(name, raw)
	})
	return result, e
}
func (w *Worker) serveObservations(out http.ResponseWriter, r *http.Request, parts []string) {
	if (len(parts) != 6 || r.Method != http.MethodGet) && (len(parts) != 7 || r.Method != http.MethodPut) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Path != r.URL.EscapedPath() || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Encoding") != "" || r.Method == http.MethodGet && r.ContentLength != 0 || r.Method == http.MethodPut && (r.ContentLength < 1 || r.ContentLength > observation.MaxDocument) {
		http.Error(out, "denied", 403)
		return
	}
	domain, grantID, id := parts[2], parts[4], parts[5]
	if !storage.ID(domain) || !storage.ID(grantID) || !storage.ID(id) {
		http.Error(out, "denied", 403)
		return
	}
	remote := peer.Identity(r.TLS.PeerCertificates[0])
	if !currentPeer(r.TLS, remote) || !w.certificateCurrent() {
		http.Error(out, "denied", 403)
		return
	}
	w.mu.Lock()
	v := w.active
	if v == nil || v.ctx.Err() != nil || v.cfg.Active(time.Now()) != nil {
		w.mu.Unlock()
		http.Error(out, "inactive", 503)
		return
	}
	var rawGrant []byte
	var g observation.Grant
	for _, raw := range v.cfg.Observations {
		if storage.Hash(raw) == grantID {
			var e error
			g, e = observation.VerifyGrant(raw, w.owner)
			if e == nil {
				rawGrant = raw
			}
			break
		}
	}
	allowed := len(rawGrant) > 0 && g.Active(time.Now()) && g.Trust.Domain == domain && g.Collector == w.node && v.domains[domain] != nil
	if r.Method == http.MethodGet {
		allowed = allowed && g.Reader == remote
	} else {
		allowed = allowed && g.Target(remote) && parts[6] == remote
	}
	if !allowed || v.paused(domain, "") {
		w.mu.Unlock()
		http.Error(out, "denied", 403)
		return
	}
	if !v.cfg.DomainActive(domain, time.Now()) {
		w.mu.Unlock()
		out.Header().Set("Retry-After", "1")
		http.Error(out, "inactive", http.StatusServiceUnavailable)
		return
	}
	select {
	case v.metadata <- struct{}{}:
	default:
		w.mu.Unlock()
		out.Header().Set("Retry-After", "1")
		http.Error(out, "busy", 503)
		return
	}
	defer func() { <-v.metadata }()
	v.requests.Add(1)
	w.mu.Unlock()
	defer v.requests.Done()
	ctx, cleanup, e := w.requestContext(out, r, v, domain)
	if e != nil {
		http.Error(out, "unavailable", 503)
		return
	}
	defer cleanup()
	// A collector admits evidence only for its own recorded complete generation.
	entries, e := v.domains[domain].replica.Inventory(ctx)
	known := false
	for _, entry := range entries {
		if entry.Generation == id {
			known = true
			break
		}
	}
	if e != nil || !known {
		http.Error(out, "pending", 503)
		return
	}
	var response []byte
	if r.Method == http.MethodPut {
		raw, err := io.ReadAll(io.LimitReader(r.Body, observation.MaxDocument+1))
		if err != nil {
			http.Error(out, "unavailable", 503)
			return
		}
		p, err := observation.VerifyProof(raw, rawGrant, w.owner, id, time.Now())
		if err != nil || p.Target != remote || ctx.Err() != nil {
			http.Error(out, "denied", 403)
			return
		}
		response, e = w.saveObservation(ctx, rawGrant, raw)
	} else {
		b := observation.Bundle{Format: observation.ProofFormat, Grant: grantID, Generation: id, Proofs: []json.RawMessage{}}
		for _, target := range g.Targets {
			raw, err := w.readObservation(ctx, rawGrant, id, target)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				e = err
				break
			}
			if _, err = observation.VerifyProof(raw, rawGrant, w.owner, id, time.Now()); err != nil {
				continue
			}
			b.Proofs = append(b.Proofs, raw)
		}
		if e == nil {
			response, e = json.Marshal(b)
		}
	}
	if e != nil || ctx.Err() != nil || !g.Active(time.Now()) || !v.cfg.DomainActive(domain, time.Now()) {
		http.Error(out, "unavailable", 503)
		return
	}
	if len(response) > observation.MaxReply {
		http.Error(out, "capacity", 507)
		return
	}
	out.Header().Set("Content-Type", "application/json")
	out.Header().Set("Content-Length", strconv.Itoa(len(response)))
	out.Header().Set("Cache-Control", "no-store")
	out.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = out.Write(response)
}

type ObservationState struct {
	Format   string                      `json:"format"`
	Revision uint64                      `json:"configurationRevision"`
	Grants   map[string]ObservationRoute `json:"grants"`
}
type ObservationRoute struct {
	Generation  string `json:"generation,omitempty"`
	Phase       string `json:"phase"`
	ErrorCode   string `json:"errorCode,omitempty"`
	CheckedUnix int64  `json:"checkedUnix"`
}

func (w *Worker) ObservationStatus(ctx context.Context) (ObservationState, error) {
	s := ObservationState{Format: "outpost-observation-status-1", Grants: map[string]ObservationRoute{}}
	e := w.state.WithLock(ctx, func() error {
		raw, e := w.state.Read("observations.json")
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		if e != nil {
			return e
		}
		if storage.Decode(raw, &s, observation.MaxReply) != nil || s.Format != "outpost-observation-status-1" || s.Grants == nil || len(s.Grants) > 64 {
			return ErrDenied
		}
		for id, r := range s.Grants {
			if !storage.ID(id) || r.Generation != "" && !storage.ID(r.Generation) || r.CheckedUnix < 1 || r.CheckedUnix > time.Now().Unix() || r.Phase != "PUBLISHED" && r.Phase != "PENDING" && r.Phase != "RETRY_WAIT" {
				return ErrDenied
			}
		}
		return nil
	})
	return s, e
}
func (w *Worker) recordObservation(ctx context.Context, v *view, grant, id string, err error) error {
	s, e := w.ObservationStatus(ctx)
	if e != nil {
		return e
	}
	if s.Revision != v.cfg.Revision {
		s.Revision = v.cfg.Revision
		s.Grants = map[string]ObservationRoute{}
	}
	r := ObservationRoute{Generation: id, Phase: "PUBLISHED", CheckedUnix: time.Now().Unix()}
	if id == "" {
		r.Phase = "PENDING"
	}
	if err != nil {
		r.Phase = "RETRY_WAIT"
		r.ErrorCode = errorCode(err)
	}
	old := s.Grants[grant]
	if old.Generation == r.Generation && old.Phase == r.Phase && old.ErrorCode == r.ErrorCode && r.CheckedUnix-old.CheckedUnix < 30 {
		return nil
	}
	s.Grants[grant] = r
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return w.state.WithLock(ctx, func() error { return w.state.Write("observations.json", raw) })
}

const (
	observationBurstBatches              = 8
	observationVerificationBatchMaxBytes = generation.MaxObject

	// ObservationVerificationPassMaxBytes bounds payload reads for one grant
	// and generation in a single scheduler pass.
	ObservationVerificationPassMaxBytes = observationBurstBatches * observationVerificationBatchMaxBytes
)

// Keep the original per-grant slot and commit each bounded batch separately.
// Continue only after fresh reads increase the durable checkpoint. Errors and
// nonprogress return to ordinary polling, including under external damage.
// Only a full burst that still needs another turn earns local verification time.
func verifyObservationBurst(ctx context.Context, verify func(context.Context) (generation.BatchResult, error)) (generation.BatchResult, time.Duration, error) {
	var result generation.BatchResult
	started := time.Now()
	verified := 0
	for range observationBurstBatches {
		if err := ctx.Err(); err != nil {
			return result, 0, err
		}
		next, err := verify(ctx)
		result = next
		if err != nil {
			return result, 0, err
		}
		if err = ctx.Err(); err != nil {
			return result, 0, err
		}
		if result.Complete {
			return result, 0, nil
		}
		if result.ReadBytes <= 0 || result.VerifiedObjects <= verified {
			return result, 0, observation.ErrPending
		}
		verified = result.VerifiedObjects
	}
	if result.VerifiedObjects >= result.TotalObjects {
		return result, 0, observation.ErrPending
	}
	return result, time.Since(started), observation.ErrPending
}

func (w *Worker) observeOne(ctx context.Context, v *view, raw []byte, g observation.Grant, id string, slot *observationPoll) error {
	local := v.domains[g.Trust.Domain]
	if local == nil {
		return ErrDenied
	}
	proof, e := w.readObservation(ctx, raw, id, w.node)
	missing := errors.Is(e, os.ErrNotExist)
	if e != nil && !missing {
		return e
	}
	now := time.Now()
	if !g.Active(now) || !v.cfg.DomainActive(g.Trust.Domain, now) {
		return observation.ErrDenied
	}
	stale := false
	if !missing {
		p, err := observation.VerifyProofDocument(proof, raw, w.owner, id)
		if err != nil || p.ObservedUnix > now.Unix() {
			return observation.ErrDenied
		}
		stale = now.Unix()-p.ObservedUnix > g.MaxAgeSeconds
	}
	if missing || stale {
		// Observation is read-only with respect to admission/publication. Only
		// a previously complete local catalog may enter a verification window.
		if _, err := local.replica.Catalog(ctx, id); err != nil {
			return err
		}
		window, err := w.observationWindow(ctx, raw, g, id, proof, now)
		if err != nil {
			return err
		}
		verifyCtx, cancel := context.WithDeadline(ctx, window.deadline(g))
		defer cancel()
		guard := func() error {
			now := time.Now()
			if !g.Active(now) || !v.cfg.DomainActive(g.Trust.Domain, now) || !w.certificateCurrent() ||
				v.paused(g.Trust.Domain, "") || now.Unix() < window.StartedUnix {
				return observation.ErrDenied
			}
			if now.Unix()-window.StartedUnix > g.MaxAgeSeconds {
				return observation.ErrPending
			}
			return verifyCtx.Err()
		}
		result, work, err := verifyObservationBurst(verifyCtx, func(ctx context.Context) (generation.BatchResult, error) {
			if err := guard(); err != nil {
				return generation.BatchResult{}, err
			}
			return local.replica.VerifyWindow(ctx, id, window.Window, 8, observationVerificationBatchMaxBytes)
		})
		if err != nil {
			if work > 0 && guard() == nil {
				slot.work = work
			}
			return err
		}
		if err = guard(); err != nil {
			return err
		}
		proof, e = observation.SignProof(raw, w.owner, id, result.VerifiedAt, w.cert.PrivateKey.(ed25519.PrivateKey), time.Now())
		if e != nil {
			return e
		}
		proof, e = w.saveObservation(ctx, raw, proof)
	}
	if e != nil {
		return e
	}
	if _, e = observation.VerifyProof(proof, raw, w.owner, id, time.Now()); e != nil {
		return e
	}
	if g.Collector == w.node {
		return nil
	}
	collector, ok := v.cfg.NodeByID(g.Collector)
	if !ok {
		return ErrDenied
	}
	client, e := observation.NewClient(collector.Endpoint, raw, w.owner, w.cert, w.roots, time.Duration(v.cfg.Limits.AttemptMillis)*time.Millisecond)
	if e != nil {
		return e
	}
	defer client.Close()
	if err := v.admitRequest(ctx, g.Trust.Domain); err != nil {
		return err
	}
	return client.Publish(ctx, proof)
}

// Each grant has its own cursor and deadline for the lifetime of this view.
type observationPoll struct {
	cursor int
	next   time.Time
	work   time.Duration
}

func (p *observationPoll) ready(now time.Time) bool {
	if now.Before(p.next) {
		return false
	}
	p.next = time.Time{}
	return true
}

// Start ordinary waits at the end of the pass. Never move a skipped deadline
// or give one grant credit for another grant's reads or network requests.
func nextObservationPoll(slots []observationPoll, end time.Time, interval time.Duration) time.Duration {
	wait := interval
	for i := range slots {
		p := &slots[i]
		if p.next.IsZero() {
			p.next = end.Add(max(0, interval-p.work))
			p.work = 0
		}
		wait = min(wait, p.next.Sub(end))
	}
	return max(0, wait)
}

// One bounded generation per grant and pass keeps a failed older copy from
// starving newer observations. Policy cancellation joins this loop.
func (w *Worker) observe(v *view) error {
	if len(v.cfg.Observations) == 0 {
		return nil
	}
	slots := make([]observationPoll, len(v.cfg.Observations))
	interval := time.Duration(v.cfg.Limits.PollSeconds) * time.Second
	for v.ctx.Err() == nil {
		for i, raw := range v.cfg.Observations {
			slot := &slots[i]
			if !slot.ready(time.Now()) {
				continue
			}
			g, e := observation.VerifyGrant(raw, w.owner)
			if e != nil {
				v.cancel()
				return e
			}
			if !g.Target(w.node) || !v.cfg.DomainActive(g.Trust.Domain, time.Now()) || v.paused(g.Trust.Domain, "") {
				continue
			}
			active, expire := domainContext(v.ctx, v.cfg, g.Trust.Domain)
			ctx, cancel := context.WithTimeout(active, time.Duration(v.cfg.Limits.AttemptMillis)*time.Millisecond)
			var id string
			local := v.domains[g.Trust.Domain]
			if local == nil {
				e = ErrDenied
			} else {
				var entries []generation.InventoryEntry
				entries, e = local.replica.Inventory(ctx)
				if e == nil && len(entries) > 0 {
					n := slot.cursor % len(entries)
					slot.cursor = n + 1
					id = entries[n].Generation
					e = w.observeOne(ctx, v, raw, g, id, slot)
				}
			}
			cancel()
			expire()
			if v.ctx.Err() != nil {
				return nil
			}
			if e = w.recordObservation(v.ctx, v, storage.Hash(raw), id, e); e != nil {
				v.cancel()
				return e
			}
		}
		select {
		case <-v.ctx.Done():
			return nil
		case <-time.After(nextObservationPoll(slots, time.Now(), interval)):
		}
	}
	return nil
}
