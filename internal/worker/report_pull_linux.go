package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

type reportPull struct {
	profile    ReportProfile
	enrollment []byte
	grant      management.Enrollment
	reporter   *Reporter
	busy       chan struct{}
}

// EnableReportPull is a local, pre-Run opt-in. The collector has its own mTLS
// identity. Neither a peer job nor an ingress grant grants access to reports.
func (w *Worker) EnableReportPull(ctx context.Context, profile ReportProfile, enrollment []byte) error {
	// A busy optional queue must not indefinitely delay the main listener.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if profile.Format != ReportProfileFormat || !policy.Endpoint(profile.Endpoint) ||
		!storage.ID(profile.Identity) || !storage.ID(profile.Domain) || !filepath.IsAbs(profile.EnrollmentFile) ||
		profile.Schedule.Validate() != nil || profile.Schedule.Enabled {
		return ErrDenied
	}
	grant, err := management.VerifyEnrollment(enrollment, w.owner)
	if err != nil {
		return err
	}
	cfg, err := w.reportConfiguration(ctx, grant, profile.Domain)
	if err != nil {
		return err
	}
	if _, peer := cfg.NodeByID(profile.Identity); peer || !cfg.DomainActive(profile.Domain, time.Now()) {
		return ErrDenied
	}

	// Retain the existing handle, never initialize a missing counter or schedule.
	reporter, err := w.OpenReporter(ctx, profile.Identity, profile.Domain, enrollment, false)
	if err != nil {
		return err
	}
	if _, err = reporter.PullPending(ctx, enrollment, profile.Schedule); err != nil {
		return errors.Join(err, reporter.Close())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return errors.Join(err, reporter.Close())
	}
	if w.active != nil || w.reportPull != nil {
		return errors.Join(ErrDenied, reporter.Close())
	}
	w.reportPull = &reportPull{profile: profile, enrollment: bytes.Clone(enrollment), grant: grant, reporter: reporter, busy: make(chan struct{}, 1)}
	return nil
}

func (p *reportPull) authorized(w *Worker, v *view, r *http.Request) bool {
	if p == nil || v == nil || v.ctx.Err() != nil || r.Context().Err() != nil || !currentPeer(r.TLS, p.profile.Identity) || !w.certificateCurrent() {
		return false
	}
	domain := p.profile.Domain
	now := time.Now()
	_, peer := v.cfg.NodeByID(p.profile.Identity)
	return !peer && v.cfg.Active(now) == nil && v.cfg.DomainActive(domain, now) && v.domains[domain] != nil &&
		!v.paused(domain, "") && p.grant.Active(now)
}

func (w *Worker) serveReportPull(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	out.Header().Set("X-Content-Type-Options", "nosniff")
	w.mu.Lock()
	p, v := w.reportPull, w.active
	if !p.authorized(w, v, r) {
		w.mu.Unlock()
		out.WriteHeader(http.StatusForbidden)
		return
	}
	path := "/v1/" + p.profile.Domain + "/management-report"
	ack := r.Method == http.MethodPut && r.URL.Path == path+"/receipt"
	if (!ack && (r.Method != http.MethodPost || r.URL.Path != path)) || r.RequestURI != r.URL.Path || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength < 1 || r.ContentLength > 4096 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Content-Type")) != 1 ||
		r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("X-Outpost-Request")) != 1 || r.Header.Get("X-Outpost-Request") != "1" {
		w.mu.Unlock()
		out.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case p.busy <- struct{}{}:
	default:
		w.mu.Unlock()
		out.WriteHeader(http.StatusTooManyRequests)
		return
	}
	v.requests.Add(1)
	w.mu.Unlock()
	defer v.requests.Done()
	defer func() { <-p.busy }()

	// The normal worker deadlines already include policy, transport and view
	// cancellation. Also stop blocked reads/writes at the enrollment boundary.
	base, cancel := context.WithDeadline(r.Context(), time.Unix(p.grant.ExpiresUnix, 0))
	defer cancel()
	r = r.WithContext(base)
	ctx, cleanup, err := w.requestContext(out, r, v, p.profile.Domain)
	if err != nil {
		out.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer cleanup()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || int64(len(raw)) != r.ContentLength {
		out.WriteHeader(http.StatusBadRequest)
		return
	}
	var receipt management.Receipt
	if ack {
		if DecodeInput(raw, &receipt, 4096) != nil {
			out.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, _ := json.Marshal(receipt)
		if !bytes.Equal(raw, canonical) {
			out.WriteHeader(http.StatusBadRequest)
			return
		}
	} else {
		expected, _ := json.Marshal(management.ReportPullRequest{Format: management.ReportPullRequestFormat, Tenant: p.grant.Tenant, Node: w.node, Domain: p.profile.Domain, EnrollmentRevision: p.grant.Revision})
		if !bytes.Equal(raw, expected) {
			out.WriteHeader(http.StatusBadRequest)
			return
		}
	}

	cfg, err := w.reportConfiguration(ctx, p.grant, p.profile.Domain)
	if err != nil || cfg.Revision != v.cfg.Revision || !p.authorized(w, v, r) {
		out.WriteHeader(http.StatusForbidden)
		return
	}
	var report []byte
	if ack {
		err = p.reporter.AcknowledgePull(ctx, p.enrollment, p.profile.Schedule, receipt)
	} else {
		report, err = p.reporter.PullPending(ctx, p.enrollment, p.profile.Schedule)
		if err == nil && report == nil {
			var snapshot management.Snapshot
			snapshot, err = w.ManagementSnapshot(ctx, p.enrollment, p.profile.Domain)
			if err == nil && snapshot.ConfigurationRevision != v.cfg.Revision {
				err = management.ErrConflict
			}
			if err == nil {
				report, err = p.reporter.EnqueuePull(ctx, p.enrollment, p.profile.Schedule, snapshot)
			}
		}
	}
	switch {
	case errors.Is(err, management.ErrDenied):
		out.WriteHeader(http.StatusForbidden)
	case errors.Is(err, management.ErrConflict):
		out.WriteHeader(http.StatusConflict)
	case err != nil || ctx.Err() != nil || !p.authorized(w, v, r):
		out.WriteHeader(http.StatusServiceUnavailable)
	case ack:
		out.WriteHeader(http.StatusNoContent)
	default:
		out.Header().Set("Content-Type", "application/json")
		out.WriteHeader(http.StatusOK)
		_, _ = out.Write(report)
	}
}
