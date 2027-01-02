package worker

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

const PeerRecoveryFormat = "outpost-peer-recovery/v1"

// PeerRecoveryRequest is an operator's local selection, never an authorization.
// Authority comes from the signed enrollment and the exact installed policy.
type PeerRecoveryRequest struct {
	Format       string          `json:"format"`
	Tenant       string          `json:"tenant"`
	Domain       string          `json:"domain"`
	Peer         string          `json:"peer"`
	Operation    string          `json:"operationId"`
	Generation   string          `json:"generation"`
	PolicySHA256 string          `json:"policySHA256"`
	Enrollment   json.RawMessage `json:"enrollment"`
}

type recoveryRoute struct {
	request PeerRecoveryRequest
	grant   management.Enrollment
	cfg     control.Config
	domain  control.Domain
	holder  string
	job     control.Job
}

// A restore client is a dedicated offline identity. An implicit replication
// rule, even one that can reach the same holder, never admits an owner read.
func (w *Worker) recoveryRoute(ctx context.Context, req PeerRecoveryRequest) (recoveryRoute, error) {
	var r recoveryRoute
	if req.Format != PeerRecoveryFormat || !storage.ID(req.Tenant) || !storage.ID(req.Domain) ||
		!storage.ID(req.Peer) || !storage.ID(req.Operation) || !storage.ID(req.Generation) ||
		!storage.ID(req.PolicySHA256) || req.Peer == w.node || w.fetcher != nil || w.recovery != nil {
		return r, ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return r, err
	}
	grant, err := management.VerifyEnrollment(req.Enrollment, w.owner)
	if err != nil || grant.Node != w.node || grant.Tenant != req.Tenant || grant.Class != "trusted" || !grant.Active(time.Now()) {
		return r, ErrDenied
	}
	admission, ok := grant.Domain(req.Domain)
	if !ok {
		return r, ErrDenied
	}
	raw, err := w.cache.Raw(ctx)
	if err != nil {
		return r, err
	}
	if storage.Hash(raw) != req.PolicySHA256 {
		return r, ErrDenied
	}
	cfg, err := w.cache.Verify(raw)
	if err != nil || cfg.Node != w.node || !cfg.DomainActive(req.Domain, time.Now()) ||
		len(cfg.Domains) != 1 || len(cfg.Jobs) != 1 || len(cfg.Replication) != 0 || len(cfg.Commands) != 0 ||
		len(cfg.Ingress) != 0 || len(cfg.Settlements) != 0 || len(cfg.Observations) != 0 || len(cfg.Uploads) != 0 ||
		len(cfg.Targets) != 0 {
		return r, ErrDenied
	}
	d, j := cfg.Domains[0], cfg.Jobs[0]
	if d.Trust.Domain != req.Domain || d.Trust.Repository != admission.Repository || d.Trust.Epoch != admission.Epoch ||
		!slices.Contains(d.Placement.Holders, w.node) || !slices.Contains(d.Placement.Holders, req.Peer) ||
		!d.Placement.HasEdge(req.Peer, w.node, "pull") || j.Kind != "pull" || j.Operation != req.Operation ||
		j.Domain != req.Domain || j.Generation != req.Generation || j.Executor != w.node || j.Peer != req.Peer ||
		j.PeerRevision == 0 || j.Repair != "" || cfg.Autonomous(j) {
		return r, ErrDenied
	}
	self, ok := cfg.NodeByID(w.node)
	holder, exists := cfg.NodeByID(j.Peer)
	if !ok || self.Class != grant.Class || !exists || holder.Endpoint == "" {
		return r, ErrDenied
	}
	if _, err = w.budgetFor(ctx, cfg, false); err != nil {
		return r, err
	}
	return recoveryRoute{req, grant, cfg, d, holder.Endpoint, j}, nil
}

// The execution lease excludes Run. Hold cache then state only for the local
// admission, so the signed policy cannot change while the reader role is saved.
// A release or later data check cannot claim a new directory.
func (w *Worker) authorizeRecoveryRoute(ctx context.Context, r recoveryRoute, allowBind bool) error {
	if err := w.check(ctx); err != nil {
		return err
	}
	return w.cache.WithCurrentNow(ctx, func(cfg control.Config, raw []byte) error {
		if storage.Hash(raw) != r.request.PolicySHA256 {
			return ErrDenied
		}
		return w.state.WithLock(ctx, func() error {
			s, err := w.load()
			if err != nil {
				return err
			}
			now := time.Now()
			if !r.grant.Active(now) || !cfg.DomainActive(r.request.Domain, now) || s.Controls == nil ||
				len(s.Jobs) != 0 || s.Controls.paused(r.request.Domain, r.request.Operation) {
				return ErrDenied
			}
			if err := ctx.Err(); err != nil || s.Controls.PeerRecoveryOnly {
				return err
			}
			// A previously admitted scheduler is not a fresh recovery reader,
			// even if its last policy did not include any outbound jobs.
			if !allowBind || s.Revision != 0 || !w.certificateCurrent() {
				return ErrDenied
			}
			s.Controls.PeerRecoveryOnly = true
			s.UpdatedUnix = now.Unix()
			return w.save(s)
		})
	})
}

func (w *Worker) withRecoveryRoute(ctx context.Context, req PeerRecoveryRequest, release bool,
	run func(context.Context, recoveryRoute, *peer.Client) error) error {
	// Fail promptly if a scheduler already owns this installation. The authority
	// and operation deadlines below bound the read, independently of this wait.
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return w.lease.WithLock(wait, func() error {
		r, err := w.recoveryRoute(ctx, req)
		if err != nil {
			return err
		}
		limits := r.cfg.Limits
		window, done := context.WithTimeout(ctx, limits.OperationTimeout())
		defer done()
		until := min(r.cfg.DomainDeadlineUnix(req.Domain), r.grant.ExpiresUnix)
		session, end := context.WithDeadline(window, time.Unix(until, 0))
		defer end()
		if err = w.authorizeRecoveryRoute(session, r, !release); err != nil {
			return err
		}
		dir := filepath.Join(DomainDirectory(w.dir, r.domain.Trust), "recovery-"+req.Tenant)
		rel := w.relative(dir)
		if rel == "" {
			return ErrDenied
		}
		var journal *peer.Journal
		open := func(init bool) error {
			var e error
			journal, e = peer.OpenJournalAt(w.root, rel, w.node, r.domain.Trust, init)
			return e
		}
		if release {
			err = open(false)
		} else {
			err = w.createOrOpen(session, dir, open)
		}
		if err != nil {
			return err
		}
		defer journal.Close()
		// Include the newly initialized journal before the first lease request.
		budget := diskbudget.Limits{Capacity: limits.CapacityBytes, Reserve: limits.ReserveBytes, Spool: limits.SpoolBytes, Telemetry: limits.TelemetryBytes}
		if err = w.budget.Reconcile(session, budget); err != nil {
			return err
		}
		prefix := filepath.ToSlash(rel)
		journal.Admit = w.admission(prefix)
		journal.AdmitBatch = w.journalAdmission(prefix)
		journal.CheckWrite = w.check
		policy := peerPolicy(r.cfg, r.domain, w.node, false, r.job)
		grant := policy.Peers[req.Peer]
		grant.ExpiresUnix = until
		policy.Peers[req.Peer] = grant
		client, err := peer.NewClient(r.holder, req.Peer, w.cert, w.roots, policy, journal, r.domain.Trust, w.transferLimits(limits))
		if err != nil {
			return err
		}
		defer client.Close()
		// A recovery reader has no running scheduler view. Verify the
		// exact policy and read-only role even for retries and release.
		client.BeforeRequest = func(ctx context.Context) error {
			return w.authorizeRecoveryRoute(ctx, r, false)
		}
		if err = w.authorizeRecoveryRoute(session, r, false); err != nil {
			return err
		}
		return run(session, r, client)
	})
}

// ReadPeerRecovery exposes verified ciphertext to the trusted caller for the
// duration of one read, without creating a local replica or a completion claim.
func (w *Worker) ReadPeerRecovery(ctx context.Context, req PeerRecoveryRequest,
	use func(context.Context, generation.Trust, []byte, func(context.Context, generation.Object) ([]byte, error)) error) (peer.RecoveryRead, error) {
	var result peer.RecoveryRead
	if use == nil {
		return result, ErrDenied
	}
	err := w.withRecoveryRoute(ctx, req, false, func(session context.Context, r recoveryRoute, c *peer.Client) error {
		var readErr error
		result, readErr = c.ReadForRecovery(session, req.Operation, req.Generation, func(live context.Context, raw []byte, fetch func(context.Context, generation.Object) ([]byte, error)) error {
			if err := w.authorizeRecoveryRoute(live, r, false); err != nil {
				return err
			}
			return use(live, r.domain.Trust, raw, func(request context.Context, ref generation.Object) ([]byte, error) {
				if err := w.authorizeRecoveryRoute(live, r, false); err != nil {
					return nil, err
				}
				data, err := fetch(request, ref)
				if err != nil {
					return nil, err
				}
				if err = w.authorizeRecoveryRoute(live, r, false); err != nil {
					return nil, err
				}
				return data, nil
			})
		})
		return readErr
	})
	return result, err
}

// ReleasePeerRecovery is a cleanup-only retry. It cannot initiate a new pull.
func (w *Worker) ReleasePeerRecovery(ctx context.Context, req PeerRecoveryRequest) error {
	return w.withRecoveryRoute(ctx, req, true, func(session context.Context, _ recoveryRoute, c *peer.Client) error {
		return c.ReleaseRecovery(session, req.Operation, req.Generation)
	})
}
