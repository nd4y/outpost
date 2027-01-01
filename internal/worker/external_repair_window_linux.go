package worker

import (
	"context"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/upload"
)

// A delegation permits planning in a namespace. Only the worker can tell
// which retained publications still fall inside the signed repair window.
// Never read the replica ledger while holding the worker journal lock.
func (v *view) repairWindow(ctx context.Context, domain string) ([]string, error) {
	d, ok := v.cfg.DomainByID(domain)
	local := v.domains[domain]
	if !ok || local == nil || local.replica == nil || d.ExternalRepairWindow() == 0 || !v.cfg.DomainActive(domain, time.Now()) {
		return nil, control.ErrInactive
	}
	active, expire := domainContext(ctx, v.cfg, domain)
	defer expire()
	scan, stop := context.WithTimeout(active, v.cfg.Limits.OperationTimeout())
	defer stop()
	entries, conflict, err := local.replica.RecordedWithConflict(scan)
	if err != nil {
		return nil, err
	}
	if conflict != nil {
		return nil, ErrDenied
	}
	return recentRecordedComplete(entries, d.ExternalRepairWindow()), nil
}

// A delegation alone must not requeue an old repair. Read at most one
// inventory per affected domain outside the journal lock. If inventory is
// unavailable, preserve retry deadlines and explicit blocks. Each launch
// still needs a fresh read of the authorized window.
func (w *Worker) admitView(ctx context.Context, v *view) error {
	if !slices.ContainsFunc(v.cfg.Domains, func(d control.Domain) bool { return d.ExternalRepairWindow() > 0 }) {
		return w.admit(ctx, v.cfg)
	}
	s, err := w.Status(ctx)
	if err != nil {
		return err
	}
	windows := make(map[string][]string)
	attempted := make(map[string]bool)
	for _, item := range s.Jobs {
		j := item.Job
		if j.MissingRepair == nil || item.Phase == "COMPLETE" || !v.autonomy.Permits(j) {
			continue
		}
		if attempted[j.Domain] {
			continue
		}
		attempted[j.Domain] = true
		if permitted, e := v.repairWindow(ctx, j.Domain); e == nil {
			windows[j.Domain] = permitted
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return w.admitWithWindows(ctx, v.cfg, windows)
}

func (v *view) repairReady(ctx context.Context, j control.Job) (bool, error) {
	if !v.autonomy.Permits(j) {
		return false, nil
	}
	raw, _, ok := v.cfg.UploadDelegation(j.Delegation)
	if !ok {
		return false, nil
	}
	if v.paused(j.Domain, upload.DelegatedOperation(raw, j.Generation)) {
		return false, control.ErrInactive
	}
	window, err := v.repairWindow(ctx, j.Domain)
	return slices.Contains(window, j.Generation), err
}

// Cache replacement can precede the worker poll. Fence each local
// admission and the last check before writing with the actual current
// revision. No replica scan or network request runs under this lock.
func (w *Worker) withCurrentRepair(ctx context.Context, v *view, j control.Job, action func(context.Context) error) error {
	return w.cache.WithCurrentNow(ctx, func(c control.Config, _ []byte) error {
		if c.Revision != v.cfg.Revision || !c.DomainActive(j.Domain, time.Now()) || !v.autonomy.Permits(j) {
			return control.ErrInactive
		}
		active, expire := domainContext(ctx, c, j.Domain)
		defer expire()
		return action(active)
	})
}

// An obsolete policy snapshot cancels this attempt. Blocking the inner
// queue permanently would prevent a fresh view from resuming an otherwise
// authorized repair. Real integrity or authorization failures stay explicit.
func (w *Worker) repairWriteGuard(v *view, j control.Job, stop context.CancelFunc) func(context.Context) error {
	return func(ctx context.Context) error {
		err := w.checkRepairWrite(ctx, v, j)
		if err == control.ErrInactive {
			stop()
			return context.Canceled
		}
		if err != nil && ctx.Err() == nil {
			stop()
		}
		return err
	}
}

func (w *Worker) checkRepairWrite(ctx context.Context, v *view, j control.Job) error {
	ready, err := v.repairReady(ctx, j)
	if err != nil {
		return err
	}
	if !ready {
		return control.ErrInactive
	}
	return w.withCurrentRepair(ctx, v, j, func(active context.Context) error {
		s, e := w.Status(active)
		if e != nil {
			return e
		}
		item := s.Jobs[j.Operation]
		if s.Revision != v.cfg.Revision || item.Phase != "RUNNING" || item.Binding != binding(j) ||
			controlRevision(s.Controls) != controlRevision(v.controls) || s.Controls.paused(j.Domain, j.Operation) {
			return control.ErrInactive
		}
		return active.Err()
	})
}

func supersededExternalRepair(status Status, job control.Job) bool {
	for _, item := range status.Jobs {
		old := item.Job
		if old.Operation == job.Operation || old.MissingRepair == nil || old.MissingRepair.Part != job.MissingRepair.Part ||
			old.Generation != job.Generation || old.Delegation != job.Delegation || item.Phase == "WITHDRAWN" {
			continue
		}
		// An audit can see absence while a prior worker is still repairing it.
		// Wait for a later observation, including ambiguous same-second results.
		if item.Phase != "COMPLETE" || item.UpdatedUnix >= job.MissingRepair.ObservedUnix {
			return true
		}
	}
	return false
}

// The audit window can cover more history than is authorized for repair.
// A fork never authorizes repair.
func repairInWindow(d control.Domain, recent []string, conflict *generation.CatalogConflict, generationID string) bool {
	return conflict == nil && slices.Contains(recent[:min(len(recent), d.ExternalRepairWindow())], generationID)
}
