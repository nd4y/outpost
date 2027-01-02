package worker

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// Delegated uploads keep the plan in their own journal. Explicit assignments
// instead include the entire signed plan in the operation binding.
func permitsUpload(c control.Config, v *view, job control.Job, expected string) bool {
	if job.Kind != "upload" || job.Executor != c.Node || job.MissingRepair != nil {
		return false
	}
	if job.Delegation != "" {
		return v.autonomy.Permits(job)
	}
	for _, candidate := range c.Jobs {
		if candidate.Operation == job.Operation {
			return binding(candidate) == expected
		}
	}
	return false
}

// Use the same lock order as missing-part repair: accepted policy, then local
// journal. The action is always local. Neither lock spans an HTTP request.
func (w *Worker) withCurrentUpload(ctx context.Context, v *view, job control.Job, expected string, action func(context.Context) error) error {
	return w.cache.WithCurrentNow(ctx, func(c control.Config, _ []byte) error {
		if c.Revision != v.cfg.Revision || !c.DomainActive(job.Domain, time.Now()) ||
			!permitsUpload(c, v, job, expected) {
			return control.ErrInactive
		}
		active, expire := domainContext(ctx, c, job.Domain)
		defer expire()
		return action(active)
	})
}

func permitsUploadAttempt(s Status, v *view, job control.Job, expected string) bool {
	return s.Revision == v.cfg.Revision && s.Jobs[job.Operation].Binding == expected &&
		s.Rejected[job.Operation] == "" && controlRevision(s.Controls) == controlRevision(v.controls) &&
		!s.Controls.paused(job.Domain, job.Operation)
}

// A request can wait for a token, a retry, or an earlier read. Recheck the
// exact attempt once that wait has ended, including for a completion marker.
func (w *Worker) uploadWriteGuard(v *view, job control.Job, attempt uint64, stop context.CancelFunc) func(context.Context) error {
	expected := binding(job)
	admit := w.cache.DomainAdmission(job.Domain, func(c control.Config) bool {
		return c.Revision == v.cfg.Revision && permitsUpload(c, v, job, expected)
	})
	return func(ctx context.Context) error {
		err := admit(ctx, func(active context.Context) error {
			s, e := w.Status(active)
			if e != nil {
				return e
			}
			r := s.Jobs[job.Operation]
			if !permitsUploadAttempt(s, v, job, expected) || attempt == 0 || r.Phase != "RUNNING" || r.Attempts != attempt ||
				!v.cfg.DomainActive(job.Domain, time.Now()) {
				return control.ErrInactive
			}
			return active.Err()
		})
		return guardUploadResult(ctx, stop, err)
	}
}

// Cancel a superseded attempt without permanently blocking its journal.
// Keep an ordinary request deadline local to the individual HTTP request.
func guardUploadResult(ctx context.Context, stop context.CancelFunc, err error) error {
	if err == control.ErrInactive {
		stop()
		return context.Canceled
	}
	if err != nil && ctx.Err() == nil {
		stop()
	}
	return err
}
