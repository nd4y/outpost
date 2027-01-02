package worker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/storage"
)

func recoveryRequest(env command.Envelope, raw []byte) recovery.Request {
	return recovery.Request{Operation: env.Request.Operation, Binding: storage.Hash(raw), Preset: env.Request.Preset, Generation: env.Request.Generation, Versions: env.Request.Versions}
}
func (w *Worker) executeRestore(ctx context.Context, v *view, env command.Envelope, raw []byte, attempt uint64) ([]byte, error) {
	if w.recovery == nil || !w.recovery.PresetDomain(env.Request.Preset, env.Request.Domain) {
		return nil, ErrDenied
	}
	local := v.domains[env.Request.Domain]
	if local == nil {
		return nil, ErrDenied
	}
	authorize := func(ctx context.Context) error { return w.actionPolicy(ctx, v, env) }
	request := recoveryRequest(env, raw)
	// Both sampling and final publication hold cache -> worker state, in
	// the same order as pause admission. No observation from a prior attempt
	// or a withdrawn grant may become visible under a newer binding.
	withAttempt := func(ctx context.Context, apply func(Status, *CommandWork) error) error {
		if err := w.check(ctx); err != nil {
			return err
		}
		return w.cache.WithCurrentNow(ctx, func(cfg control.Config, policy []byte) error {
			if e := w.commandPolicy(ctx, cfg, policy, env); e != nil {
				return e
			}
			if cfg.Revision != v.cfg.Revision {
				return ErrDenied
			}
			return w.state.WithLock(ctx, func() error {
				current, e := w.load()
				if e != nil {
					return e
				}
				if controlRevision(current.Controls) != controlRevision(v.controls) || current.Controls.paused(env.Request.Domain, "") {
					v.cancel()
					return context.Canceled
				}
				if e = ctx.Err(); e != nil {
					return e
				}
				now := time.Now()
				if current.Controls == nil || current.Revision != cfg.Revision || !cfg.DomainActive(env.Request.Domain, now) || env.Active(now) != nil {
					return ErrDenied
				}
				op := current.Controls.Operations[request.Operation]
				if !op.runningRestore() || op.Work.Attempts != attempt || op.Envelope != request.Binding ||
					op.Tenant != env.Request.Tenant || op.Domain != env.Request.Domain || op.Generation != request.Generation ||
					op.Service != env.Service || op.Sequence != env.Sequence {
					return ErrDenied
				}
				if op.Work.restorePaused() {
					return context.Canceled
				}
				return apply(current, op.Work)
			})
		})
	}
	commit := func(ctx context.Context, publish func() error) error {
		return withAttempt(ctx, func(s Status, work *CommandWork) error {
			// A crash or error after rename can leave a visible bundle with
			// only a PREPARED executor record. Fence control before rename,
			// under the same lock as pause admission, through all retries.
			if work.RestoreControl == "AVAILABLE" {
				work.RestoreControl = "LOCKED"
				s.UpdatedUnix = time.Now().Unix()
				if err := w.save(s); err != nil {
					return err
				}
				if err := w.point("worker-restore-publication-locked"); err != nil {
					return err
				}
			}
			return publish()
		})
	}
	var last time.Time
	progress := func(checked, total int) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if checked < 0 || checked > total || uint64(total) > maxRestoreProgressBlocks {
			return ErrDenied
		}
		// Record selection, first and last staged block, then at most one
		// intermediate sample per second. Zero blocks have no ratio to show.
		if total == 0 || checked > 1 && checked < total && time.Since(last) < time.Second {
			return nil
		}
		err := withAttempt(ctx, func(s Status, work *CommandWork) error {
			if work.TotalObjects != 0 && (work.TotalObjects != total || work.VerifiedObjects >= checked) {
				return ErrDenied
			}
			work.VerifiedObjects, work.TotalObjects = checked, total
			s.UpdatedUnix = time.Now().Unix()
			return w.save(s)
		})
		if err != nil {
			return err
		}
		last = time.Now()
		return w.point("worker-restore-progress-durable")
	}
	result, e := w.recovery.RestoreCommittedProgress(ctx, request, local.replica, authorize, commit, progress)
	if e != nil {
		return nil, e
	}
	return json.Marshal(result)
}

// Terminal cleanup never deletes restored or staged data. It fences further
// attempts and releases only this command's reservation and source pin.
func (w *Worker) cleanupRecoveries(v *view, s Status) error {
	if w.recovery == nil || s.Controls == nil {
		return nil
	}
	// A different restore can hold the executor lock for an entire copy.
	// Share one wait budget per scheduler pass so other results (including
	// a stopped attempt awaiting its pause ACK) can still be processed.
	var deadline time.Time
	for id, op := range s.Controls.Operations {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return v.ctx.Err()
		}
		if op.Kind != "restore" || op.Work == nil || !op.Work.CleanupPending || len(op.Ack) == 0 {
			continue
		}
		local := v.domains[op.Domain]
		if local == nil {
			continue
		}
		raw, env, e := w.actionEnvelope(v.ctx, id, op)
		if e != nil {
			return e
		}
		if !w.recovery.PresetDomain(env.Request.Preset, op.Domain) {
			continue
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(40 * time.Millisecond)
		}
		if e = w.recovery.StopWithLockDeadline(v.ctx, recoveryRequest(env, raw), local.replica, deadline); e != nil {
			continue
		}
		if e = w.update(v.ctx, func(s *Status) error {
			old := s.Controls.Operations[id]
			if old.Envelope != op.Envelope || old.Work == nil || len(old.Ack) == 0 {
				return ErrDenied
			}
			old.Work.CleanupPending = false
			s.Controls.Operations[id] = old
			return nil
		}); e != nil {
			return e
		}
	}
	return nil
}
