package worker

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/storage"
)

// The view revision fences all jobs. Only the ACK sequence includes individual
// controls. The next domain or job change advances past both counters.
func (c *Controls) lastRevision() uint64 {
	return max(c.Revision, c.LastControlRevision)
}

func (work *CommandWork) restorePaused() bool {
	return work.RestoreControl == "PAUSING" || work.RestoreControl == "PAUSED"
}

func (work *CommandWork) stopRestore() {
	work.Phase, work.RestoreControl = "QUEUED", "PAUSED"
	work.ErrorCode, work.NextMillis = "CANCELED", 0
	work.VerifiedObjects, work.TotalObjects = 0, 0
}

type restoreAttempt struct {
	number uint64
	cancel context.CancelFunc
}

func (v *view) cancelPausedRestores(c *Controls) {
	if c == nil {
		return
	}
	v.restoreAttempts.Range(func(key, value any) bool {
		op := c.Operations[key.(string)]
		attempt := value.(restoreAttempt)
		if op.runningRestore() && op.Work.RestoreControl == "PAUSING" && op.Work.Attempts == attempt.number {
			attempt.cancel()
		}
		return true
	})
}

func (op CommandRecord) matchesRestore(target CommandRecord) bool {
	return target.Kind == "restore" && target.Work != nil && target.StartedUnix > 0 &&
		target.Envelope == op.RestoreEnvelopeDigest && target.Tenant == op.Tenant &&
		target.Domain == op.Domain && target.Service == op.Service
}

func (op CommandRecord) validRestoreState() bool {
	work := op.Work
	if work == nil || work.RestoreControl == "" {
		return true
	}
	if op.Kind != "restore" || op.StartedUnix == 0 || op.Job != "" || len(op.Ack) != 0 || len(op.Result) != 0 ||
		work.CleanupPending != (work.Attempts > 0) {
		return false
	}
	switch work.Phase {
	case "RUNNING":
		if !op.runningRestore() {
			return false
		}
	case "QUEUED":
		if work.NextMillis != 0 {
			return false
		}
	case "RETRY_WAIT":
		if work.Attempts == 0 || work.NextMillis == 0 {
			return false
		}
	default:
		return false
	}
	switch work.RestoreControl {
	case "AVAILABLE":
		return true
	case "LOCKED":
		return work.Attempts > 0
	case "PAUSING":
		return work.Phase == "RUNNING"
	case "PAUSED":
		return work.Phase != "RUNNING"
	}
	return false
}

func (c *Controls) validRestoreControls() bool {
	var latest uint64
	last := map[string]CommandRecord{}
	seen := map[uint64]bool{}
	for id, op := range c.Operations {
		if !op.validRestoreState() {
			return false
		}
		targetID := op.RestoreOperation
		if targetID == "" && op.RestoreEnvelopeDigest == "" {
			continue
		}
		if !command.Control(op.Kind) || !storage.ID(targetID) || id == targetID || !storage.ID(op.RestoreEnvelopeDigest) ||
			!storage.ID(op.Tenant) || op.Job != "" || op.Generation != "" || op.Work != nil || len(op.Result) != 0 {
			return false
		}
		if op.StartedUnix == 0 {
			// A negative ACK may refer to a target that never existed.
			if op.Revision != 0 || len(op.Ack) == 0 {
				return false
			}
			continue
		}
		if !op.matchesRestore(c.Operations[targetID]) || op.Revision <= 1 || op.Revision > command.MaxSafeInteger ||
			op.Revision == c.Revision || seen[op.Revision] {
			return false
		}
		seen[op.Revision] = true
		if op.Revision > c.Revision {
			latest = max(latest, op.Revision)
		}
		if op.Revision > last[targetID].Revision {
			last[targetID] = op
		}
	}
	if c.LastControlRevision != latest {
		return false
	}
	for id, op := range c.Operations {
		if op.Work == nil || len(op.Ack) > 0 {
			continue
		}
		ctl, ok := last[id]
		if !ok {
			if op.Work.restorePaused() {
				return false
			}
			continue
		}
		// A failed pause can still have left a durable hold. A resume
		// releases it only in the same write as a successful ACK.
		held := true
		if len(ctl.Ack) > 0 {
			var ack command.Ack
			if json.Unmarshal(ctl.Ack, &ack) != nil || ack.EnvelopeDigest != ctl.Envelope || ack.ControlRevision != ctl.Revision ||
				(ack.State != "COMPLETE" && ack.State != "FAILED") {
				return false
			}
			if ack.State == "COMPLETE" {
				held = ctl.Kind == "pause"
				if op.Work.RestoreControl == "PAUSING" {
					return false
				}
			}
		}
		if op.Work.RestoreControl == "" || held != op.Work.restorePaused() {
			return false
		}
	}
	return true
}

// Called under cache -> state. Read the immutable signed original, never the
// executor journal: the latter may itself be waiting to enter the commit gate.
func (w *Worker) restoreControlTarget(ctx context.Context, c *Controls, cfg control.Config, policy []byte, env command.Envelope, op CommandRecord) (*CommandWork, command.Envelope, error) {
	target := c.Operations[op.RestoreOperation]
	if !op.matchesRestore(target) || len(target.Ack) != 0 || target.Work.RestoreControl == "" ||
		op.Kind != env.Request.Kind || op.Domain != env.Request.Domain || op.Tenant != env.Request.Tenant ||
		op.Sequence != env.Sequence || op.Service != env.Service || op.RestoreOperation != env.Request.RestoreOperation ||
		op.RestoreEnvelopeDigest != env.Request.RestoreEnvelopeDigest {
		return nil, command.Envelope{}, ErrDenied
	}
	_, original, err := w.actionEnvelope(ctx, op.RestoreOperation, target)
	if err != nil {
		return nil, command.Envelope{}, err
	}
	now := time.Now()
	if original.Request.Tenant != op.Tenant || !cfg.DomainActive(op.Domain, now) ||
		w.commandAdmission(cfg, policy, env, now) != nil || w.commandAdmission(cfg, policy, original, now) != nil {
		return nil, command.Envelope{}, ErrDenied
	}
	return target.Work, original, nil
}

func (work *CommandWork) admitRestoreControl(kind string) error {
	switch {
	case kind == "pause" && work.RestoreControl == "AVAILABLE":
		work.RestoreControl = "PAUSED"
		if work.Phase == "RUNNING" {
			work.RestoreControl = "PAUSING"
		}
	case kind == "resume" && work.RestoreControl == "PAUSED":
		// Keep the hold until the signed response is durable.
	default:
		return ErrDenied
	}
	return nil
}

// The execution lease proves quiescence if the owning process disappeared.
// Never infer that the selected attempt stopped from the global applied revision.
func (w *Worker) waitRestoreControl(ctx context.Context, state *Worker, op CommandRecord) error {
	for {
		s, err := state.Status(ctx)
		if err != nil {
			return err
		}
		target := s.Controls.Operations[op.RestoreOperation]
		if !op.matchesRestore(target) {
			return ErrDenied
		}
		if target.Work.RestoreControl != "PAUSING" {
			return nil
		}
		acquire, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		err = w.lease.WithLock(acquire, func() error {
			return state.update(ctx, func(s *Status) error {
				current := s.Controls.Operations[op.RestoreOperation]
				if !op.matchesRestore(current) || current.Work.Attempts != target.Work.Attempts {
					return ErrDenied
				}
				if current.Work.RestoreControl == "PAUSING" {
					current.Work.stopRestore()
				}
				return nil
			})
		})
		cancel()
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (w *Worker) finishRestoreControl(ctx context.Context, state *Worker, raw []byte, env command.Envelope, op CommandRecord) ([]byte, error) {
	wait, cancel := context.WithDeadline(ctx, time.Unix(env.Request.ExpiresUnix, 0))
	defer cancel()
	err := w.waitRestoreControl(wait, state, op)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	stopped := err == nil
	if err := w.point("worker-command-applied-durable"); err != nil {
		return nil, err
	}
	var out []byte
	finish := func(cfg control.Config, policy []byte) error {
		return state.update(ctx, func(s *Status) error {
			ctl := s.Controls.Operations[env.Request.Operation]
			if ctl.Envelope != op.Envelope || ctl.Revision != op.Revision || ctl.Revision != s.Controls.lastRevision() || len(ctl.Ack) != 0 {
				return ErrDenied
			}
			status, code := "FAILED", "EFFECT_UNCONFIRMED"
			var work *CommandWork
			var original command.Envelope
			if stopped && policy != nil {
				var e error
				work, original, e = w.restoreControlTarget(ctx, s.Controls, cfg, policy, env, ctl)
				if e != nil && !errors.Is(e, ErrDenied) {
					return e
				}
			}
			now := time.Now()
			if work != nil && work.RestoreControl == "PAUSED" && cfg.DomainActive(ctl.Domain, now) &&
				original.Active(now) == nil && env.Active(now) == nil {
				status, code = "COMPLETE", ""
			}
			ack, e := w.commandResultAt(raw, env, ctl, status, code, now)
			if e != nil {
				return e
			}
			if ctl.Kind == "resume" && status == "COMPLETE" {
				work.RestoreControl = "AVAILABLE"
			}
			ctl.Ack = ack
			s.Controls.Operations[env.Request.Operation] = ctl
			out = ack
			return nil
		})
	}
	err = state.cache.WithCurrentNow(ctx, finish)
	if errors.Is(err, control.ErrInactive) || errors.Is(err, control.ErrDenied) || errors.Is(err, control.ErrRollback) {
		err = finish(control.Config{}, nil)
	}
	if err != nil {
		return nil, err
	}
	if err = w.point("worker-command-ack-durable"); err != nil {
		return nil, err
	}
	return out, nil
}
