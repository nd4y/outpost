package sourceagent

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const SchedulePassFormat = "outpost-source-schedule-pass-1"

// SchedulePass binds one scheduler pass to a reviewed configuration and
// source head. An explicit zero sequence identifies the initial head.
type SchedulePass struct {
	Format        string   `json:"format"`
	Profile       string   `json:"profile"`
	PassID        string   `json:"passID"`
	Config        Schedule `json:"config"`
	Sequence      *uint64  `json:"sequence"`
	Generation    string   `json:"generation,omitempty"`
	Operation     string   `json:"operation,omitempty"`
	ReconcileOnly bool     `json:"reconcileOnly,omitempty"`
	// DeadlineUnix can only shorten this pass. It never changes the signed schedule.
	DeadlineUnix int64 `json:"deadlineUnix,omitempty"`
}

// RunSchedulePass checks both leases before admitting a single step. A stale
// request must never enter the retry path or reconcile a different head.
func (a *Agent) RunSchedulePass(ctx context.Context, expected SchedulePass) (ScheduleStatus, error) {
	return a.RunSchedulePassWithCaptureProgress(ctx, expected, nil)
}

// RunSchedulePassWithCaptureProgress observes only this pass's capture.
// Reconciliation and deferred work emit nothing. The observer must not block
// or reenter the agent. A COMPLETE sample does not confirm schedule completion.
func (a *Agent) RunSchedulePassWithCaptureProgress(ctx context.Context, expected SchedulePass, sample func(capture.Progress)) (ScheduleStatus, error) {
	var out ScheduleStatus
	paused := !expected.Config.Enabled
	if expected.Format != SchedulePassFormat || !storage.ID(expected.Profile) || !storage.ID(expected.PassID) || expected.Sequence == nil ||
		!expected.Config.valid() || expected.DeadlineUnix < 0 || expected.DeadlineUnix > 1<<40 ||
		paused && (!expected.Config.managed() || !expected.ReconcileOnly || expected.DeadlineUnix != 0) ||
		expected.Config.RelayAuthorityFile != "" || expected.Config.RelayAuthoritySHA256 != "" ||
		expected.Operation != "" && !storage.ID(expected.Operation) {
		return out, ErrInvalid
	}
	sequence := *expected.Sequence
	if (sequence == 0) != (expected.Generation == "") || sequence != 0 && !storage.ID(expected.Generation) {
		return out, ErrInvalid
	}
	if expected.Profile != a.b.Profile.ID {
		return out, ErrScheduleChanged
	}
	if err := a.guard(ctx); err != nil {
		return out, err
	}
	lease, err := statefile.OpenAt(a.root, "scheduler", 4096, false)
	if err != nil {
		return out, err
	}
	defer lease.Close()
	// A running source-loop owns the scheduler lease for its whole lifetime.
	now := time.Now()
	deadline := now.Add(time.Duration(expected.Config.AttemptSeconds) * time.Second)
	if expected.Config.managed() {
		if a.grant.Revision != a.anchor.Revision || now.Unix() < expected.Config.AssignmentAppliedUnix {
			return out, ingress.ErrDenied
		}
		// Expiry stops execution. A paused owner may still account for a
		// signed local result without starting or resuming any transfer.
		if paused {
			deadline = now.Add(2 * time.Second)
		} else if until := time.Unix(expected.Config.AssignmentUntilUnix, 0); !now.Before(until) {
			return out, ingress.ErrDenied
		} else if until.Before(deadline) {
			deadline = until
		}
	}
	if expected.DeadlineUnix != 0 {
		until := time.Unix(expected.DeadlineUnix, 0)
		if !now.Before(until) {
			return out, ingress.ErrDenied
		}
		if until.Before(deadline) {
			deadline = until
		}
	}
	wait, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	err = lease.WithLock(wait, func() error {
		return a.lease.WithLock(wait, func() error {
			status, err := a.ScheduleStatus(wait)
			if err != nil {
				return err
			}
			if status.Config != expected.Config {
				return ErrScheduleChanged
			}
			head, err := a.load()
			if err != nil {
				return err
			}
			if len(head.WriterFence) != 0 {
				return ErrWriterFenced
			}
			if head.Phase == "ABANDONED" || head.Sequence != sequence || head.Generation != expected.Generation {
				return ErrScheduleChanged
			}
			var pending string
			if head.Phase == "PREPARING" || head.Phase == "ACTIVE" {
				intent, err := a.stateIntent(head)
				if err != nil {
					return err
				}
				pending = intent.Operation
			}
			if pending != expected.Operation {
				return ErrScheduleChanged
			}
			// A continuation belongs to the attempt that admitted the intent.
			// Fresh work must not reuse the previous pass, even after its
			// caller has read the newer head and the next interval is due.
			if pending != "" || expected.ReconcileOnly {
				if status.PassID != expected.PassID {
					return ErrScheduleChanged
				}
			} else if status.PassID == expected.PassID {
				return ErrScheduleChanged
			}
			// Loading the signed head after acquiring both leases can itself
			// consume the remaining policy window.
			if expected.DeadlineUnix != 0 && time.Now().Unix() >= expected.DeadlineUnix {
				return context.DeadlineExceeded
			}
			if expected.ReconcileOnly {
				// This request can only acknowledge a durable successor. A
				// replay after reconciliation cannot become a fresh due run.
				if head.Phase != "COMPLETE" || head.Sequence == 0 || head.Sequence-1 != status.LastSequence {
					return ErrScheduleChanged
				}
				if paused {
					if err := a.checkPausedCheckpoint(status, head); err != nil {
						return err
					}
				}
				err = a.completeSchedule(wait, head, &expected)
			} else {
				if head.Sequence != status.LastSequence || head.Generation != status.LastGeneration {
					return ErrScheduleChanged
				}
				err = a.runScheduleAttempt(ctx, wait, status, func(attempt context.Context, config Schedule) error {
					return a.attemptScheduleLocked(attempt, config, &expected, sample)
				})
			}
			if err != nil {
				return err
			}
			current, err := a.ScheduleStatus(ctx)
			if err != nil {
				return err
			}
			if current.Config != expected.Config {
				return ErrScheduleChanged
			}
			out = current
			return nil
		})
	})
	return out, err
}

// Both execution leases are held. The pass ID selects the signed attempt,
// while the recorded operation and parent bind its exact direct capture.
// completeSchedule rechecks the configuration under the control lock.
func (a *Agent) checkPausedCheckpoint(status ScheduleStatus, head state) error {
	if status.Phase != "PAUSED" || status.Operation == "" || head.Generation == status.LastGeneration ||
		head.ObservedUnix < status.LastCompletedUnix {
		return ErrScheduleChanged
	}
	intent, err := a.stateIntent(head)
	if err != nil {
		return err
	}
	if intent.Operation != status.Operation || intent.Parent != status.LastGeneration || intent.Ingress != a.grant.Ingress {
		return ErrScheduleChanged
	}
	cp, err := capture.VerifyCheckpoint(head.Checkpoint, a.grant.Trust)
	if err != nil {
		return err
	}
	if cp.Operation != intent.Operation || cp.View != intent.Operation || cp.Receipt.VerifiedAt > head.ObservedUnix ||
		!ingress.VerifyReceipt(cp.Receipt, intent, a.intentAuthority(head), head.Intent, a.b.Local.Owner) {
		return ErrScheduleChanged
	}
	primary := capture.CopyReceipt{Target: intent.Ingress, Generation: head.Generation,
		Verification: "ciphertext-readback", ObservedUnix: cp.Receipt.VerifiedAt}
	if len(cp.Copies) != 1 || cp.Copies[0] != primary {
		return ErrScheduleChanged
	}
	return nil
}

// The continuous loop handles this separately. A one-shot process can also
// make bounded progress on superseded receiver staging between captures.
func (a *Agent) reclaimSchedulePass(ctx context.Context, pass *SchedulePass, head *state) error {
	if pass == nil || len(head.Reclaims) == 0 && (head.Phase != "COMPLETE" || head.ReclaimRecorded || len(head.Superseded) == 0) {
		return nil
	}
	status, err := a.ScheduleStatus(ctx)
	if err != nil {
		return err
	}
	if status.Config != pass.Config {
		return ErrScheduleChanged
	}
	return a.reconcileReclaims(ctx, head)
}
