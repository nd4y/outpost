package sourceagent

import (
	"context"
	"time"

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
}

// RunSchedulePass checks both leases before admitting a single step. A stale
// request must never enter the retry path or reconcile a different head.
func (a *Agent) RunSchedulePass(ctx context.Context, expected SchedulePass) (ScheduleStatus, error) {
	var out ScheduleStatus
	if expected.Format != SchedulePassFormat || !storage.ID(expected.Profile) || !storage.ID(expected.PassID) || expected.Sequence == nil ||
		!expected.Config.valid() || !expected.Config.Enabled || expected.Config.RelayAuthorityFile != "" || expected.Config.RelayAuthoritySHA256 != "" ||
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
		if a.grant.Revision != a.anchor.Revision || now.Unix() < expected.Config.AssignmentAppliedUnix || now.Unix() >= expected.Config.AssignmentUntilUnix {
			return out, ingress.ErrDenied
		}
		if until := time.Unix(expected.Config.AssignmentUntilUnix, 0); until.Before(deadline) {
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
			if expected.ReconcileOnly {
				// This request can only acknowledge a durable successor. A
				// replay after reconciliation cannot become a fresh due run.
				if head.Phase != "COMPLETE" || head.Sequence == 0 || head.Sequence-1 != status.LastSequence {
					return ErrScheduleChanged
				}
				err = a.completeSchedule(wait, head, &expected)
			} else {
				if head.Sequence != status.LastSequence || head.Generation != status.LastGeneration {
					return ErrScheduleChanged
				}
				err = a.runScheduleAttempt(ctx, wait, status, func(attempt context.Context, config Schedule) error {
					return a.attemptScheduleLocked(attempt, config, &expected)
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
