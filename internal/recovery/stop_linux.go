package recovery

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

// Stop is local terminal reconciliation. It cannot remove or replace output,
// and can release only a pin bound to this exact request and replica scope.
func (x *Executor) Stop(ctx context.Context, r Request, source *generation.Replica) error {
	return x.StopWithLockDeadline(ctx, r, source, time.Time{})
}

// StopWithLockDeadline limits only the wait for the shared executor lock.
// Once acquired, reconciliation and pin release use the caller's full context.
// A zero deadline uses the original context throughout.
func (x *Executor) StopWithLockDeadline(ctx context.Context, r Request, source *generation.Replica, deadline time.Time) error {
	p, e := x.validate(r)
	if e != nil || source == nil {
		return ErrInvalid
	}
	t := source.Trust()
	if t.Domain != p.Domain || t.Repository != p.Repository || t.Epoch != p.Epoch {
		return ErrConflict
	}
	acquire := ctx
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		acquire, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	e = x.admission.state.WithLock(acquire, func() error {
		if e := x.guardProfile(ctx); e != nil {
			return e
		}
		op, e := x.load(r)
		if errors.Is(e, os.ErrNotExist) {
			if _, e = x.root.Lstat("results/" + r.Operation); !errors.Is(e, os.ErrNotExist) {
				return ErrConflict
			}
			return x.releaseCompletedReservation(ctx, r)
		}
		if e != nil {
			return e
		}
		done, e := x.completed(ctx, &op)
		if e != nil {
			return e
		}
		if done == nil {
			op.Phase = "STOPPED"
			op.Result = nil
			op.PreparedDigest = ""
			if e = x.save(op); e != nil {
				return e
			}
			if e = x.point("recovery-stopped-durable"); e != nil {
				return e
			}
		}
		return x.releaseCompletedReservation(ctx, r)
	})
	if e != nil {
		return e
	}
	return source.ReleasePin(ctx, pin(r))
}
