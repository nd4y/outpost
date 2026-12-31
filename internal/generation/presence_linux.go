package generation

import (
	"context"
	"os"
	"syscall"

	"github.com/nd4y/outpost/internal/localfs"
)

// CheckObject checks a scoped COMPLETE object's presence and length. It is a
// reuse hint, not a content scrub or a new durability receipt. Complete and
// VerifyComplete still hash every object before accepting a generation.
func (r *Replica) CheckObject(ctx context.Context, id string, ref Object) error {
	return r.locked(ctx, func(s *state) error {
		return r.checkObjects(ctx, s, id, []Object{ref})
	})
}

// CheckPinnedCoverage binds a coverage receipt to the retained generation.
// Check the fork, pin and assigned objects under one lock, without reloading
// the replica for every reused block. Publication still hashes the payload.
func (r *Replica) CheckPinnedCoverage(ctx context.Context, pin, id string, assigned []Object) error {
	if !validID(pin) || !validID(id) || len(assigned) == 0 || len(assigned) > MaxObjects {
		return ErrInvalid
	}
	return r.locked(ctx, func(s *state) error {
		if s.blocksPublication("") {
			return ErrConflict
		}
		if s.Pins[pin] != (Pin{Generation: id, Kind: "generation"}) {
			return ErrIncomplete
		}
		return r.checkObjects(ctx, s, id, assigned)
	})
}

func (r *Replica) checkObjects(ctx context.Context, s *state, id string, assigned []Object) error {
	item, ok := s.Generations[id]
	if !ok || !item.Complete || item.Damaged {
		return ErrIncomplete
	}
	_, refs, err := r.get(s, id, false)
	if err != nil {
		return err
	}
	for _, ref := range assigned {
		if err := ctx.Err(); err != nil {
			return err
		}
		if expected, ok := refs[ref.ID]; !ok || expected != ref {
			return ErrInvalid
		}
		if err := r.checkObjectFile(ctx, ref); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *Replica) checkObjectFile(ctx context.Context, ref Object) error {
	f, e := localfs.OpenFile(r.root, "objects/"+ref.ID, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return e
	}
	if !i.Mode().IsRegular() || i.Size() != int64(ref.Bytes) {
		return ErrIncomplete
	}
	return ctx.Err()
}
