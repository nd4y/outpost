package generation

import (
	"errors"

	"github.com/nd4y/outpost/internal/statefile"
)

// A peak estimate does not exclude other writers. Before replacing the
// primary index, reserve the outstanding journal writes in the same budget
// as this replica. A write consumes exactly one matching admission. On a
// crash the budget's own pending-write reconciliation remains authoritative.
type publicationHold map[string]publicationReservation

type publicationReservation struct {
	limit int
	done  func(bool) error
}

func (h publicationHold) reserve(r *Replica, revision uint64, needReceipt bool) error {
	if r.Admit == nil {
		return nil
	}
	hold := func(name string, size int) error {
		if _, ok := h[name]; ok {
			return ErrConflict
		}
		done, err := r.Admit(name, size)
		if err != nil {
			return err
		}
		if done == nil {
			return ErrInvalid
		}
		h[name] = publicationReservation{size, done}
		return nil
	}
	if needReceipt {
		if err := hold(publicationName(revision), maxPublication); err != nil {
			return err
		}
	}
	return hold(publicationSlot, len(publicationIdle))
}

func (h publicationHold) release(result *error) {
	for name, item := range h {
		delete(h, name)
		if err := item.done(false); err != nil {
			*result = errors.Join(*result, err)
		}
	}
}

func (h publicationHold) write(r *Replica, name string, b []byte) error {
	if h == nil || r.Admit == nil {
		return r.write(name, b)
	}
	consume := func(path string, size int) (func(bool) error, error) {
		item, ok := h[path]
		if !ok || size < 1 || size > item.limit {
			return nil, ErrConflict
		}
		delete(h, path)
		return item.done, nil
	}
	return statefile.Guard(consume, name, len(b), func() error { return atomic(r.root, name, b) })
}
