package diskbudget

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"
)

// Write describes one replacement relative to the admitted budget root.
type Write struct {
	Name string
	Size int
}

type batchReservation struct {
	id         string
	writeBytes int64
	Reservation
}

// ReserveBatch admits the peak of one to three ordered file replacements.
// The caller must finish exactly once, including on failure. completed counts
// the durable prefix. uncertain charges the following write at its full peak.
// The caller guarantees that all remaining writes were never started.
func (b *Budget) ReserveBatch(ctx context.Context, writes []Write) (func(completed int, uncertain bool) error, error) {
	return b.reserveBatch(ctx, writes, false)
}

// ReserveJournal admits one or two spool pages followed by their index.
// The old index can survive a crash with new, unreferenced pages on disk.
// Reserve room for that growth as well as a repeat of the same writes.
// As with ReserveBatch, the caller must settle exactly once.
func (b *Budget) ReserveJournal(ctx context.Context, writes []Write) (func(completed int, uncertain bool) error, error) {
	return b.reserveBatch(ctx, writes, true)
}

func (b *Budget) reserveBatch(ctx context.Context, writes []Write, journal bool) (func(completed int, uncertain bool) error, error) {
	if len(writes) < 1 || len(writes) > 3 || journal && len(writes) < 2 {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(writes))
	for _, w := range writes {
		if !validPath(w.Name) || w.Size < 1 || w.Size > 64<<20 || seen[w.Name] {
			return nil, ErrInvalid
		}
		if journal && (w.Size > 4<<20 || category(w.Name) != "spool") {
			return nil, ErrInvalid
		}
		seen[w.Name] = true
	}
	unlock, err := b.lock(ctx, false)
	if err != nil {
		return nil, err
	}
	batch := make([]batchReservation, len(writes))
	err = b.store.WithLock(ctx, func() error {
		s, err := b.load()
		if err != nil {
			return err
		}
		for i, w := range writes {
			// Each check includes the earlier writes in this batch, without
			// counting any space that a successful rename might release.
			amount, err := b.checkWrite(s, w.Name, w.Size)
			if err != nil {
				return err
			}
			previous, err := b.size(w.Name)
			if err != nil {
				return err
			}
			var random [32]byte
			if _, err := rand.Read(random[:]); err != nil {
				return err
			}
			id := hex.EncodeToString(random[:])
			if _, exists := s.Pending[id]; exists {
				return ErrBusy
			}
			r := Reservation{Path: w.Name, Class: category(w.Name), Bytes: amount, Previous: previous}
			if journal && i < len(writes)-1 {
				// The final checkWrite for the index includes all inflated
				// page reservations in spool, shared and free-space checks.
				// Even a new 4 MiB page needs at most two write charges.
				if previous == 0 {
					r.Bytes += amount
				} else {
					r.Bytes += max(0, amount-overhead-previous)
				}
			}
			s.Pending[id] = r
			batch[i] = batchReservation{id, amount, r}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return b.save(s)
	})
	if err != nil {
		unlock()
		return nil, err
	}
	var done atomic.Bool
	return func(completed int, uncertain bool) error {
		if !done.CompareAndSwap(false, true) {
			return ErrInvalid
		}
		defer unlock()
		finish, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return b.store.WithLock(finish, func() error {
			return b.finishBatch(batch, completed, uncertain)
		})
	}, nil
}

// finishBatch runs under the ledger lock. An invalid completion count gives
// no evidence that any member is safe to release. Reconcile can measure the
// actual files once all shared write leases have ended.
func (b *Budget) finishBatch(batch []batchReservation, completed int, uncertain bool) error {
	s, err := b.load()
	if err != nil {
		return err
	}
	invalid := completed < 0 || completed > len(batch) || uncertain && completed == len(batch)
	var result error
	if invalid {
		result = ErrInvalid
	}
	for i, entry := range batch {
		r, ok := s.Pending[entry.id]
		if !ok || r != entry.Reservation {
			return ErrInvalid
		}
		// The retry allowance is headroom, never a second write to settle.
		r.Bytes = entry.writeBytes
		var delta int64
		switch {
		case invalid || i == completed && uncertain:
			delta = r.Bytes
		case i < completed:
			delta, err = b.completedDelta(r)
			result = errors.Join(result, err)
		}
		if delta < 0 && s.Used[r.Class] < -delta || s.Used[r.Class]+delta > 1<<61 {
			return ErrInvalid
		}
		s.Used[r.Class] += delta
		delete(s.Pending, entry.id)
	}
	return errors.Join(result, b.save(s))
}

func (b *Budget) completedDelta(r Reservation) (int64, error) {
	// Unlike a missing previous file, a missing replacement is uncertain.
	info, err := b.root.Lstat(r.Path)
	if err != nil {
		return r.Bytes, errors.Join(ErrInvalid, err)
	}
	if !info.Mode().IsRegular() || info.Size() < 1 {
		return r.Bytes, ErrInvalid
	}
	current, err := allocated(info)
	if err != nil {
		return r.Bytes, err
	}
	delta := current - r.Previous
	if r.Previous == 0 {
		delta += overhead
	}
	if current > r.Bytes || delta > r.Bytes {
		return max(r.Bytes, delta), ErrCapacity
	}
	return delta, nil
}
