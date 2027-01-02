package generation

import (
	"context"
	"errors"
	"os"
	"syscall"

	"github.com/nd4y/outpost/internal/statefile"
)

// The first fork or retirement that preserves sequence bindings requires a
// reader that understands both. Healthy indexes without either keep their
// existing format. No catalog, payload or file kit format changes.
const BranchStateFormat = "outpost-replica-state-6"

// CatalogConflict records the first verified fork in the enrolled trust
// domain and writer epoch. IDs identify the two signed byte strings. The
// rejected one is never installed or made a dependency of the replica.
type CatalogConflict struct {
	Sequence   uint64 `json:"sequence"`
	AcceptedID string `json:"acceptedId"`
	RejectedID string `json:"rejectedId"`
	Staged     bool   `json:"staged,omitempty"`
}

type retiredCatalog struct {
	ID       string `json:"id"`
	Sequence uint64 `json:"sequence"`
}

// Check these bindings before using a loaded index, including its signed
// recovery copy. A retired sequence cannot shadow retained history.
func (s *state) validateBranchHistory(sequences map[uint64]string) error {
	var retiredIDs map[string]bool
	if head := s.LegacyHead; head != nil {
		if s.Format != BranchStateFormat || head.Sequence == 0 || head.Sequence >= s.HighestSequence ||
			!validID(head.ID) || head.ID == s.HighestID || sequences[head.Sequence] != "" {
			return ErrInvalid
		}
		if _, live := s.Generations[head.ID]; live {
			return ErrInvalid
		}
		retiredIDs = map[string]bool{head.ID: true}
		sequences[head.Sequence] = head.ID
	}
	for _, record := range s.GC {
		if record.Retired == nil {
			continue
		}
		if s.Format != BranchStateFormat || len(record.Retired) == 0 || len(record.Retired) > MaxGenerations {
			return ErrInvalid
		}
		if retiredIDs == nil {
			retiredIDs = make(map[string]bool)
		}
		last := ""
		for _, entry := range record.Retired {
			if !validID(entry.ID) || entry.ID <= last || retiredIDs[entry.ID] || entry.Sequence == 0 || entry.Sequence > s.HighestSequence ||
				(entry.Sequence == s.HighestSequence) != (entry.ID == s.HighestID) || sequences[entry.Sequence] != "" {
				return ErrInvalid
			}
			if _, live := s.Generations[entry.ID]; live {
				return ErrInvalid
			}
			retiredIDs[entry.ID] = true
			sequences[entry.Sequence] = entry.ID
			last = entry.ID
		}
	}
	if c := s.Conflict; c != nil {
		if s.Format != BranchStateFormat || c.Sequence == 0 || !validID(c.AcceptedID) || !validID(c.RejectedID) || c.AcceptedID == c.RejectedID {
			return ErrInvalid
		}
		if _, live := s.Generations[c.RejectedID]; live || c.RejectedID == s.HighestID || retiredIDs[c.RejectedID] {
			return ErrInvalid
		}
		if c.Staged {
			// The first valid catalog is only in a durable ingress session.
			// Neither side of this pair was admitted into the index.
			if _, live := s.Generations[c.AcceptedID]; live || c.AcceptedID == s.HighestID || retiredIDs[c.AcceptedID] || s.catalogAt(c.Sequence) != "" {
				return ErrInvalid
			}
		} else if c.AcceptedID != s.catalogAt(c.Sequence) {
			return ErrInvalid
		}
	} else if s.Format == BranchStateFormat && len(retiredIDs) == 0 {
		return ErrInvalid
	}
	return nil
}

// preserveRetiredHead carries the only sequence binding older indexes
// retained after an unfinished head was retired. Once advanced, all further
// retirements retain their own bindings. Never infer numbers for other IDs.
func (s *state) preserveRetiredHead() error {
	if _, live := s.Generations[s.HighestID]; live || s.HighestSequence == 0 {
		return nil
	}
	for _, record := range s.GC {
		for _, retired := range record.Retired {
			if retired.ID == s.HighestID {
				return nil
			}
		}
	}
	if s.LegacyHead != nil {
		return ErrMigrationRequired
	}
	s.LegacyHead = &retiredCatalog{ID: s.HighestID, Sequence: s.HighestSequence}
	s.Format = BranchStateFormat
	return nil
}

// catalogAt also recognizes the high-water mark if an unfinished head
// has been retired. Missing intermediate catalogs are not evidence of a fork.
func (s *state) catalogAt(sequence uint64) string {
	if sequence == s.HighestSequence {
		return s.HighestID
	}
	if sequence < s.HighestSequence {
		if head := s.LegacyHead; head != nil && head.Sequence == sequence {
			return head.ID
		}
		for id, item := range s.Generations {
			if item.Sequence == sequence {
				return id
			}
		}
		for _, record := range s.GC {
			for _, retired := range record.Retired {
				if retired.Sequence == sequence {
					return retired.ID
				}
			}
		}
	}
	return ""
}

// During a fork only previously published, intact entries can be replayed.
// Under the replica lock repeat this check at every step that may advance
// an in-flight receive. Another process can observe a fork during a fetch.
func (s *state) blocksPublication(id string) bool {
	if s.Conflict == nil {
		return false
	}
	entry := s.Generations[id]
	return !entry.Complete || entry.Damaged
}

// Called only after signature, trust and catalog validation. Persist the
// conflict under the same lock as admission. A new operation, clock value
// or higher sequence has no authority to resolve it.
func (r *Replica) checkCatalogBranch(s *state, id string, sequence uint64) error {
	if s.Conflict != nil {
		if s.blocksPublication(id) {
			return ErrConflict
		}
		return nil
	}
	if _, present := s.Generations[id]; present {
		return nil
	}
	accepted := s.catalogAt(sequence)
	if accepted == "" || accepted == id {
		return nil
	}
	return r.saveConflict(s, sequence, accepted, id, false)
}

func (r *Replica) saveConflict(s *state, sequence uint64, accepted, rejected string, staged bool) error {
	if s.Conflict != nil {
		return ErrConflict
	}
	if s.Revision >= ^uint64(0)-1 {
		return statefile.ErrCapacity
	}
	s.Conflict = &CatalogConflict{Sequence: sequence, AcceptedID: accepted, RejectedID: rejected, Staged: staged}
	s.Format = BranchStateFormat
	s.Revision++
	if err := r.save(*s); err != nil {
		// A storage error is not a durable conflict acknowledgement.
		return err
	}
	return ErrConflict
}

// ObserveCatalog checks a writer-signed offer that could not advance its
// operation journal. It never begins a generation or stores incoming payload.
func (r *Replica) ObserveCatalog(ctx context.Context, raw []byte) error {
	catalog, err := VerifyCatalog(raw, r.trust)
	if err != nil {
		return err
	}
	id := Hash(raw)
	return r.locked(ctx, func(s *state) error {
		return r.checkCatalogBranch(s, id, catalog.Sequence)
	})
}

// ObserveCatalogPair handles a second offer while the first is still staged.
// A malformed request, a different sequence or a different trust domain
// cannot quarantine an otherwise usable replica.
func (r *Replica) ObserveCatalogPair(ctx context.Context, first, second []byte) error {
	a, err := VerifyCatalog(first, r.trust)
	if errors.Is(err, ErrUpgradeRequired) {
		return err
	}
	if err != nil {
		return ErrInvalid
	}
	b, err := VerifyCatalog(second, r.trust)
	if errors.Is(err, ErrUpgradeRequired) {
		return err
	}
	if err != nil || a.Sequence != b.Sequence {
		return ErrInvalid
	}
	left, right := Hash(first), Hash(second)
	if left == right {
		return ErrInvalid
	}
	return r.locked(ctx, func(s *state) error {
		accepted := s.catalogAt(a.Sequence)
		if accepted == "" {
			return r.saveConflict(s, a.Sequence, left, right, true)
		}
		if accepted == right {
			right = left
		}
		return r.saveConflict(s, a.Sequence, accepted, right, false)
	})
}

// CheckPublication rechecks conflict status for an active session without
// creating locks or diagnosing catalogs. An empty ID never allows replay.
func (r *Replica) CheckPublication(ctx context.Context, id string) error {
	if id != "" && !validID(id) {
		return ErrInvalid
	}
	return r.withLock(ctx, os.O_RDONLY, syscall.LOCK_SH, func() error {
		s, err := r.load()
		if err != nil {
			return err
		}
		if s.blocksPublication(id) {
			return ErrConflict
		}
		return ctx.Err()
	})
}
