package generation

import (
	"context"
	"errors"
	"sort"
)

// RecordedGeneration summarizes the authenticated catalog and publication
// ledger. It deliberately makes no claim about present payload integrity.
type RecordedGeneration struct {
	Generation         string
	Sequence           uint64
	CreatedUnix        int64
	Objects            int
	Complete, Pinned   bool
	Damaged            bool
	CatalogUnavailable bool
	RepairToken        string
	// RecheckPending admits only a local read of a former publication.
	// It is not a claim that the current payload is complete.
	RecheckPending bool `json:"-"`
}

func (s *state) canRecheck(id string, refs map[string]Object) bool {
	item := s.Generations[id]
	if !item.Complete || !item.Damaged || s.Conflict != nil {
		return false
	}
	if _, damaged := s.CatalogDamage[id]; damaged {
		return false
	}
	for key := range refs {
		if _, damaged := s.Damage[key]; damaged {
			return false
		}
	}
	return true
}

func (r *Replica) Recorded(ctx context.Context) ([]RecordedGeneration, error) {
	rows, _, err := r.RecordedWithConflict(ctx)
	return rows, err
}

// RecordedWithConflict reads inventory and the enrolled domain's fork marker
// in one transaction. A conflicted inventory cannot attest current coverage.
func (r *Replica) RecordedWithConflict(ctx context.Context) ([]RecordedGeneration, *CatalogConflict, error) {
	var conflict *CatalogConflict
	out := []RecordedGeneration{}
	e := r.locked(ctx, func(s *state) error {
		conflict = s.Conflict
		pins := map[string]bool{}
		for _, pin := range s.Pins {
			pins[pin.Generation] = true
		}
		for id, item := range s.Generations {
			if e := ctx.Err(); e != nil {
				return e
			}
			catalog, refs, e := r.get(s, id, false)
			if errors.Is(e, ErrCatalogUnavailable) {
				current := s.Generations[id]
				out = append(out, RecordedGeneration{Generation: id, Sequence: current.Sequence, Pinned: pins[id], Damaged: true, RepairToken: current.RepairToken, CatalogUnavailable: true})
				continue
			}
			if e != nil {
				return e
			}
			out = append(out, RecordedGeneration{Generation: id, Sequence: item.Sequence, CreatedUnix: catalog.SnapshotUnix, Objects: len(refs), Complete: item.Complete && !item.Damaged, Pinned: pins[id], Damaged: item.Damaged, RepairToken: item.RepairToken, RecheckPending: s.canRecheck(id, refs)})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
		return nil
	})
	if e != nil {
		return nil, nil, e
	}
	return out, conflict, nil
}
