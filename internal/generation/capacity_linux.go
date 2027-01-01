package generation

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/nd4y/outpost/internal/statefile"
)

type PublicationWrites struct {
	ObjectSizes   []int
	MetadataSizes []int
}

// EstimatePublication sizes a signed catalog and its verified unique closure.
// Object presence is a space observation. Publication verifies every digest.
func (r *Replica) EstimatePublication(ctx context.Context, raw []byte, refs []Object) (PublicationWrites, error) {
	return r.estimatePublication(ctx, raw, refs, directPublication, "")
}

// EstimatePeerPublication additionally includes the journal for a new peer
// publication. A replay of an already complete generation requires only the
// unresolved tail of a prior publication. The caller has already checked the
// signed catalog, authorization and branch. No live reservation is taken.
func (r *Replica) EstimatePeerPublication(ctx context.Context, raw []byte, refs []Object, repairToken string) (PublicationWrites, error) {
	return r.estimatePublication(ctx, raw, refs, peerPublication, repairToken)
}

// EstimateIngressPublication includes a fresh journal when needed. A source
// may need another index write for the receipt pin even after a peer has
// already published this generation.
func (r *Replica) EstimateIngressPublication(ctx context.Context, raw []byte, refs []Object) (PublicationWrites, error) {
	return r.estimatePublication(ctx, raw, refs, ingressPublication, "")
}

type publicationPath byte

const (
	directPublication publicationPath = iota
	peerPublication
	ingressPublication
)

func (r *Replica) estimatePublication(ctx context.Context, raw []byte, refs []Object, route publicationPath, repairToken string) (PublicationWrites, error) {
	id := Hash(raw)
	var writes PublicationWrites
	err := r.exclusive(ctx, func() error {
		s, err := r.load()
		if err != nil {
			return err
		}
		if repairToken != "" {
			if err := checkRepair(&s, id, repairToken); err != nil {
				return err
			}
		}
		pending, err := r.pendingPublication(&s)
		if err != nil {
			return err
		}
		if pending != nil {
			if pending.writeReceipt {
				writes.MetadataSizes = append(writes.MetadataSizes, maxPublication)
			}
			writes.MetadataSizes = append(writes.MetadataSizes, len(publicationIdle))
		}
		item, exists := s.Generations[id]
		complete := exists && item.Complete && !item.Damaged
		if route == peerPublication && complete {
			return nil
		}
		if route != directPublication && !complete {
			if s.Conflict != nil && route == peerPublication {
				return ErrConflict
			}
			journal := PublicationJournalWrites()
			writes.MetadataSizes = append(writes.MetadataSizes, journal[:]...)
		}
		if !exists {
			if len(s.Generations) >= MaxGenerations {
				return statefile.ErrCapacity
			}
			writes.MetadataSizes = append(writes.MetadataSizes, len(raw))
		}
		index, err := json.Marshal(s)
		if err != nil {
			return err
		}
		// The index gains one generation, one pin, and a new head. Its
		// atomic replacement coexists with the currently charged index.
		const indexGrowth = 512
		if len(index)+indexGrowth > MaxState {
			return statefile.ErrCapacity
		}
		writes.MetadataSizes = append(writes.MetadataSizes, len(index)+indexGrowth)
		if exists && item.Complete && !item.Damaged {
			return nil
		}
		var checkpoint verificationState
		if _, damaged := s.CatalogDamage[id]; exists && !item.Damaged && !damaged {
			dependencies := make(map[string]Object, len(refs))
			for _, ref := range refs {
				dependencies[ref.ID] = ref
			}
			if saved, _, err := r.verification(id, "", dependencies); err == nil {
				checkpoint = saved
			}
		}
		reuseCheckpoint := checkpoint.CompletedAt > 0
		for _, ref := range refs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, damaged := s.Damage[ref.ID]; repairToken != "" && damaged {
				// A replacement may coexist with the entire damaged object, even
				// when the old file is still present and has the expected length.
				writes.ObjectSizes = append(writes.ObjectSizes, ref.Bytes)
				reuseCheckpoint = false
				continue
			}
			stamp, err := r.objectStamp(ref)
			if errors.Is(err, os.ErrNotExist) {
				writes.ObjectSizes = append(writes.ObjectSizes, ref.Bytes)
			} else if err != nil {
				return err
			}
			if reuseCheckpoint {
				checked, verified := checkpoint.Objects[ref.ID]
				_, damaged := s.Damage[ref.ID]
				reuseCheckpoint = err == nil && verified && !damaged && stamp == checked.Stamp
			}
		}
		if !reuseCheckpoint {
			// A new atomic checkpoint may need room for the journal
			// and its replacement. Each entry holds the ID and stamp.
			const verificationEntry = 384
			verificationSize := 512 + verificationEntry*len(refs)
			writes.MetadataSizes = append(writes.MetadataSizes, verificationSize, verificationSize)
		}
		return nil
	})
	return writes, err
}
