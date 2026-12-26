package upload

import (
	"context"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// Prepare only local buckets. WithRecord still validates the key, digest and
// size and persists each attempt before making any change at the target.
func (j *Journal) prepareMoveKeys(ctx context.Context, book *storage.MoveBook) error {
	if book == nil {
		return nil
	}
	keys, err := j.movePreparationKeys()
	if err != nil || len(keys) == 0 {
		return err
	}
	return book.PrepareKeys(ctx, keys)
}

// Small single-worker plans use one bounded group. Larger plans retain lazy
// allocation, as do shared plans, audited uploads and targeted repairs.
func (j *Journal) movePreparationKeys() ([]string, error) {
	p := &j.plan
	if p.Profile.WriteMode != storage.WebDAVMoveMode || len(p.Workers) != 1 || j.Readback.MaxAgeSeconds != 0 || p.MissingRepair != nil {
		return nil, nil
	}
	keys := []string{p.Profile.MoveProbeKey(), "layout", "plan-" + p.Operation, "blob-" + p.Generation, "complete-" + p.Generation}
	for _, blob := range p.Blobs {
		if len(keys)+1+len(blob.Parts) > maxProgressBatch {
			return nil, nil
		}
		keys = append(keys, "blob-"+blob.Object.ID)
		for _, part := range blob.Parts {
			keys = append(keys, "part-"+part.ID)
		}
	}

	// PublishChecked stores the signed catalog as a blob in its own right.
	// Avoid hashing or allocating a part map if it cannot fit in this group.
	if len(p.Catalog) > (maxProgressBatch-len(keys))*p.Profile.MaxObjectBytes {
		return nil, nil
	}
	ref := generation.Object{ID: p.Generation, Bytes: len(p.Catalog)}
	catalog, err := storage.Describe(ref, p.Catalog, p.Profile.MaxObjectBytes)
	if err != nil {
		return nil, err
	}
	for _, part := range catalog.Parts {
		keys = append(keys, "part-"+part.ID)
	}
	return keys, nil
}
