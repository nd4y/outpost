package upload

import (
	"context"
	"errors"
	"slices"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// publicationHint belongs to a single Run. Only a full publication attempt
// can arm it. Consuming it even on another miss lets the next full pass
// discover a different loss and revoke that part's acknowledgement.
type publicationHint struct {
	plan string
	part generation.Object
}

func (h *publicationHint) publish(ctx context.Context, j *Journal, b *storage.Backend) error {
	previous := *h
	*h = publicationHint{}
	if j.plan.Profile.ID() != b.Profile().ID() || j.Readback.MaxAgeSeconds != 0 {
		return ErrDenied
	}
	if j.plan.Profile.WriteMode == storage.WebDAVMoveMode {
		return j.publish(ctx, b)
	}

	if previous.plan == j.planID && previous.part.ID != "" && j.tasks[previous.part.ID] {
		if !j.hasPublicationPart(previous.part) {
			return storage.ErrConflict
		}
		// Return this read's exact MissingPart to resetMissingPart. Even an
		// intact response cannot substitute for any part of the full pass.
		if _, err := b.ReadPart(ctx, previous.part); err != nil {
			return err
		}
	}

	err := j.publish(ctx, b)
	var missing *storage.MissingPart
	// Catalog uploads can also fail with MissingPart. They have no payload
	// assignment and require a normal publication retry to create the part.
	if errors.As(err, &missing) && j.tasks[missing.Part.ID] {
		if !j.hasPublicationPart(missing.Part) {
			return storage.ErrConflict
		}
		*h = publicationHint{plan: j.planID, part: missing.Part}
	}
	return err
}

// The journal's task index only stores IDs. Check the signed length as well.
func (j *Journal) hasPublicationPart(part generation.Object) bool {
	for _, blob := range j.plan.Blobs {
		if slices.Contains(blob.Parts, part) {
			return true
		}
	}
	return false
}
