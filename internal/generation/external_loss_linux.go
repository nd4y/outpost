package generation

import (
	"bytes"
	"context"
)

const ExternalLossAssessmentFormat = "outpost-external-loss-assessment-1"

// ExternalLossReader reads an explicitly declared target. A target first
// needs to return the same completed, signed catalog as the private anchor.
// The reader cannot supply additional IDs to probe.
type ExternalLossReader struct {
	Target   string
	Catalog  func(context.Context, string, Trust) ([]byte, error)
	ReadBlob func(context.Context, Object) ([]byte, error)
}

// AssessExternalLoss resolves local gaps with verified external objects.
// A positive read is evidence about the bytes at the time of this check.
// No live HTTP result can establish permanent absence.
func AssessExternalLoss(ctx context.Context, expected string, catalog []byte, trust Trust, local []LossView, readers []ExternalLossReader) (LossAssessment, error) {
	views, ok := externalViews(local, readers)
	if !ok {
		return LossAssessment{}, ErrInvalid
	}
	return assessLoss(ctx, expected, catalog, trust, views, readers)
}

func externalViews(local []LossView, readers []ExternalLossReader) ([]LossView, bool) {
	if len(readers) == 0 || len(readers) > MaxLossViews || len(local) > MaxLossViews-len(readers) {
		return nil, false
	}
	views := make([]LossView, len(local), len(local)+len(readers))
	copy(views, local)
	for _, reader := range readers {
		if reader.Catalog == nil || reader.ReadBlob == nil {
			return nil, false
		}
		views = append(views, LossView{Holder: reader.Target})
	}
	// The shared validator rejects repeated identities across both groups.
	return views, validLossViews(views)
}

func probeExternalGaps(ctx context.Context, readers []ExternalLossReader, expected string, catalog []byte, trust Trust, ids []string, refs map[string]Object, opened []*heldLossView, local []LossView, results []LossViewAssessment, present map[string]bool) error {
	// These observations suppress unnecessary remote requests only. Local
	// evidence is admitted again after all network reads have finished.
	needed := make(map[string]bool, len(ids))
	for _, id := range ids {
		needed[id] = true
	}
	for i, held := range opened {
		if err := ctx.Err(); err != nil {
			return err
		}
		if held == nil || !held.current(local[i].Directory, expected, catalog) {
			continue
		}
		for j, probe := range held.probes {
			if probe == lossPresent {
				delete(needed, ids[j])
			}
		}
	}
	for i, reader := range readers {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := &results[i]
		*result = LossViewAssessment{Holder: reader.Target, External: true, State: "NOT_NEEDED"}
		if len(needed) == 0 {
			continue
		}
		result.State = "UNAVAILABLE"
		matches := func() bool {
			raw, err := reader.Catalog(ctx, expected, trust)
			return err == nil && bytes.Equal(raw, catalog)
		}
		if !matches() {
			continue
		}
		var verified []string
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !needed[id] {
				continue
			}
			ref := refs[id]
			data, err := reader.ReadBlob(ctx, ref)
			if err == nil && len(data) == ref.Bytes && Hash(data) == id {
				verified = append(verified, id)
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Discard this target's provisional reads if it no longer returns
		// the admitted checkpoint. An independent next reader may still help.
		if !matches() {
			continue
		}
		result.State = "CHECKPOINT_ADMITTED"
		result.ObjectsRead = len(verified)
		for _, id := range verified {
			present[id] = true
			delete(needed, id)
		}
	}
	return ctx.Err()
}
