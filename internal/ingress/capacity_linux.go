package ingress

import (
	"context"
	"encoding/json"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
)

func (s *Session) checkPublication(ctx context.Context, raw []byte, refs []generation.Object) error {
	if s.admitPublication == nil || s.state.Complete {
		return nil
	}
	id := generation.Hash(raw)
	if s.estimatedCatalog == id {
		return nil
	}
	writes, err := s.replica.EstimateIngressPublication(ctx, raw, refs)
	if err != nil {
		return err
	}
	var peak diskbudget.Peak
	for _, size := range writes.ObjectSizes {
		peak.Data += diskbudget.WriteCharge(size)
	}
	for _, size := range writes.MetadataSizes {
		peak.Spool += diskbudget.WriteCharge(size)
	}
	stagedBytes, stagedObjects := s.bytes, len(s.refs)
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !s.has(ref) {
			stagedBytes += int64(ref.Bytes)
			stagedObjects++
			peak.Data += diskbudget.WriteCharge(ref.Bytes)
		}
	}
	if stagedBytes > s.intent.MaxBytes || stagedObjects > s.intent.MaxObjects {
		return statefile.ErrCapacity
	}
	if err := s.checkReceiptPeak(ctx, peak, len(raw)); err != nil {
		return err
	}
	s.estimatedCatalog = id
	return nil
}

// Recheck only the unpublished metadata after object verification. The
// previous scan can span many batches. Repeating it on every staged object
// would rescan the entire catalog for each transfer.
func (s *Session) checkFinalPeak(ctx context.Context, indexBytes int) error {
	if s.admitPublication == nil || s.state.Complete {
		return nil
	}
	peak := diskbudget.Peak{Spool: diskbudget.WriteCharge(indexBytes + 512)}
	for _, size := range generation.PublicationJournalWrites() {
		peak.Spool += diskbudget.WriteCharge(size)
	}
	return s.checkReceiptPeak(ctx, peak, len(s.state.Catalog))
}

func (s *Session) checkReceiptPeak(ctx context.Context, peak diskbudget.Peak, catalogBytes int) error {
	// Existing staging remains charged until the full replica is accepted
	// and acknowledged. Budget one session rewrite including its receipt.
	state, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	size := len(state) + MaxReceiptDocument
	if len(s.state.Catalog) == 0 {
		size += catalogBytes
	}
	if size > maxSessionDocument {
		return statefile.ErrCapacity
	}
	peak.Spool += diskbudget.WriteCharge(size)
	return s.admitPublication(ctx, peak)
}
