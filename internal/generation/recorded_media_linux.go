package generation

import (
	"context"
	"crypto/ed25519"
	"os"
)

const RecordedMediaFormat = "outpost-replica-media-status-1"

// RecordedMedia is an observation about this domain on this replica. A byte
// mismatch warrants investigation, but does not diagnose device failure.
// Active and completed describe the repair lifecycle. The two origin counts
// describe recorded repair intents, including intents still active.
type RecordedMedia struct {
	Format                   string `json:"format"`
	State                    string `json:"state"`
	Active                   int    `json:"active"`
	Completed                int    `json:"completed"`
	Mismatches               int    `json:"mismatches"`
	Missing                  int    `json:"missing"`
	LastDetectedUnix         int64  `json:"lastDetectedUnix"`
	LastMismatchDetectedUnix int64  `json:"lastMismatchDetectedUnix"`
	SignedIndex              bool   `json:"signedIndex"`
}

// ReadRecordedMediaAt projects durable incident evidence under a single
// validated index read. Successful repairs retain their original observation.
// An unreadable index must never produce a clean-looking report.
func ReadRecordedMediaAt(ctx context.Context, root *os.Root, path string, trust Trust, key ed25519.PrivateKey) (RecordedMedia, error) {
	var out RecordedMedia
	err := withRecordedIndex(ctx, root, path, trust, key, func(_ *Replica, s state) error {
		out = RecordedMedia{Format: RecordedMediaFormat, State: "NO_RECORDED_EVIDENCE", SignedIndex: s.IndexNode != "", Active: len(s.Damage) + len(s.CatalogDamage)}
		for _, group := range []map[string]DamageRecord{s.Damage, s.CatalogDamage} {
			for _, item := range group {
				out.LastDetectedUnix = max(out.LastDetectedUnix, item.DetectedUnix)
			}
		}
		for _, group := range []map[string]RepairRecord{s.Repairs, s.CatalogRepairs} {
			for _, item := range group {
				if item.CompletedUnix != 0 {
					out.Completed++
				}
				if item.Missing {
					out.Missing++
				} else {
					out.Mismatches++
					out.LastMismatchDetectedUnix = max(out.LastMismatchDetectedUnix, item.DetectedUnix)
				}
				out.LastDetectedUnix = max(out.LastDetectedUnix, item.DetectedUnix)
			}
		}
		switch {
		case out.Mismatches > 0:
			out.State = "MEDIA_SUSPECTED"
		case out.Active > 0 || out.Missing > 0:
			out.State = "REVIEW_REQUIRED"
		}
		return ctx.Err()
	})
	if err != nil {
		return RecordedMedia{}, err
	}
	return out, nil
}
