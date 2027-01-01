package worker

import (
	"context"
	"crypto/ed25519"
	"os"

	"github.com/nd4y/outpost/internal/generation"
)

// ReplicaPublicationStatus reads a recorded publication on the local holder
// for the requested index revision.
func (w *Worker) ReplicaPublicationStatus(ctx context.Context, domain string, revision uint64) (generation.PublicationRecord, error) {
	if revision == 0 {
		return generation.PublicationRecord{}, ErrDenied
	}
	return readReplicaRecord(ctx, w, domain, func(ctx context.Context, root *os.Root, path string, trust generation.Trust, key ed25519.PrivateKey) (generation.PublicationRecord, error) {
		record, err := generation.ReadRecordedPublicationAt(ctx, root, path, trust, key, revision)
		if err != nil {
			return generation.PublicationRecord{}, err
		}
		if record.Target != w.node || record.Revision != revision {
			return generation.PublicationRecord{}, generation.ErrConflict
		}
		return record, nil
	})
}
