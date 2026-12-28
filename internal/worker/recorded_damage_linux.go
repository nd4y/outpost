package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func (w *Worker) ReplicaDamageStatus(ctx context.Context, domain, id string) (generation.RecordedDamage, error) {
	if !storage.ID(id) {
		return generation.RecordedDamage{}, ErrDenied
	}
	return readReplicaRecord(ctx, w, domain, func(ctx context.Context, root *os.Root, path string, trust generation.Trust, key ed25519.PrivateKey) (generation.RecordedDamage, error) {
		return generation.ReadRecordedDamageAt(ctx, root, path, trust, key, id)
	})
}

// ReplicaMediaStatus uses the enrolled holder and the same volume checks
// as the per-generation damage view. It never requests payload access.
func (w *Worker) ReplicaMediaStatus(ctx context.Context, domain string) (generation.RecordedMedia, error) {
	return readReplicaRecord(ctx, w, domain, generation.ReadRecordedMediaAt)
}

// Keep the read scoped to the same active placement and volume on both sides
// of the replica lock. Discard any result if the worker has lost that scope.
func readReplicaRecord[T any](ctx context.Context, w *Worker, domain string, read func(context.Context, *os.Root, string, generation.Trust, ed25519.PrivateKey) (T, error)) (T, error) {
	var out T
	if !storage.ID(domain) {
		return out, ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return out, err
	}
	raw, err := w.cache.Raw(ctx)
	if err != nil {
		return out, err
	}
	cfg, err := w.cache.Verify(raw)
	if err != nil {
		return out, err
	}
	if err = cfg.Active(time.Now()); err != nil {
		return out, err
	}
	d, ok := cfg.DomainByID(domain)
	if !ok || !slices.Contains(d.Placement.Holders, w.node) {
		return out, ErrDenied
	}
	path := w.relative(filepath.Join(DomainDirectory(w.dir, d.Trust), "replica"))
	report, err := read(ctx, w.root, path, d.Trust, w.cert.PrivateKey.(ed25519.PrivateKey))
	if err != nil {
		return out, err
	}
	latest, err := w.cache.Raw(ctx)
	if err != nil {
		return out, err
	}
	if !bytes.Equal(latest, raw) {
		return out, generation.ErrConflict
	}
	if err = cfg.Active(time.Now()); err != nil {
		return out, err
	}
	if err = w.check(ctx); err != nil {
		return out, err
	}
	return report, nil
}
