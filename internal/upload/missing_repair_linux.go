package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

var errRepairNeedsAudit = errors.New("another missing part requires a separate audit")

// repairMissingPart never republishes the catalog or writes a second payload.
// The original marker and exact catalog must still be readable.
func (j *Journal) repairMissingPart(ctx context.Context, source *generation.Replica, b *storage.Backend, key ed25519.PrivateKey) error {
	if j.Readback.MaxAgeSeconds != 0 {
		return ErrDenied
	}
	tasks, err := j.plan.Tasks()
	if err != nil {
		return err
	}
	for _, task := range tasks {
		if task.Part.ID != j.plan.MissingRepair.Part {
			continue
		}
		// Scope this guard to the repair. Conditional creation, probes and
		// MOVE each issue multiple requests, including their own retries.
		guarded := storage.WithWriteCheck(ctx, j.BeforeRepairWrite)
		if err = j.restorePart(guarded, source, b, key, task); err != nil {
			return err
		}
		err = j.verifyComplete(ctx, b, nil)
		if storage.Missing(err) {
			// Only a separate observation can authorize another part. A
			// missing descriptor or a delayed read of this part is not one.
			var other *storage.MissingPart
			if errors.As(err, &other) && other.Part.ID != task.Part.ID {
				return errors.Join(storage.ErrUnavailable, errRepairNeedsAudit, err)
			}
			return errors.Join(storage.ErrUnavailable, err)
		}
		return err
	}
	return ErrDenied
}

// A stored missing-part observation can outlive its remote descriptors.
// Tasks deduplicates parts, so check every object that shares this part.
func (j *Journal) checkRepairTarget(ctx context.Context, b *storage.Backend, part generation.Object) error {
	raw, err := b.Catalog(ctx, j.plan.Generation, j.authority.Generation)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, j.plan.Catalog) {
		return storage.ErrIntegrity
	}
	for _, blob := range j.plan.Blobs {
		if slices.Contains(blob.Parts, part) {
			if err := checkDescriptor(ctx, b, blob); err != nil {
				return err
			}
		}
	}
	return nil
}

func (j *Journal) restorePart(ctx context.Context, source *generation.Replica, b *storage.Backend, key ed25519.PrivateKey, task Task) error {
	for {
		_, err := b.ReadPart(ctx, task.Part)
		if !storage.Missing(err) {
			return err
		}
		round, end := j.plan.round(time.Now())
		if j.plan.owner(task.Part.ID, round) != j.worker {
			if err := sleep(ctx, time.Until(end)); err != nil {
				return err
			}
			continue
		}
		// Probe and validate source bytes before spending the assignment slot.
		data, err := source.ReadObject(ctx, j.plan.Generation, task.Object)
		if err != nil {
			return err
		}
		last := task.Offset + task.Part.Bytes
		if task.Offset < 0 || last > len(data) || storage.Hash(data[task.Offset:last]) != task.Part.ID {
			return storage.ErrIntegrity
		}
		// Probe itself can write. Recheck on every attempt, including after
		// waiting for another worker or crossing a claim deadline.
		if err = j.checkRepairTarget(ctx, b, task.Part); err != nil {
			return err
		}
		if err = b.Probe(ctx); err != nil {
			return err
		}
		err = j.beginPart(ctx, task.Part.ID, round)
		if err != nil {
			return err
		}
		// Probe, source validation and local fsync spend no remote lease.
		// A changed assignment must be checked before the first claim/write.
		round, end = j.plan.round(time.Now())
		if j.plan.owner(task.Part.ID, round) != j.worker {
			continue
		}
		bounded, stop := context.WithDeadline(ctx, end)
		err = claim(bounded, b, j, task.Part, round, end, key)
		if err == nil {
			err = b.PutPart(bounded, task.Part, data[task.Offset:last])
		}
		if err == nil {
			err = j.donePart(ctx, task.Part.ID, round, int64(task.Part.Bytes))
		}
		stop()
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return err
		}
	}
}
