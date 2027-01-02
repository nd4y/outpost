package storage

import (
	"context"
	"errors"
	"os"
	"slices"
)

// PrepareKeys prepares only the buckets. WithRecord still binds and checks
// each key, digest and size before allocating an attempt or writing remotely.
func (b *MoveBook) PrepareKeys(ctx context.Context, keys []string) error {
	if len(keys) == 0 || len(keys) > 32 {
		return ErrDenied
	}
	prefixes := make([]string, 0, len(keys))
	for _, key := range keys {
		if !safeName(key, 170) {
			return ErrDenied
		}
		prefix := Hash([]byte(key))[:3]
		if !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	return b.store.WithLock(ctx, func() error {
		if err := b.guard(ctx); err != nil {
			return err
		}
		h, err := b.header()
		if err != nil {
			return err
		}

		// Check the entire group before changing the header. Even an empty
		// on-disk bucket needs a corresponding durable allocation intent.
		var pending []string
		var missing []moveBucket
		newIntent := false
		for _, prefix := range prefixes {
			bucket, err := b.readBucket(prefix)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			switch h.Buckets[prefix] {
			case "READY":
				if err != nil {
					return err
				}
				continue
			case "ALLOCATING":
				if len(bucket.Records) != 0 {
					return ErrConflict
				}
			case "":
				if err == nil {
					return ErrConflict
				}
				h.Buckets[prefix] = "ALLOCATING"
				newIntent = true
			default:
				return ErrConflict
			}
			pending = append(pending, prefix)
			if err != nil {
				missing = append(missing, bucket)
			}
		}
		if len(pending) == 0 {
			return b.guard(ctx)
		}
		if newIntent {
			if err := b.persist(ctx, "book.json", h, "move-bucket-intent"); err != nil {
				return err
			}
		}
		for _, bucket := range missing {
			name := "bucket-" + bucket.Prefix + ".json"
			// Never overwrite a file that appeared after the preflight.
			if _, err := b.store.Read(name); err == nil {
				return ErrConflict
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := b.persist(ctx, name, bucket, "move-bucket-created"); err != nil {
				return err
			}
		}
		// A crash before this last header write leaves only ALLOCATING
		// entries with absent or empty buckets, also resumable by WithRecord.
		for _, prefix := range pending {
			bucket, err := b.readBucket(prefix)
			if err != nil {
				return err
			}
			if len(bucket.Records) != 0 {
				return ErrConflict
			}
			h.Buckets[prefix] = "READY"
		}
		return b.persist(ctx, "book.json", h, "move-bucket-ready")
	})
}
