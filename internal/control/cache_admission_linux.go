package control

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// DomainAdmission binds a short-lived operation to immutable signed policy.
// permits may check only static facts about that operation. It runs on first
// use and when the retained file changes. The action runs under the cache
// lock on every admission and must check any live state (attempt, pause,
// independent grants). Neither callback may re-enter the cache or perform
// network I/O.
func (c *Cache) DomainAdmission(domain string, permits func(Config) bool) func(context.Context, func(context.Context) error) error {
	return c.domainAdmission(domain, permits, time.Now)
}

func (c *Cache) domainAdmission(domain string, permits func(Config) bool, clock func() time.Time) func(context.Context, func(context.Context) error) error {
	// Keep no aliases to the Config passed to permits. The digest covers
	// the entire file, including the clock and the retained authority fence.
	// Each guard belongs to a single attempt. The cache lock serializes it.
	var previous cacheState
	var digest string
	var from, until int64
	return func(ctx context.Context, action func(context.Context) error) error {
		return c.store.WithLock(ctx, func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			raw, err := c.store.Read("cache.json")
			if err != nil {
				return err
			}
			hash := storage.Hash(raw)
			s, start, end := previous, from, until
			var cfg Config
			changed := hash != digest
			if changed {
				s, cfg, err = checkCacheBytes(raw, c.node, c.owner)
				if err != nil {
					return err
				}
				if s.ObservedUnix < previous.ObservedUnix {
					return ErrRollback
				}
				start, end = cfg.NotBefore, cfg.DomainDeadlineUnix(domain)
			}
			now := clock()
			written, err := c.observe(&s, now)
			if err != nil {
				return err
			}
			if end == 0 || now.Unix() < start || now.Unix() >= end {
				return ErrInactive
			}
			if changed && (permits == nil || !permits(cfg)) {
				return ErrInactive
			}
			if written != nil {
				hash = storage.Hash(written)
			}
			previous, digest, from, until = s, hash, start, end
			active, cancel := context.WithDeadline(ctx, time.Unix(end, 0))
			defer cancel()
			if err = active.Err(); err != nil {
				return err
			}
			return action(active)
		})
	}
}
