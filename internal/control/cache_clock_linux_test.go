package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestCacheLiveAdmissionChecksClockUnderLock(t *testing.T) {
	ctx := t.Context()
	cfg, key := configFixture(t)
	dir := filepath.Join(teststore.Root(t), "cache")
	cache, err := OpenCache(dir, cfg.Node, key.Public().(ed25519.PublicKey), true)
	must(t, err)
	defer cache.Close()
	peer, err := OpenCache(dir, cfg.Node, key.Public().(ed25519.PublicKey), false)
	must(t, err)
	defer peer.Close()
	signed, err := Sign(cfg, key)
	must(t, err)
	now := time.Now()
	must(t, cache.Accept(ctx, signed, now))
	current, err := cache.CurrentNow(ctx)
	must(t, err)
	if current.Revision != cfg.Revision {
		t.Fatal("live lookup lost the current revision")
	}
	// Model an earlier admission advancing the watermark while this one
	// was waiting. Never clamp a genuine clock regression to the watermark.
	later := now.Add(30 * time.Second)
	_, err = cache.Current(ctx, later)
	must(t, err)
	calls := 0
	observe := func(c Config, raw []byte) error {
		if c.Revision != cfg.Revision || !bytes.Equal(raw, signed) {
			t.Fatal("selected a different policy")
		}
		calls++
		return nil
	}
	if err = cache.WithCurrent(ctx, now, observe); !errors.Is(err, ErrRollback) {
		t.Fatal("stale supplied clock accepted", err)
	}
	sampled := 0
	clock := func() time.Time {
		sampled++
		// An independent handle to this store cannot be acquired while the clock is sampled.
		probe, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if err := peer.store.WithLock(probe, func() error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("clock outside the serialized transaction", err)
		}
		return later.Add(time.Second)
	}
	must(t, cache.withCurrent(ctx, clock, observe))
	if err = cache.withCurrent(ctx, func() time.Time { return later }, observe); !errors.Is(err, ErrRollback) {
		t.Fatal("real rollback allowed", err)
	}
	if err = cache.withCurrent(ctx, func() time.Time { return time.Unix(cfg.ExpiresUnix, 0) }, observe); !errors.Is(err, ErrInactive) {
		t.Fatal("expired grant allowed", err)
	}
	if calls != 1 || sampled != 1 {
		t.Fatal("admission or clock sampled more than once", calls, sampled)
	}
}
