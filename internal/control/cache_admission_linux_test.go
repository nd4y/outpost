package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

func domainAdmissionFixture(t *testing.T) (*Cache, *Cache, Config, ed25519.PrivateKey, time.Time) {
	t.Helper()
	cfg, key := configFixture(t)
	cfg.Domains[0].OfflineUntilUnix = cfg.ExpiresUnix - 1800
	dir := filepath.Join(teststore.Root(t), "cache")
	owner := key.Public().(ed25519.PublicKey)
	cache, err := OpenCache(dir, cfg.Node, owner, true)
	must(t, err)
	t.Cleanup(func() { must(t, cache.Close()) })
	raw, err := Sign(cfg, key)
	must(t, err)
	now := time.Now().Add(-5 * time.Second).Truncate(time.Second)
	must(t, cache.Accept(t.Context(), raw, now))
	other, err := OpenCache(dir, cfg.Node, owner, false)
	must(t, err)
	t.Cleanup(func() { must(t, other.Close()) })
	return cache, other, cfg, key, now
}

func TestCacheDomainAdmissionReusesOnlyUnchangedState(t *testing.T) {
	ctx := t.Context()
	cache, other, cfg, key, now := domainAdmissionFixture(t)
	domain := cfg.Domains[0].Trust.Domain
	until := time.Unix(cfg.Domains[0].OfflineUntilUnix, 0)
	checks, calls := 0, 0
	admit := cache.domainAdmission(domain, func(current Config) bool {
		checks++
		return current.Revision == cfg.Revision
	}, func() time.Time { return now })
	action := func(number int, until time.Time) func(context.Context) error {
		return func(active context.Context) error {
			calls++
			deadline, ok := active.Deadline()
			if calls != number || !ok || !deadline.Equal(until) {
				t.Fatal("wrong action or admission deadline", calls, number, deadline)
			}
			return active.Err()
		}
	}
	must(t, admit(ctx, action(1, until)))
	must(t, admit(ctx, action(2, until)))
	now = now.Add(time.Second)
	must(t, admit(ctx, action(3, until)))
	shorter := until.Add(-time.Minute)
	short, cancel := context.WithDeadline(ctx, shorter)
	must(t, admit(short, action(4, shorter)))
	cancel()
	if err := admit(short, action(5, shorter)); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request admitted", err)
	}
	state, err := other.load()
	must(t, err)
	if state.ObservedUnix != now.Unix() || checks != 1 || calls != 4 {
		t.Fatal("own clock update lost the watermark or repeated policy validation", checks, calls)
	}

	// A second process can replace the policy between writes. Its new
	// revision is active, but the original attempt does not authorize it.
	next := cfg
	next.Revision++
	raw, err := Sign(next, key)
	must(t, err)
	must(t, other.Accept(ctx, raw, now))
	if err := admit(ctx, action(5, until)); !errors.Is(err, ErrInactive) || checks != 2 || calls != 4 {
		t.Fatal("admission reused an obsolete decision", err, checks, calls)
	}
	fresh := cache.DomainAdmission(domain, func(c Config) bool { return c.Revision == next.Revision })
	must(t, fresh(ctx, action(5, until)))
	if calls != 5 {
		t.Fatal("current policy did not admit its own action")
	}
}

func TestCacheDomainAdmissionChecksClockAndFence(t *testing.T) {
	ctx := t.Context()
	cache, other, cfg, _, now := domainAdmissionFixture(t)
	domain := cfg.Domains[0].Trust.Domain
	admit := cache.domainAdmission(domain, func(Config) bool { return true }, func() time.Time { return now })
	run := func(active context.Context) error { return active.Err() }
	reject := func(want error) {
		t.Helper()
		err := admit(ctx, func(context.Context) error {
			t.Fatal("inadmissible policy reached the protected action")
			return nil
		})
		if !errors.Is(err, want) {
			t.Fatal("unexpected admission result", err, want)
		}
	}
	must(t, admit(ctx, run))
	now = now.Add(-time.Second)
	reject(ErrRollback)
	now = now.Add(time.Second)
	must(t, admit(ctx, run))
	_, err := other.Current(ctx, now.Add(time.Second))
	must(t, err)
	reject(ErrRollback)
	now = now.Add(time.Second)
	must(t, admit(ctx, run))

	// A stale copy of the file cannot move an existing guard's clock back,
	// even when the supplied time would allow that copy in isolation.
	state, err := other.load()
	must(t, err)
	save := func(s cacheState) {
		t.Helper()
		must(t, other.store.WithLock(ctx, func() error { return other.save(s) }))
	}
	stale := state
	stale.ObservedUnix--
	save(stale)
	reject(ErrRollback)
	save(state)
	must(t, admit(ctx, run))

	// Keep the signed Current bytes and the clock unchanged. The retained
	// authority floor alone now contradicts that policy.
	original := state.Authorities[domain]
	advanced := original
	advanced.Trust.Epoch++
	state.Authorities[domain] = advanced
	save(state)
	raw, err := cache.store.Read("cache.json")
	must(t, err)
	var stored cacheState
	must(t, json.Unmarshal(raw, &stored))
	if !bytes.Equal(state.Current, stored.Current) || state.ObservedUnix != stored.ObservedUnix {
		t.Fatal("ledger setup changed the signed policy")
	}
	reject(ErrRollback)
	state.Authorities[domain] = original
	save(state)

	now = time.Unix(cfg.Domains[0].OfflineUntilUnix-1, 0)
	must(t, admit(ctx, run))
	now = now.Add(time.Second)
	must(t, cfg.Active(now))
	reject(ErrInactive)
	now = time.Unix(cfg.ExpiresUnix, 0)
	reject(ErrInactive)
}
