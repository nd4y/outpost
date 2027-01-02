package control

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestCacheAcceptNowReplacesPolicyAcrossHandles(t *testing.T) {
	cache, peer, cfg, key, _ := domainAdmissionFixture(t)
	cfg.Revision++
	raw, err := Sign(cfg, key)
	must(t, err)
	must(t, cache.AcceptNow(t.Context(), raw))
	got, err := peer.Raw(t.Context())
	must(t, err)
	if !bytes.Equal(got, raw) {
		t.Fatal("second handle did not see the exact replacement policy")
	}
}

// WithLock consults Done before taking the lock. Signal that the contender
// has reached the lock while the other handle still owns the transaction.
type cacheAcceptWaiter struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (w *cacheAcceptWaiter) Done() <-chan struct{} {
	w.once.Do(func() { close(w.waiting) })
	return w.Context.Done()
}

func TestCacheAcceptSamplesClockAfterWaiting(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"next-second", nil},
		{"rollback", ErrRollback},
		{"expiry", ErrInactive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, peer, cfg, key, initial := domainAdmissionFixture(t)
			cfg.Revision++
			raw, err := Sign(cfg, key)
			must(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			waiter := &cacheAcceptWaiter{Context: ctx, waiting: make(chan struct{})}
			watermark := initial.Add(time.Second)
			after := watermark
			switch tc.want {
			case ErrRollback:
				after = initial
			case ErrInactive:
				after = time.Unix(cfg.ExpiresUnix, 0)
			}
			advanced := make(chan struct{})
			done := make(chan error, 1)
			calls := 0
			clock := func() time.Time {
				calls++
				select {
				case <-advanced:
					return after
				default:
					t.Error("accept sampled time before the competing admission")
					return initial
				}
			}
			var before []byte
			err = peer.store.WithLock(ctx, func() error {
				state, err := peer.load()
				if err != nil {
					return err
				}
				go func() { done <- cache.accept(waiter, raw, clock) }()
				select {
				case <-waiter.waiting:
				case <-ctx.Done():
					return ctx.Err()
				}
				before, err = peer.observe(&state, watermark)
				close(advanced)
				return err
			})
			must(t, err)
			if err = <-done; !errors.Is(err, tc.want) || calls != 1 {
				t.Fatalf("accept returned %v, want %v, clock samples %d", err, tc.want, calls)
			}
			got, err := peer.store.Read("cache.json")
			must(t, err)
			if tc.want != nil {
				if !bytes.Equal(got, before) {
					t.Fatal("rejected replacement changed the policy or its watermark")
				}
				return
			}
			state, err := peer.load()
			must(t, err)
			if !bytes.Equal(state.Current, raw) || state.ObservedUnix != watermark.Unix() {
				t.Fatal("replacement lost the signed policy or competing watermark")
			}
		})
	}
}
