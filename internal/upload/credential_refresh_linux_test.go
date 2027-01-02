package upload

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func refreshTestProfile() storage.Profile {
	return storage.Profile{
		Kind: "webdav", Endpoint: "https://example.invalid/objects", Namespace: storage.Hash([]byte("refresh")),
		MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 10, Attempts: 1,
		TimeoutMillis: 3000, CredentialScope: "namespace", NoDelete: true,
	}
}

func refreshTestBackend(p storage.Profile, expiry time.Time) (*storage.Backend, error) {
	return storage.New(p, storage.Credentials{
		Access: "test-worker", Secret: "ephemeral-test-secret", ExpiresUnix: expiry.Unix(),
	}, nil)
}

func TestBackendSlotRefreshesOnceAtCredentialExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := newBackendSlot()
		defer slot.close()
		p := refreshTestProfile()
		expiry := time.Unix(time.Now().Unix()+60, 0)
		next := expiry.Add(time.Minute)
		at := expiry.Add(-time.Nanosecond)
		now := func() time.Time { return at }
		release := make(chan struct{})
		var calls atomic.Int32
		resolve := func(_ context.Context, requested storage.Profile) (*storage.Backend, error) {
			if requested != p {
				return nil, storage.ErrDenied
			}
			if calls.Add(1) == 1 {
				return refreshTestBackend(p, expiry)
			}
			<-release
			return refreshTestBackend(p, next)
		}
		ctx := t.Context()
		old, err := slot.get(ctx, p, resolve, now)
		must(t, err)
		reused, err := slot.get(ctx, p, resolve, now)
		must(t, err)
		if old == nil || old != reused || old.CredentialExpiry().Unix() != expiry.Unix() || calls.Load() != 1 {
			t.Fatal("live credentials were not reused")
		}

		// Hold the refresh open until both callers have reached the slot.
		at = expiry
		type result struct {
			backend *storage.Backend
			err     error
		}
		results := make(chan result, 2)
		for range 2 {
			go func() {
				b, err := slot.get(ctx, p, resolve, now)
				results <- result{b, err}
			}()
		}
		synctest.Wait()
		inFlight, returned := calls.Load(), len(results)
		close(release)
		first, second := <-results, <-results
		must(t, first.err)
		must(t, second.err)
		if inFlight != 2 || returned != 0 || calls.Load() != 2 {
			t.Fatalf("refresh calls including initial resolution: blocked=%d returned=%d total=%d", inFlight, returned, calls.Load())
		}
		b := first.backend
		if b == nil || b == old || b != second.backend || b.Profile() != p || b.CredentialExpiry().Unix() != next.Unix() {
			t.Fatal("attempts did not share the refreshed backend")
		}
	})
}

func TestBackendSlotRejectsForeignAndExpiredReplacements(t *testing.T) {
	slot := newBackendSlot()
	defer slot.close()
	p := refreshTestProfile()
	other := p
	other.Namespace = storage.Hash([]byte("foreign"))
	expiry := time.Unix(time.Now().Unix()+60, 0)
	at := expiry.Add(-time.Second)
	now := func() time.Time { return at }
	calls := 0
	target, until := p, expiry
	resolve := func(context.Context, storage.Profile) (*storage.Backend, error) {
		calls++
		return refreshTestBackend(target, until)
	}
	ctx := t.Context()
	_, err := slot.get(ctx, p, resolve, now)
	must(t, err)
	denied := func(requested storage.Profile, wantCalls int) {
		t.Helper()
		b, err := slot.get(ctx, requested, resolve, now)
		if b != nil || (!errors.Is(err, ErrDenied) && !errors.Is(err, storage.ErrDenied)) || calls != wantCalls {
			t.Fatalf("unexpected admission: backend=%t err=%v calls=%d want=%d", b != nil, err, calls, wantCalls)
		}
	}
	denied(other, 1)
	at = expiry.Add(time.Second)
	target, until = other, expiry.Add(time.Minute)
	denied(p, 2)
	target, until = p, expiry
	if stale, err := slot.get(ctx, p, resolve, now); stale != nil || !errors.Is(err, storage.ErrCredentialsExpired) || calls != 3 {
		t.Fatal("stale local credential blocked refresh", err)
	}
	until = expiry.Add(time.Minute)
	b, err := slot.get(ctx, p, resolve, now)
	must(t, err)
	if b == nil || b.Profile() != p || b.CredentialExpiry().Unix() != until.Unix() || calls != 4 {
		t.Fatal("failed replacements poisoned the slot")
	}
}

func TestBackendSlotCancellationSkipsResolver(t *testing.T) {
	slot := newBackendSlot()
	defer slot.close()
	p := refreshTestProfile()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resolve := func(context.Context, storage.Profile) (*storage.Backend, error) {
		t.Fatal("cancelled attempt resolved credentials")
		return nil, storage.ErrDenied
	}
	if b, err := slot.get(ctx, p, resolve, time.Now); b != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("slot ignored cancellation", err)
	}
}

func TestBackendSlotRefreshPreservesRetryAfter(t *testing.T) {
	target := teststore.New(t, teststore.Options{
		Kind: "webdav", Namespace: storage.Hash([]byte(t.Name())),
		Before: func(w http.ResponseWriter, _ *http.Request, _, _ string, _ []byte) bool {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		},
	})
	p := profile(target)
	p.Attempts = 1
	slot := newBackendSlot()
	defer slot.close()
	at := time.Now()
	now := func() time.Time { return at }
	expiry := time.Unix(at.Unix()+60, 0)
	horizon := expiry.Add(3 * time.Minute)
	ctx := storage.WithRetryHorizon(t.Context(), horizon)
	until := expiry
	resolve := func(_ context.Context, p storage.Profile) (*storage.Backend, error) {
		return storage.New(p, storage.Credentials{
			Access: "test-worker", Secret: target.Options.Logins["test-worker"].Secret, ExpiresUnix: until.Unix(),
		}, target.Roots)
	}
	old, err := slot.get(ctx, p, resolve, now)
	must(t, err)
	if _, err = old.Get(ctx, "throttle"); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatal("expected provider throttle", err)
	}
	retry := old.NextRequest()
	if retry.Before(at.Add(120*time.Second)) || retry.After(horizon) {
		t.Fatal("throttle did not outlive the first credential", retry)
	}
	at, until = expiry, horizon
	fresh, err := slot.get(ctx, p, resolve, now)
	must(t, err)
	if fresh == nil || fresh.CredentialExpiry().Unix() != horizon.Unix() || !fresh.NextRequest().Equal(retry) || target.Snapshot().Requests != 1 {
		t.Fatal("refresh lost the original target cooldown")
	}
}

func TestQueueProviderForbiddenBlocksWithoutCredentialRefresh(t *testing.T) {
	if code, retry := queueError(storage.ErrCredentialsExpired); code == "AUTH" || !retry {
		t.Fatal("local credential expiry must allow a new attempt")
	}
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := fixtureBytes(t, 4096)
			var refusals, calls atomic.Int32
			target := f.server(t, kind, 0, func(w http.ResponseWriter, _ *http.Request, _, _ string, _ []byte) bool {
				refusals.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return true
			})
			normal := f.resolve(t, target)
			resolve := func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
				calls.Add(1)
				return normal(ctx, p)
			}
			q, _ := queueFor(t, f, queueLimits())
			raw := changePlan(t, f, f.plan(t, target, 1, 1000), func(p *Plan) {
				p.StartMillis = time.Now().Add(-time.Second).UnixMilli()
			})
			op := planOperation(t, raw, f.authority)
			must(t, q.Enqueue(t.Context(), f.replicas[0], raw))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := q.Run(ctx, f.replicas[0], resolve, f.keys[0]); !errors.Is(err, ErrBlocked) {
				t.Fatal("provider denial did not block the queue", err)
			}
			state, err := q.Status(t.Context())
			must(t, err)
			job := state.Jobs[op]
			if job.Phase != "BLOCKED" || job.ErrorCode != "AUTH" || job.Attempts != 1 || job.Receipt != nil {
				t.Fatalf("unexpected denial state: phase=%s code=%s attempts=%d", job.Phase, job.ErrorCode, job.Attempts)
			}
			if calls.Load() != 1 || refusals.Load() != 1 || target.Snapshot().Requests != 1 {
				t.Fatalf("provider denial retried: resolutions=%d refusals=%d", calls.Load(), refusals.Load())
			}
			source, err := f.replicas[0].Status(t.Context())
			must(t, err)
			if _, ok := source.Pins[q.pin(op)]; !ok {
				t.Fatal("blocked upload released the source pin")
			}
		})
	}
}

func TestQueueWaitsForReplacementOfExpiredLocalKey(t *testing.T) {
	f := fixtureBytes(t, 4096)
	target := f.server(t, "webdav", 0, nil)
	healthy := f.resolve(t, target)
	q, _ := queueFor(t, f, queueLimits())
	raw := f.plan(t, target, 1, 1000)
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(t.Context(), f.replicas[0], raw))
	var calls atomic.Int32
	resolve := func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		if calls.Add(1) == 1 {
			id := f.workers[0].ID
			return storage.New(p, storage.Credentials{Access: id, Secret: target.Options.Logins[id].Secret, ExpiresUnix: time.Now().Unix() - 1}, target.Roots)
		}
		if target.Snapshot().Requests != 0 {
			return nil, storage.ErrDenied
		}
		return healthy(ctx, p)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	must(t, q.Run(ctx, f.replicas[0], resolve, f.keys[0]))
	state, err := q.Status(t.Context())
	must(t, err)
	job := state.Jobs[op]
	if calls.Load() != 2 || job.Phase != "COMPLETE" || job.Receipt == nil || job.Attempts < 2 || job.ErrorCode != "" {
		t.Fatalf("replacement failed: calls=%d phase=%s attempts=%d", calls.Load(), job.Phase, job.Attempts)
	}
}

func TestQueueRefreshesCredentialsDuringUpload(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	target := f.server(t, "webdav", 0, nil)
	limits := queueLimits()
	limits.AttemptMillis = 30000
	q, _ := queueFor(t, f, limits)
	raw := changePlan(t, f, f.plan(t, target, 1, 60000), func(p *Plan) {
		p.StartMillis = time.Now().Add(-time.Second).UnixMilli()
		p.ExpiresUnix = time.Now().Add(2 * time.Minute).Unix()
	})
	op := planOperation(t, raw, f.authority)
	source := f.replicas[0]
	must(t, q.Enqueue(t.Context(), source, raw))

	// One job, with successive attempts joined by Run. Let a slow first
	// transfer retry until the target has actually committed a part.
	var expiry time.Time
	var calls, pausedAt, parts int
	healthy := f.resolve(t, target)
	resolve := func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		calls++
		if pausedAt != 0 {
			pins, err := source.Status(ctx)
			if err != nil {
				return nil, err
			}
			if _, ok := pins.Pins[q.pin(op)]; !ok || time.Now().Before(expiry) {
				return nil, storage.ErrDenied
			}
			return healthy(ctx, p)
		}
		expiry = time.Unix(time.Now().Unix()+int64(min(3*calls, 12)), 0)
		id := f.workers[0].ID
		return storage.New(p, storage.Credentials{
			Access: id, Secret: target.Options.Logins[id].Secret, ExpiresUnix: expiry.Unix(),
		}, target.Roots)
	}
	q.Guard = func(ctx context.Context) error {
		if pausedAt == 0 {
			if n := len(target.Snapshot().Events); n > 0 {
				pausedAt, parts = calls, n
				// Wait between parts, outside the HTTP request deadline.
				return sleep(ctx, time.Until(expiry))
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	must(t, q.Run(ctx, source, resolve, f.keys[0]))
	state, err := q.Status(t.Context())
	must(t, err)
	job := state.Jobs[op]
	if pausedAt == 0 || calls <= pausedAt || job.Attempts < 2 || len(target.Snapshot().Events) <= parts {
		t.Fatalf("no progress across rotation: paused at resolution %d, resolutions=%d attempts=%d", pausedAt, calls, job.Attempts)
	}
	if job.Phase != "COMPLETE" || job.ErrorCode != "" || job.CleanupPending || job.Receipt == nil ||
		job.Receipt.Operation != op || job.Receipt.Generation != f.id || job.Receipt.Target != profile(target).ID() {
		t.Fatal("missing completion receipt or pending cleanup", job.Phase, job.ErrorCode)
	}
	pins, err := source.Status(t.Context())
	must(t, err)
	if len(pins.Pins) != 0 {
		t.Fatal("source still pinned after completion")
	}
}
