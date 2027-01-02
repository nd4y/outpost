package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func queueLimits() QueueLimits {
	return QueueLimits{MaxJobs: 4, Parallel: 2, AttemptMillis: 4000, RetryBaseMillis: 100, RetryMaxMillis: 500}
}
func queueFor(t *testing.T, f *fixture, limits QueueLimits) (*Queue, string) {
	t.Helper()
	dir := filepath.Join(teststore.Root(t), "queue")
	must(t, os.Mkdir(dir, 0700))
	q, e := OpenQueue(dir, f.workers[0].ID, f.authority, limits, true)
	must(t, e)
	t.Cleanup(func() { q.Close() })
	return q, dir
}
func planOperation(t *testing.T, raw []byte, a Authority) string {
	t.Helper()
	p, e := Verify(raw, a)
	must(t, e)
	return p.Operation
}
func (f *fixture) resolve(t *testing.T, servers ...*teststore.Server) BackendResolver {
	t.Helper()
	return func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		for _, s := range servers {
			if p.Endpoint == s.Endpoint() {
				return storage.New(p, storage.Credentials{Access: f.workers[0].ID, Secret: s.Options.Logins[f.workers[0].ID].Secret, ExpiresUnix: time.Now().Add(time.Minute).Unix()}, s.Roots)
			}
		}
		return nil, storage.ErrDenied
	}
}
func changePlan(t *testing.T, f *fixture, raw []byte, change func(*Plan)) []byte {
	t.Helper()
	p, e := Verify(raw, f.authority)
	must(t, e)
	change(&p)
	p.Signature = nil
	unsigned, e := json.Marshal(p)
	must(t, e)
	p.Signature = ed25519.Sign(f.planner, append([]byte(Format+"\x00"), unsigned...))
	result, e := json.Marshal(p)
	must(t, e)
	return result
}
func waitQueue(t *testing.T, q *Queue, predicate func(QueueState) bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s, e := q.Status(context.Background())
		must(t, e)
		if predicate(s) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s, e := q.Status(context.Background())
	jobs := map[string]any{}
	for op, j := range s.Jobs {
		jobs[op] = struct {
			Phase, Error string
			Attempts     uint64
		}{j.Phase, j.ErrorCode, j.Attempts}
	}
	t.Fatalf("queue condition not reached: revision=%d jobs=%+v error=%v", s.Revision, jobs, e)
}
func TestQueueTargetIsolationAndAutomaticRetry(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			// Exercise isolation/retry with several physical parts within the same
			// bounded deadlines under the race detector on one CPU. The independent
			// throughput/reassignment fixtures retain their larger payloads.
			f := fixtureBytes(t, 256<<10)
			var unavailable atomic.Bool
			unavailable.Store(true)
			slow := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
				if unavailable.Load() {
					w.WriteHeader(503)
					return true
				}
				return false
			})
			healthy := f.server(t, kind, 0, nil)
			q, _ := queueFor(t, f, queueLimits())
			a, b := f.plan(t, slow, 1, 1000), f.plan(t, healthy, 1, 1000)
			must(t, q.Enqueue(context.Background(), f.replicas[0], a))
			must(t, q.Enqueue(context.Background(), f.replicas[0], b))
			opA, opB := planOperation(t, a, f.authority), planOperation(t, b, f.authority)
			ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- q.Run(ctx, f.replicas[0], f.resolve(t, slow, healthy), f.keys[0]) }()
			waitQueue(t, q, func(s QueueState) bool { return s.Jobs[opB].Phase == "COMPLETE" && s.Jobs[opA].Attempts >= 2 })
			state, e := q.Status(ctx)
			must(t, e)
			if state.Jobs[opA].Phase == "COMPLETE" {
				t.Fatal("unavailable target falsely complete")
			}
			pins, e := f.replicas[0].Status(ctx)
			must(t, e)
			if _, ok := pins.Pins[q.pin(opA)]; !ok {
				t.Fatal("retryable job lost source pin")
			}
			unavailable.Store(false)
			must(t, <-done)
			state, e = q.Status(ctx)
			must(t, e)
			for _, j := range state.Jobs {
				if j.Phase != "COMPLETE" || j.CleanupPending || j.Receipt == nil {
					t.Fatal("incomplete queue", j.Phase)
				}
			}
			before := slow.Snapshot().Requests + healthy.Snapshot().Requests
			must(t, q.Enqueue(ctx, f.replicas[0], a))
			must(t, q.Run(ctx, f.replicas[0], f.resolve(t, slow, healthy), f.keys[0]))
			if slow.Snapshot().Requests+healthy.Snapshot().Requests != before {
				t.Fatal("terminal duplicate repeated network work")
			}
			pins, e = f.replicas[0].Status(ctx)
			must(t, e)
			if len(pins.Pins) != 0 {
				t.Fatal("completed job pins retained", pins.Pins)
			}
			recoverBytes(t, f, slow, f.id, f.version, f.data)
			recoverBytes(t, f, healthy, f.id, f.version, f.data)
		})
	}
}

// These 3 MiB scenarios exercise several short attempts on a durable queue.
// Repeated requests, retries, status updates and writes to the same key do
// not buy extra time. Only a new committed object resets the stall timer.
// The outer operation deadline stays below the signed one-minute lifetime.
func waitForUploadedJob(ctx context.Context, q *Queue, op string, target *teststore.Server, idle time.Duration, ready func() bool) error {
	last := time.Now()
	committed := 0
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		s, err := q.Status(ctx)
		if err != nil {
			return err
		}
		j := s.Jobs[op]
		if j.Phase == "COMPLETE" && j.Receipt != nil && !j.CleanupPending && ready() {
			return nil
		}
		if j.Phase == "BLOCKED" || j.Phase == "EXPIRED" || time.Since(last) >= idle {
			return fmt.Errorf("upload stalled: phase=%s code=%s attempts=%d distinct-writes=%d", j.Phase, j.ErrorCode, j.Attempts, committed)
		}
		if count := len(target.Snapshot().Writes); count > committed {
			last, committed = time.Now(), count
		}
	}
}

func TestQueueSlowResolverAndCancellation(t *testing.T) {
	f := newFixture(t)
	slow := f.server(t, "s3", 0, nil)
	healthy := f.server(t, "webdav", 0, nil)
	limits := queueLimits()
	limits.AttemptMillis = 3000
	q, _ := queueFor(t, f, limits)
	a, b := f.plan(t, slow, 1, 1000), f.plan(t, healthy, 1, 1000)
	must(t, q.Enqueue(context.Background(), f.replicas[0], a))
	must(t, q.Enqueue(context.Background(), f.replicas[0], b))
	healthyOp := planOperation(t, b, f.authority)
	// Report only aggregate counters for the healthy target. Record them in
	// memory and format outside the cancellation window.
	var mu sync.Mutex
	var transfers []HTTPAttempt
	q.ObserveHTTPAttempt = func(_ context.Context, a HTTPAttempt) {
		if a.Operation == healthyOp && a.Counts != nil {
			mu.Lock()
			transfers = append(transfers, a)
			mu.Unlock()
		}
	}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range transfers {
			t.Logf("healthy attempt=%d elapsed-ms=%d outcome=%s gets=%d puts=%d object-bytes=%d incomplete=%t", a.Attempt, a.FinishedMillis-a.StartedMillis, a.Outcome, a.Counts.GetRequests, a.Counts.PutRequests, a.Counts.ObjectRequestBytes, a.Counts.Incomplete)
		}
	}()
	normal := f.resolve(t, healthy)
	var resolving atomic.Bool
	resolver := func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		if p.Endpoint == slow.Endpoint() {
			resolving.Store(true)
			defer resolving.Store(false)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return normal(ctx, p)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- q.Run(ctx, f.replicas[0], resolver, f.keys[0]) }()
	waitErr := waitForUploadedJob(ctx, q, healthyOp, healthy, 10*time.Second, resolving.Load)
	cancel()
	select {
	case e := <-done:
		must(t, waitErr)
		if resolving.Load() || !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queue failed to join cancelled resolver")
	}
	if slow.Snapshot().Requests != 0 {
		t.Fatal("blocked resolver unexpectedly contacted target")
	}
	s, e := q.Status(context.Background())
	must(t, e)
	if s.Jobs[planOperation(t, a, f.authority)].Phase != "RETRY_WAIT" {
		t.Fatal("cancellation state not durable")
	}
}
func TestQueueAdmissionBoundsBindingAndBlockedRetry(t *testing.T) {
	f := newFixture(t)
	var full atomic.Bool
	full.Store(true)
	s := f.server(t, "webdav", 0, func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
		if full.Load() {
			w.WriteHeader(507)
			return true
		}
		return false
	})
	limits := queueLimits()
	limits.MaxJobs = 1
	q, dir := queueFor(t, f, limits)
	raw := f.plan(t, s, 1, 1000)
	op := planOperation(t, raw, f.authority)
	denied := changePlan(t, f, raw, func(p *Plan) { p.AllowExternal = false })
	if e := q.Enqueue(context.Background(), f.replicas[0], denied); e == nil {
		t.Fatal("external policy bypass")
	}
	must(t, q.Enqueue(context.Background(), f.replicas[0], raw))
	must(t, q.Enqueue(context.Background(), f.replicas[0], raw))
	rebound := changePlan(t, f, raw, func(p *Plan) { p.SlotMillis = 2000 })
	if e := q.Enqueue(context.Background(), f.replicas[0], rebound); !errors.Is(e, ErrConflict) {
		t.Fatal("operation rebound", e)
	}
	extra := changePlan(t, f, raw, func(p *Plan) { p.Operation = storage.Hash([]byte("another operation")) })
	if e := q.Enqueue(context.Background(), f.replicas[0], extra); !errors.Is(e, storage.ErrCapacity) {
		t.Fatal("queue cap ignored", e)
	}
	pins, e := f.replicas[0].Status(context.Background())
	must(t, e)
	if len(pins.Pins) != 1 {
		t.Fatal("rejected admission leaked pins")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if e = q.Run(ctx, f.replicas[0], f.resolve(t, s), f.keys[0]); !errors.Is(e, ErrBlocked) {
		t.Fatal("capacity must block, not succeed", e)
	}
	state, e := q.Status(ctx)
	must(t, e)
	if state.Jobs[op].ErrorCode != "CAPACITY" {
		t.Fatal("missing capacity classification")
	}
	if state.Jobs[op].Phase != "BLOCKED" || state.Jobs[op].Receipt != nil || len(s.Snapshot().Writes) != 0 {
		t.Fatal("507 was not a hard publication barrier")
	}
	cancel()
	full.Store(false)
	retry, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	must(t, q.Retry(retry, op))
	done := make(chan error, 1)
	resolve := f.resolve(t, s)
	go func() { done <- q.Run(retry, f.replicas[0], resolve, f.keys[0]) }()
	waitErr := waitForUploadedJob(retry, q, op, s, 12*time.Second, func() bool { return true })
	if waitErr != nil {
		stop()
	}
	runErr := <-done
	must(t, waitErr)
	must(t, runErr)
	pins, e = f.replicas[0].Status(retry)
	must(t, e)
	if len(pins.Pins) != 0 {
		t.Fatal("completed retry left its source pinned")
	}
	different := limits
	different.Parallel = 1
	if reopened, e := OpenQueue(dir, f.workers[0].ID, f.authority, different, false); e == nil {
		reopened.Close()
		t.Fatal("queue resource identity rebound")
	}
	// Never silently recreate a lost/corrupt queue journal from remote claims.
	must(t, os.WriteFile(filepath.Join(dir, "queue.json"), []byte("{}"), 0600))
	if reopened, e := OpenQueue(dir, f.workers[0].ID, f.authority, limits, false); e == nil {
		reopened.Close()
		t.Fatal("corrupt queue accepted")
	}
}

func TestDuplicateEnqueuePreservesDurableRevision(t *testing.T) {
	f := fixtureBytes(t, 32<<10)
	ctx := t.Context()
	q, dir := queueFor(t, f, queueLimits())
	raw := f.plan(t, f.server(t, "s3", 0, nil), 1, 1000)
	op := planOperation(t, raw, f.authority)

	// A repeated intent must still pin the source and prepare the journal.
	cut := errors.New("interrupted admission")
	q.Fault = func(at string) error {
		if at == "admission-intent" {
			return cut
		}
		return nil
	}
	if err := q.Enqueue(ctx, f.replicas[0], raw); !errors.Is(err, cut) {
		t.Fatal("admission intent was not interrupted", err)
	}
	q.Fault = nil
	must(t, q.Enqueue(ctx, f.replicas[0], raw))
	before, err := q.Status(ctx)
	must(t, err)
	pins, err := f.replicas[0].Status(ctx)
	must(t, err)
	if before.Jobs[op].Phase != "QUEUED" || pins.Pins[q.pin(op)].Generation != f.id {
		t.Fatal("unfinished admission was acknowledged without recovery")
	}
	must(t, q.Close())

	writes := 0
	deny := func(string, int) (func(bool) error, error) {
		writes++
		return nil, storage.ErrCapacity
	}
	reopened, err := OpenQueueAdmitted(dir, f.workers[0].ID, f.authority, queueLimits(), false, deny)
	must(t, err)
	defer reopened.Close()
	must(t, reopened.Enqueue(ctx, f.replicas[0], raw))
	changed := changePlan(t, f, raw, func(p *Plan) { p.SlotMillis = 2000 })
	if err := reopened.Enqueue(ctx, f.replicas[0], changed); !errors.Is(err, ErrConflict) || writes != 0 {
		t.Fatal("duplicate or conflicting delivery attempted a write or rebound the plan", err, writes)
	}
	extra := changePlan(t, f, raw, func(p *Plan) { p.Operation = storage.Hash([]byte("new admission")) })
	if err := reopened.Enqueue(ctx, f.replicas[0], extra); !errors.Is(err, storage.ErrCapacity) || writes != 1 {
		t.Fatal("new admission bypassed the write quota", err, writes)
	}
	after, err := reopened.Status(ctx)
	must(t, err)
	if after.Revision != before.Revision || len(after.Jobs) != 1 || after.Jobs[op].Phase != "QUEUED" || !bytes.Equal(after.Jobs[op].Plan, raw) {
		t.Fatal("durable queue changed on replay or rejected delivery")
	}
	journal, err := reopened.journal(after.Jobs[op], false)
	must(t, err)
	must(t, journal.Close())
}

func TestQueueInterruptedAdmissionExpiryAndCompletionCleanup(t *testing.T) {
	for _, point := range []string{"admission-intent", "admission-pin", "job-complete"} {
		t.Run(point, func(t *testing.T) {
			f := newFixture(t)
			target := f.server(t, "s3", 0, nil)
			q, dir := queueFor(t, f, queueLimits())
			raw := f.plan(t, target, 1, 1000)
			op := planOperation(t, raw, f.authority)
			cut := errors.New("injected durable boundary")
			q.Fault = func(at string) error {
				if at == point {
					return cut
				}
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			e := q.Enqueue(ctx, f.replicas[0], raw)
			if point == "job-complete" {
				must(t, e)
				e = q.Run(ctx, f.replicas[0], f.resolve(t, target), f.keys[0])
			}
			if !errors.Is(e, cut) {
				t.Fatal("cut not exercised", e)
			}
			must(t, q.Close())
			reopened, e := OpenQueue(dir, f.workers[0].ID, f.authority, queueLimits(), false)
			must(t, e)
			defer reopened.Close()
			must(t, reopened.Run(ctx, f.replicas[0], f.resolve(t, target), f.keys[0]))
			state, e := reopened.Status(ctx)
			must(t, e)
			if state.Jobs[op].Phase != "COMPLETE" || state.Jobs[op].CleanupPending {
				t.Fatal("durable recovery incomplete")
			}
			pins, e := f.replicas[0].Status(ctx)
			must(t, e)
			if len(pins.Pins) != 0 {
				t.Fatal("completion cleanup not recovered")
			}
		})
	}
	f := newFixture(t)
	target := f.server(t, "s3", 0, nil)
	q, _ := queueFor(t, f, queueLimits())
	raw := f.plan(t, target, 1, 1000)
	raw = changePlan(t, f, raw, func(p *Plan) {
		p.StartMillis = time.Now().Add(-time.Second).UnixMilli()
		p.ExpiresUnix = time.Now().Add(2 * time.Second).Unix()
	})
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(context.Background(), f.replicas[0], raw))
	p, e := Verify(raw, f.authority)
	must(t, e)
	time.Sleep(time.Until(time.Unix(p.ExpiresUnix, 0)) + 5*time.Millisecond)
	if e = q.Run(context.Background(), f.replicas[0], f.resolve(t, target), f.keys[0]); !errors.Is(e, ErrBlocked) {
		t.Fatal("expired job did not block", e)
	}
	if target.Snapshot().Requests != 0 {
		t.Fatal("expired plan contacted target")
	}
	state, e := q.Status(context.Background())
	must(t, e)
	pins, e := f.replicas[0].Status(context.Background())
	must(t, e)
	if state.Jobs[op].Phase != "EXPIRED" || len(pins.Pins) != 1 {
		t.Fatal("expired authority released source")
	}
	if e = q.Retry(context.Background(), op); e == nil {
		t.Fatal("expired plan revived")
	}
}
func TestQueueThrottleDeadlineSurvivesReopen(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			checkReopenedThrottle(t, kind)
		})
	}
}

func checkReopenedThrottle(t *testing.T, kind string) {
	t.Helper()
	f := newFixture(t)
	var notBefore atomic.Int64
	target := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
		notBefore.CompareAndSwap(0, time.Now().Add(time.Minute).UnixMilli())
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	})
	q, dir := queueFor(t, f, queueLimits())
	raw := changePlan(t, f, f.plan(t, target, 1, 1000), func(p *Plan) {
		p.ExpiresUnix = time.Now().Add(2 * time.Minute).Unix()
	})
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(context.Background(), f.replicas[0], raw))
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	// The server cooldown outlives this key. Reopening the queue with a
	// new key must not bypass the original Retry-After.
	shortLived := func(_ context.Context, p storage.Profile) (*storage.Backend, error) {
		id := f.workers[0].ID
		return storage.New(p, storage.Credentials{Access: id, Secret: target.Options.Logins[id].Secret, ExpiresUnix: time.Now().Add(10 * time.Second).Unix()}, target.Roots)
	}
	if e := q.Run(ctx, f.replicas[0], shortLived, f.keys[0]); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	waiting := func(queue *Queue) int64 {
		t.Helper()
		state, err := queue.Status(t.Context())
		must(t, err)
		job := state.Jobs[op]
		if job.Phase != "RETRY_WAIT" || job.Attempts != 1 || job.Receipt != nil || job.CleanupPending {
			t.Fatal("throttled job advanced without permission", job.Phase, job.Attempts)
		}
		return job.NextMillis
	}
	before := target.Snapshot().Requests
	next := waiting(q)
	if before != 1 || notBefore.Load() == 0 || next < notBefore.Load() ||
		next > time.Now().Add(time.Minute).UnixMilli() || next < time.Now().Add(30*time.Second).UnixMilli() {
		t.Fatal("server cooldown not persisted after the first request")
	}
	must(t, q.Close())
	reopened, e := OpenQueue(dir, f.workers[0].ID, f.authority, queueLimits(), false)
	must(t, e)
	defer reopened.Close()
	if waiting(reopened) != next {
		t.Fatal("reopening changed the retry deadline")
	}
	bounded, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if err := reopened.Run(bounded, f.replicas[0], f.resolve(t, target), f.keys[0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("queue did not wait for the persisted cooldown", err)
	}
	if time.Now().UnixMilli() >= next || target.Snapshot().Requests != before || waiting(reopened) != next {
		t.Fatal("restart bypassed persisted throttle")
	}
}

func TestQueueInstancesKeepIndependentPins(t *testing.T) {
	// The assertion is about independent pins, not the transfer rate.
	f := fixtureBytes(t, 32<<10)
	target := f.server(t, "webdav", 0, nil)
	limits := queueLimits()
	limits.AttemptMillis = 60000
	first, _ := queueFor(t, f, limits)
	second, _ := queueFor(t, f, limits)
	raw := f.plan(t, target, 1, 1000)
	op := planOperation(t, raw, f.authority)
	ctx, cancel := context.WithTimeout(context.Background(), 125*time.Second)
	defer cancel()
	must(t, first.Enqueue(ctx, f.replicas[0], raw))
	must(t, second.Enqueue(ctx, f.replicas[0], raw))
	if first.pin(op) == second.pin(op) {
		t.Fatal("independent queues share a pin")
	}
	if e := first.Run(ctx, f.replicas[0], f.resolve(t, target), f.keys[0]); e != nil {
		state, _ := first.Status(context.Background())
		job := state.Jobs[op]
		t.Fatalf("first queue: %v (phase %s, attempts %d, error %s)", e, job.Phase, job.Attempts, job.ErrorCode)
	}
	pins, e := f.replicas[0].Status(ctx)
	must(t, e)
	if len(pins.Pins) != 1 || pins.Pins[second.pin(op)].Generation != f.id {
		t.Fatal("completion released another queue's source")
	}
	must(t, second.Run(ctx, f.replicas[0], f.resolve(t, target), f.keys[0]))
	pins, e = f.replicas[0].Status(ctx)
	must(t, e)
	if len(pins.Pins) != 0 {
		t.Fatal("independent queue cleanup incomplete")
	}
}
func TestUploadQueueProcess(t *testing.T) {
	path := os.Getenv("OUTPOST_QUEUE_CHILD")
	if path == "" {
		t.Skip("subprocess helper")
	}
	raw, e := os.ReadFile(path)
	must(t, e)
	var cfg childConfig
	must(t, json.Unmarshal(raw, &cfg))
	q, e := OpenQueue(cfg.Directory, cfg.Worker, cfg.Authority, queueLimits(), false)
	must(t, e)
	defer q.Close()
	if cfg.Result != "" {
		observations, e := statefile.Open(cfg.Directory, 4096, false)
		must(t, e)
		defer observations.Close()
		q.ObserveHTTPAttempt = func(ctx context.Context, attempt HTTPAttempt) {
			raw, e := json.Marshal(attempt)
			if e == nil {
				_ = observations.WithLock(ctx, func() error { return observations.Write(cfg.Result, raw) })
			}
		}
	}
	source, e := generation.Open(cfg.Replica, cfg.Authority.Generation, false)
	must(t, e)
	defer source.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.CA) {
		t.Fatal("invalid fixture CA")
	}
	resolver := func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		return storage.New(p, storage.Credentials{Access: cfg.Access, Secret: cfg.Secret, ExpiresUnix: cfg.ExpiresUnix}, roots)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	must(t, q.Run(ctx, source, resolver, cfg.Key))
}
func TestQueueActualSIGKILLAndRestart(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			reached := make(chan struct{})
			var once sync.Once
			var block atomic.Bool
			block.Store(true)
			target := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
				if block.Load() && r.Method == "PUT" && strings.HasPrefix(key, "part-") {
					once.Do(func() { close(reached) })
					<-r.Context().Done()
					return true
				}
				return false
			})
			q, dir := queueFor(t, f, queueLimits())
			raw := f.plan(t, target, 1, 1000)
			op := planOperation(t, raw, f.authority)
			must(t, q.Enqueue(context.Background(), f.replicas[0], raw))
			cfg := childConfig{Directory: dir, Replica: f.dirs[0], Worker: f.workers[0].ID, Key: f.keys[0], Authority: f.authority, Profile: profile(target), CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.HTTP.Certificate().Raw}), Access: f.workers[0].ID, Secret: target.Options.Logins[f.workers[0].ID].Secret, ExpiresUnix: time.Now().Add(time.Minute).Unix(), Result: "last-http-attempt.json"}
			config := filepath.Join(f.base, "queue-child.json")
			data, e := json.Marshal(cfg)
			must(t, e)
			must(t, os.WriteFile(config, data, 0600))
			start := func() (*exec.Cmd, <-chan error, *bytes.Buffer) {
				binary, e := os.Executable()
				must(t, e)
				cmd := exec.Command(binary, "-test.run=^TestUploadQueueProcess$", "-test.timeout=25s")
				cmd.Env = append(os.Environ(), "OUTPOST_QUEUE_CHILD="+config)
				log := new(bytes.Buffer)
				cmd.Stdout = log
				cmd.Stderr = log
				must(t, cmd.Start())
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				return cmd, done, log
			}
			cmd, done, _ := start()
			select {
			case <-reached:
			case <-time.After(7 * time.Second):
				t.Fatal("queue did not reach kill point")
			}
			state, e := q.Status(context.Background())
			must(t, e)
			if state.Jobs[op].Phase != "RUNNING" {
				t.Fatal("running attempt not durable")
			}
			must(t, cmd.Process.Kill())
			if e = <-done; e == nil {
				t.Fatal("SIGKILL unexpectedly succeeded")
			}
			readAttempt := func() HTTPAttempt {
				t.Helper()
				data, e := os.ReadFile(filepath.Join(dir, cfg.Result))
				must(t, e)
				var observation HTTPAttempt
				must(t, storage.Decode(data, &observation, 4096))
				if !observation.Valid(time.Now()) || observation.Operation != op || observation.Target != cfg.Profile.ID() || observation.Node != cfg.Worker {
					t.Fatal("unbound observation", observation)
				}
				return observation
			}
			interrupted := readAttempt()
			if interrupted.Outcome != "STARTED" || interrupted.Counts != nil || interrupted.Attempt != 1 {
				t.Fatal("interrupted attempt acquired measured counters", interrupted)
			}
			block.Store(false)
			_, done, log := start()
			select {
			case e = <-done:
				if e != nil {
					t.Fatalf("restart: %v %s", e, log.String())
				}
			case <-time.After(22 * time.Second):
				t.Fatal("restart exceeded bound")
			}
			state, e = q.Status(context.Background())
			must(t, e)
			if state.Jobs[op].Phase != "COMPLETE" || state.Jobs[op].Attempts < 2 {
				t.Fatal("restart did not reconcile incomplete attempt")
			}
			completed := readAttempt()
			if completed.Outcome != "SUCCEEDED" || completed.Counts == nil || completed.Counts.Requests == 0 || completed.Attempt != state.Jobs[op].Attempts {
				t.Fatal("resumed attempt missing independent measurement", completed)
			}
			recoverBytes(t, f, target, f.id, f.version, f.data)
		})
	}
}
