package upload

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestWebDAVMoveProcessesResumeAndRestoreBothGenerations(t *testing.T) {
	f := newFixture(t)
	var interrupt atomic.Int32
	blocked := make(chan string, 1)
	stopReply := func(r *http.Request, key string) bool {
		blocked <- key
		<-r.Context().Done()
		return true
	}
	target := f.externalServer(t, teststore.Options{Kind: "webdav", MoveOnly: true, Delay: 25 * time.Millisecond,
		Before: func(_ http.ResponseWriter, r *http.Request, actor, key string, _ []byte) bool {
			if actor == f.workers[0].ID && r.Method == "MOVE" && strings.Contains(r.Header.Get("Destination"), "-part-") && interrupt.CompareAndSwap(1, 0) {
				return stopReply(r, key)
			}
			return false
		},
		AfterWrite: func(_ http.ResponseWriter, r *http.Request, actor, key string, _ []byte) bool {
			if actor == f.workers[0].ID && r.Method == "MOVE" && strings.HasPrefix(key, "part-") && interrupt.CompareAndSwap(2, 0) {
				return stopReply(r, key)
			}
			return false
		},
	})
	oldID, oldVersion, oldBytes := f.id, f.version, bytes.Clone(f.data)
	plan := f.plan(t, target, 3, 60000)
	workers := []*child{f.prepare(t, target, plan, 0), f.prepare(t, target, plan, 1), f.prepare(t, target, plan, 2)}
	killAt := func(phase int32) string {
		t.Helper()
		interrupt.Store(phase)
		workers[0].start(t)
		select {
		case key := <-blocked:
			must(t, workers[0].cmd.Process.Kill())
			workers[0].wait(t, false)
			return key
		case <-time.After(10 * time.Second):
			t.Fatal("worker did not reach requested MOVE boundary", phase)
			return ""
		}
	}
	staged := killAt(1)
	if _, err := os.Stat(target.Path(staged)); err != nil {
		t.Fatal("staged ciphertext not retained across SIGKILL", err)
	}
	if _, err := os.Stat(target.Path("complete-" + oldID)); !os.IsNotExist(err) {
		t.Fatal("generation published before parts arrived", err)
	}
	part := killAt(2)
	if _, err := os.Stat(target.Path(part)); err != nil {
		t.Fatal("MOVE was not durable before second SIGKILL", err)
	}
	for _, worker := range workers {
		worker.start(t)
	}
	for _, worker := range workers {
		worker.wait(t, true)
	}
	initial := target.Snapshot()
	actors := map[string]bool{}
	for _, event := range initial.Events {
		actors[event.Actor] = true
	}
	if len(actors) != 3 || initial.PeakWorkers < 2 || initial.Writes[staged] != 1 || initial.Writes[part] != 1 {
		t.Fatal("missing parallel payload transfer or replayed durable stage", len(actors), initial.PeakWorkers, initial.Writes[staged], initial.Writes[part])
	}
	// Removing the local journal from this synthetic worker must halt before
	// any target request, even when another worker completed the generation.
	book := filepath.Join(workers[0].config.Directory, "move-attempts")
	must(t, os.Rename(book, book+"-held"))
	workers[0].start(t)
	workers[0].wait(t, false)
	if target.Snapshot().Requests != initial.Requests {
		t.Fatal("worker contacted target after losing its attempt book")
	}
	must(t, os.Rename(book+"-held", book))

	changed := bytes.Clone(oldBytes)
	changed[len(changed)/2] ^= 1
	must(t, os.WriteFile(f.input, changed, 0640))
	f.id, f.version = f.capture(t, 2, oldID)
	plan = f.plan(t, target, 3, 60000)
	for i := range workers {
		workers[i] = f.prepare(t, target, plan, i)
		workers[i].start(t)
	}
	for _, worker := range workers {
		worker.wait(t, true)
	}
	for key, count := range target.Snapshot().Writes {
		if !strings.HasPrefix(key, "attempt-") && !strings.HasPrefix(key, "probe-stage-") && count != 1 {
			t.Fatal("canonical object rewritten", key, count)
		}
	}
	for i, replica := range f.replicas {
		must(t, replica.Close())
		must(t, os.Rename(f.dirs[i], f.dirs[i]+"-held"))
	}
	must(t, f.store.Close())
	must(t, os.Rename(filepath.Join(f.base, "source-store"), filepath.Join(f.base, "source-store-held")))
	must(t, os.Rename(f.input, f.input+"-held"))
	recoverBytes(t, f, target, oldID, oldVersion, oldBytes)
	recoverBytes(t, f, target, f.id, f.version, changed)
	t.Log("three distinct processes, two actual SIGKILL boundaries around MOVE, retained attempt restored without a repeated PUT, and both generations independently restored")
}

func TestWebDAVMovePreparationKeys(t *testing.T) {
	const limit = 64 << 10
	catalog := append(bytes.Repeat([]byte{1}, limit), 2)
	blob := storage.Blob{
		Object: generation.Object{ID: storage.Hash([]byte("payload"))},
		Parts:  []generation.Object{{ID: storage.Hash([]byte("first part"))}},
	}
	p := Plan{
		Workers:   []Worker{{}},
		Profile:   storage.Profile{Kind: "webdav", WriteMode: storage.WebDAVMoveMode, Namespace: storage.Hash([]byte("target")), MaxObjectBytes: limit},
		Operation: storage.Hash([]byte("operation")), Catalog: catalog, Generation: storage.Hash(catalog), Blobs: []storage.Blob{blob},
	}
	j := &Journal{plan: p}
	keys, err := j.movePreparationKeys()
	must(t, err)
	probe := []byte(storage.Hash([]byte("outpost-webdav-move-probe-1/" + p.Profile.Namespace)))
	want := []string{
		"move-probe-" + storage.Hash(probe), "layout", "plan-" + p.Operation,
		"blob-" + p.Generation, "complete-" + p.Generation,
		"blob-" + blob.Object.ID, "part-" + blob.Parts[0].ID,
		"part-" + storage.Hash(catalog[:limit]), "part-" + storage.Hash(catalog[limit:]),
	}
	slices.Sort(keys)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Fatalf("unexpected MOVE preparation keys: got %v, want %v", keys, want)
	}
	skip := func(j *Journal) {
		t.Helper()
		got, err := j.movePreparationKeys()
		if err != nil || len(got) != 0 {
			t.Fatalf("expected lazy MOVE allocation, got %d keys, error %v", len(got), err)
		}
	}
	j.Readback.MaxAgeSeconds = 1
	skip(j)
	j.Readback.MaxAgeSeconds = 0
	j.plan.Workers = append(p.Workers, Worker{})
	skip(j)
	j.plan.Workers = p.Workers
	j.plan.Generation = storage.Hash([]byte("different catalog"))
	if _, err := j.movePreparationKeys(); !errors.Is(err, storage.ErrIntegrity) {
		t.Fatal("mismatched catalog accepted", err)
	}
	j.plan.Generation = p.Generation

	// Count both catalog parts toward the same 32-key preparation limit.
	for i := len(want); i < 32; i++ {
		part := generation.Object{ID: storage.Hash([]byte{byte(i)})}
		j.plan.Blobs[0].Parts = append(j.plan.Blobs[0].Parts, part)
	}
	keys, err = j.movePreparationKeys()
	must(t, err)
	if len(keys) != 32 {
		t.Fatal("unexpected MOVE preparation boundary", len(keys))
	}
	j.plan.Blobs[0].Parts = append(j.plan.Blobs[0].Parts, generation.Object{ID: storage.Hash([]byte("overflow"))})
	skip(j)
}

func logMoveQueueFailure(t *testing.T, q *Queue, op string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	state, err := q.Status(ctx)
	if err != nil {
		t.Logf("MOVE queue diagnostics unavailable: %v", err)
		return
	}
	job, ok := state.Jobs[op]
	if !ok {
		t.Log("MOVE queue operation missing")
		return
	}
	t.Logf("MOVE queue phase=%s attempts=%d error=%s cleanup=%t", job.Phase, job.Attempts, job.ErrorCode, job.CleanupPending)
	journal, err := q.journal(job, false)
	if err != nil {
		t.Logf("MOVE journal unavailable: %v", err)
		return
	}
	defer journal.Close()
	inner, err := journal.Status(ctx)
	if err != nil {
		t.Logf("MOVE journal state unavailable: %v", err)
		return
	}
	complete := 0
	for _, part := range inner.Parts {
		if part.Complete {
			complete++
		}
	}
	t.Logf("MOVE journal phase=%s bookReady=%t completedParts=%d recordedParts=%d", inner.Phase, inner.MoveBookReady, complete, len(inner.Parts))
}

func TestWebDAVMoveQueueReopensWithDurableAttemptBook(t *testing.T) {
	f := fixtureBytes(t, 192<<10)
	target := f.externalServer(t, teststore.Options{Kind: "webdav", MoveOnly: true})
	plan := f.plan(t, target, 1, 60000)
	q, dir := queueFor(t, f, queueLimits())
	// This fixture has a single job. Run joins its attempts before returning.
	var attempts []HTTPAttempt
	q.ObserveHTTPAttempt = func(_ context.Context, a HTTPAttempt) {
		if a.Counts != nil {
			attempts = append(attempts, a)
		}
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	must(t, q.Enqueue(ctx, f.replicas[0], plan))
	enqueued := time.Now()
	runErr := q.Run(ctx, f.replicas[0], f.resolve(t, target), f.keys[0])
	finished := time.Now()
	defer func() {
		t.Logf("MOVE queue enqueue=%s run=%s total=%s", enqueued.Sub(started), finished.Sub(enqueued), finished.Sub(started))
		for _, a := range attempts {
			t.Logf("MOVE attempt=%d elapsedMillis=%d outcome=%s get=%d put=%d move=%d incomplete=%t",
				a.Attempt, a.FinishedMillis-a.StartedMillis, a.Outcome, a.Counts.GetRequests,
				a.Counts.PutRequests, a.Counts.MoveRequests, a.Counts.Incomplete)
		}
	}()
	if runErr != nil {
		logMoveQueueFailure(t, q, planOperation(t, plan, f.authority))
		t.Fatal(runErr)
	}
	must(t, q.Close())
	q, err := OpenQueue(dir, f.workers[0].ID, f.authority, queueLimits(), false)
	must(t, err)
	defer q.Close()
	state, err := q.Status(ctx)
	must(t, err)
	op := planOperation(t, plan, f.authority)
	if state.Jobs[op].Phase != "COMPLETE" || state.Jobs[op].Receipt == nil {
		t.Fatal("queue lost completion on reopen")
	}
	journal, err := q.journal(state.Jobs[op], false)
	must(t, err)
	defer journal.Close()
	inner, err := journal.Status(ctx)
	must(t, err)
	if inner.Format != moveJournalFormat || !inner.MoveBookReady || inner.Phase != "COMPLETE" {
		t.Fatal("queue did not use durable MOVE journal", inner.Format, inner.Phase)
	}
}

func TestWebDAVMoveQueueStagingReadbackUsesRetainedPlan(t *testing.T) {
	f := fixtureBytes(t, 32<<10)
	var response atomic.Int32
	var unexpected atomic.Bool
	target := f.externalServer(t, teststore.Options{Kind: "webdav", MoveOnly: true,
		Before: func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
			if r.Method != http.MethodGet || !strings.HasPrefix(key, "attempt-") {
				unexpected.Store(true)
			}
			if code := response.Load(); code != 0 {
				w.WriteHeader(int(code))
				return true
			}
			return false
		}})
	plan := f.plan(t, target, 1, 60000)
	q, _ := queueFor(t, f, queueLimits())
	ctx := context.Background()
	must(t, q.Enqueue(ctx, f.replicas[0], plan))
	op := planOperation(t, plan, f.authority)
	out, e := q.InspectStaging(ctx, op, "")
	must(t, e)
	if out.State != "NOT_STARTED" || out.RemotePresence != "NOT_CHECKED" || out.Move != nil {
		t.Fatal("unexpected staging status before the writer starts", out)
	}
	s, e := q.Status(ctx)
	must(t, e)
	j, e := q.journal(s.Jobs[op], false)
	must(t, e)
	defer j.Close()
	book, e := j.openMoveBook(ctx)
	must(t, e)
	defer book.Close()
	var name string
	digest := storage.Hash([]byte("four"))
	e = book.WithRecord(ctx, j.plan.Profile.ID(), "part-"+digest, digest, 4, func(tx storage.MoveTransaction) error {
		a, e := tx.Allocate()
		if e != nil {
			return e
		}
		name, e = tx.Temporary(a)
		if e != nil {
			return e
		}
		return tx.Transition(a.Nonce, "WRITING")
	})
	must(t, e)

	out, e = q.InspectStaging(ctx, op, "")
	must(t, e)
	if out.State != "RECORDED" || out.RemotePresence != "NOT_CHECKED" || out.Plan != storage.Hash(plan) ||
		out.Target != j.plan.Profile.ID() || out.Move == nil || len(out.Move.Attempts) != 1 ||
		out.Move.Attempts[0].Temporary != name || out.Move.Attempts[0].Phase != "WRITING" {
		t.Fatal("staging evidence did not match the retained plan", out)
	}
	if target.Snapshot().Requests != 0 {
		t.Fatal("local inspection contacted the target")
	}

	reader := f.backend(t, target, 0)
	if _, e = ReadStaging(ctx, out, "attempt-"+storage.Hash([]byte("unrecorded")), reader); !errors.Is(e, ErrDenied) {
		t.Fatal("unrecorded name was accepted", e)
	}
	wrong := j.plan.Profile
	wrong.RequestsPerSecond--
	wrongReader, e := storage.New(wrong, storage.Credentials{Access: f.workers[0].ID,
		Secret: target.Options.Logins[f.workers[0].ID].Secret, ExpiresUnix: f.expiresUnix()}, target.Roots)
	must(t, e)
	defer wrongReader.Close()
	if _, e = ReadStaging(ctx, out, name, wrongReader); !errors.Is(e, ErrDenied) {
		t.Fatal("substituted target profile was accepted", e)
	}
	notWritten := out
	page := *out.Move
	page.Attempts = append([]storage.MoveStagingAttempt(nil), page.Attempts...)
	page.Attempts[0].Phase, page.Attempts[0].WriteStartedMillis = "ALLOCATED", 0
	notWritten.Move = &page
	skipped, e := ReadStaging(ctx, notWritten, name, reader)
	must(t, e)
	if skipped.RemotePresence != "NOT_CHECKED" || skipped.ErrorCode != "NO_WRITE_RECORDED" || skipped.ObservedUnix != 0 ||
		target.Snapshot().Requests != 0 {
		t.Fatal("inspection read a name without a recorded write", skipped)
	}

	check := func(want, code string) {
		t.Helper()
		got, e := ReadStaging(ctx, out, name, reader)
		must(t, e)
		if got.RemotePresence != want || got.ErrorCode != code || got.ObservedUnix == 0 ||
			got.Attempt != out.Move.Attempts[0] || got.Plan != out.Plan || got.Target != out.Target {
			t.Fatal("wrong readback result", got)
		}
	}
	check("MISSING_AT_READ", "")
	must(t, os.WriteFile(target.Path(name), []byte("four"), 0600))
	check("MATCHED", "")
	must(t, os.WriteFile(target.Path(name), []byte("five"), 0600))
	check("MISMATCH", "")
	response.Store(http.StatusForbidden)
	check("UNAVAILABLE", "ACCESS_DENIED")
	response.Store(http.StatusServiceUnavailable)
	check("UNAVAILABLE", "READ_FAILED")
	response.Store(http.StatusCreated)
	check("UNAVAILABLE", "INVALID_RESPONSE")
	if unexpected.Load() || len(target.Snapshot().Writes) != 0 {
		t.Fatal("readback attempted a write or a different object")
	}
}
