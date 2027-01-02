package upload

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func TestQueueMissingRepairYieldsForAnotherPart(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	target := f.server(t, "s3", 0, nil)
	grant, err := SignDelegation(Delegation{
		Format: DelegationFormat, Trust: f.authority.Generation, Epoch: 1, Profile: profile(target),
		AllowedClasses: []string{"trusted"}, Workers: f.workers[:1], AllowMissingRepair: true,
		StartMillis: time.Now().Add(-time.Second).UnixMilli(), ExpiresUnix: f.expiresUnix(), SlotMillis: 30000,
	}, f.planner)
	must(t, err)
	source := f.replicas[0]
	raw, err := BuildDerived(ctx, source, f.id, grant, f.authority)
	must(t, err)
	plan, err := Verify(raw, f.authority)
	must(t, err)
	tasks, err := plan.Tasks()
	must(t, err)
	if len(tasks) < 2 {
		t.Fatal("expected distinct payload parts")
	}
	limits := QueueLimits{MaxJobs: 1, Parallel: 1, AttemptMillis: 30000, RetryBaseMillis: 1000, RetryMaxMillis: 2000}
	run := func(q *Queue) error { return q.Run(ctx, source, f.resolve(t, target), f.keys[0]) }
	original, _ := queueFor(t, f, limits)
	must(t, original.Enqueue(ctx, source, raw))
	must(t, run(original))
	writes := target.Snapshot().Writes
	for _, task := range tasks[:2] {
		must(t, os.Remove(target.Path("part-"+task.Part.ID)))
	}

	// Model the worker's separate queues: the first operation has no authority
	// to write the second part even once the missing dependency is identified.
	repair := func(index int) (*Queue, string, string) {
		t.Helper()
		observed := MissingRepair{Part: tasks[index].Part.ID, ObservedUnix: time.Now().Unix()}
		body, err := DeriveMissingRepair(raw, f.authority, observed)
		must(t, err)
		q, dir := queueFor(t, f, limits)
		must(t, q.Enqueue(ctx, source, body))
		return q, dir, planOperation(t, body, f.authority)
	}
	first, dir, op := repair(0)
	started := time.Now().UnixMilli()
	err = run(first)
	var other *storage.MissingPart
	if !errors.Is(err, errRepairNeedsAudit) || !errors.Is(err, storage.ErrUnavailable) ||
		!errors.As(err, &other) || other.Part != tasks[1].Part {
		t.Fatalf("expected the second missing part to return control to the scheduler: %v", err)
	}
	state, err := first.Status(ctx)
	must(t, err)
	waiting := state.Jobs[op]
	if waiting.Phase != "RETRY_WAIT" || waiting.ErrorCode != "UNAVAILABLE" || waiting.Attempts != 1 ||
		waiting.NextMillis < started+int64(limits.RetryBaseMillis) || waiting.Receipt != nil || waiting.CleanupPending {
		t.Fatal("yield did not durably preserve the retry deadline without a receipt")
	}
	pins, err := source.Status(ctx)
	must(t, err)
	for _, pin := range []string{first.pin(op), workerPin(storage.Hash(waiting.Plan), first.worker)} {
		if pins.Pins[pin].Generation != f.id {
			t.Fatal("repair lost a source pin before verification")
		}
	}
	if _, err := os.Stat(target.Path("part-" + tasks[1].Part.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("first operation wrote an unauthorized part")
	}

	second, _, op2 := repair(1)
	must(t, run(second))
	reopened, err := OpenQueue(dir, first.worker, f.authority, limits, false)
	must(t, err)
	defer reopened.Close()
	var retry HTTPAttempt
	reopened.ObserveHTTPAttempt = func(_ context.Context, attempt HTTPAttempt) { retry = attempt }
	must(t, run(reopened))
	if retry.Outcome != "SUCCEEDED" || retry.Attempt != 2 || retry.Operation != op || retry.StartedMillis < waiting.NextMillis {
		t.Fatal("replayed repair did not respect the saved retry")
	}
	for q, id := range map[*Queue]string{reopened: op, second: op2} {
		state, err := q.Status(ctx)
		must(t, err)
		job := state.Jobs[id]
		if job.Phase != "COMPLETE" || job.CleanupPending || job.Receipt == nil ||
			job.Receipt.Operation != id || job.Receipt.Generation != f.id || job.Receipt.Target != plan.Profile.ID() {
			t.Fatal("missing full verification receipt after both repairs")
		}
	}
	pins, err = source.Status(ctx)
	must(t, err)
	if len(pins.Pins) != 0 {
		t.Fatal("completed repairs left source pins")
	}
	after := target.Snapshot().Writes
	for _, task := range tasks[:2] {
		name := "part-" + task.Part.ID
		if after[name] != writes[name]+1 {
			t.Fatal("part was not restored exactly once")
		}
	}
}
