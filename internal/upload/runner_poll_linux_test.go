package upload

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

func TestRunnerPollRequiresIdenticalQueueBytes(t *testing.T) {
	f := fixtureBytes(t, 32<<10)
	ctx := t.Context()
	q, _ := queueFor(t, f, queueLimits())
	var poll runnerPoll
	initial, err := poll.read(ctx, q)
	must(t, err)
	if len(initial.Jobs) != 0 || poll.queue != q {
		t.Fatal("empty validated queue was not cached")
	}
	raw := f.plan(t, f.server(t, "s3", 0, nil), 1, 500)
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(ctx, f.replicas[0], raw))
	s, err := poll.read(ctx, q)
	must(t, err)
	if s.Jobs[op].Phase != "QUEUED" || s.Revision <= initial.Revision {
		t.Fatal("poll missed a new job")
	}
	prev := poll.raw
	_, err = poll.read(ctx, q)
	must(t, err)
	if len(prev) == 0 || len(poll.raw) == 0 || &prev[0] != &poll.raw[0] {
		t.Fatal("identical bytes did not reuse the previous validation")
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if _, err := poll.read(cancelled, q); !errors.Is(err, context.Canceled) {
		t.Fatal("cached read ignored cancellation", err)
	}
	damaged := bytes.Replace(prev, []byte(`"phase":"QUEUED"`), []byte(`"phase":"BROKEN"`), 1)
	if bytes.Equal(prev, damaged) || len(prev) != len(damaged) {
		t.Fatal("invalid damage fixture")
	}
	must(t, atomicFile(q.root, "queue.json", damaged))
	if _, err := poll.read(ctx, q); !errors.Is(err, ErrDenied) || poll.queue != nil {
		t.Fatal("same-size corruption with unchanged revision was accepted", err)
	}
	must(t, atomicFile(q.root, "queue.json", prev))
	_, err = poll.read(ctx, q)
	must(t, err)
	must(t, q.root.Remove("queue.json"))
	if _, err := poll.read(ctx, q); err == nil {
		t.Fatal("missing queue was replaced by cached state")
	}
}

func TestRunnerStartupWritesOnlyForInterruptedAttempts(t *testing.T) {
	f := fixtureBytes(t, 32<<10)
	ctx := t.Context()
	q, _ := queueFor(t, f, queueLimits())
	raw := f.plan(t, f.server(t, "webdav", 0, nil), 1, 500)
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(ctx, f.replicas[0], raw))
	before, err := q.Status(ctx)
	must(t, err)
	q.Admit = func(string, int) (func(bool) error, error) { return nil, storage.ErrCapacity }
	must(t, q.recoverRunning(ctx))
	after, err := q.Status(ctx)
	must(t, err)
	if after.Revision != before.Revision || after.Jobs[op].Phase != "QUEUED" {
		t.Fatal("idle startup rewrote the queue")
	}
	q.Admit = nil
	must(t, q.edit(ctx, func(s *QueueState) error {
		job := s.Jobs[op]
		job.Phase, job.Attempts = "RUNNING", 1
		s.Jobs[op] = job
		return nil
	}))
	q.Admit = func(string, int) (func(bool) error, error) { return nil, storage.ErrCapacity }
	if err := q.recoverRunning(ctx); !errors.Is(err, storage.ErrCapacity) {
		t.Fatal("recovery skipped admission", err)
	}
	q.Admit = nil
	must(t, q.recoverRunning(ctx))
	must(t, q.recoverRunning(ctx))
	s, err := q.Status(ctx)
	must(t, err)
	if s.Revision != before.Revision+2 || s.Jobs[op].Phase != "RETRY_WAIT" || s.Jobs[op].Attempts != 1 {
		t.Fatal("interrupted job recovery was not durable and idempotent")
	}
}
