package sourceagent

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func initialSchedulePass(t *testing.T, f *fixture) SchedulePass {
	t.Helper()
	c := testSchedule()
	c.AttemptSeconds = 150
	c.IntervalSeconds = 1
	must(t, f.a.ConfigureSchedule(t.Context(), c))
	return SchedulePass{Format: SchedulePassFormat, Profile: f.b.Profile.ID, PassID: storage.Hash([]byte("first pass")), Config: c, Sequence: new(uint64)}
}

func rejectSchedulePass(t *testing.T, a *Agent, pass SchedulePass, want error) {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		raw, err := a.store.Read(name)
		must(t, err)
		return raw
	}
	head, schedule := read(sourceStateFile), read("schedule.json")
	if got, err := a.RunSchedulePass(t.Context(), pass); !errors.Is(err, want) || got != (ScheduleStatus{}) {
		t.Fatalf("unexpected pass result %v, %v, want %v", got, err, want)
	}
	if !bytes.Equal(head, read(sourceStateFile)) || !bytes.Equal(schedule, read("schedule.json")) {
		t.Fatal("rejected pass changed the source head or schedule")
	}
}

func TestSourceSchedulePassRejectsStaleInputsAndReplayedHead(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	other := storage.Hash([]byte("different source value"))
	bad := pass
	bad.PassID = ""
	rejectSchedulePass(t, f.a, bad, ErrInvalid)
	bad.PassID = "invalid"
	rejectSchedulePass(t, f.a, bad, ErrInvalid)
	bad = pass
	bad.Sequence = nil
	rejectSchedulePass(t, f.a, bad, ErrInvalid)
	bad = pass
	bad.Generation = other
	rejectSchedulePass(t, f.a, bad, ErrInvalid)
	bad = pass
	bad.Config.RelayAuthorityFile = "/unexpected"
	bad.Config.RelayAuthoritySHA256 = other
	rejectSchedulePass(t, f.a, bad, ErrInvalid)
	bad = pass
	bad.Profile = other
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
	bad = pass
	bad.Config.IntervalSeconds++
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
	bad = pass
	bad.Operation = other
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)

	f.reopen(t)
	first, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if first.LastSequence != 1 || first.Attempts != 1 || first.Phase != "READY" || first.LastGeneration == "" || first.PassID != pass.PassID {
		t.Fatal("pass did not advance exactly once", first)
	}
	f.reopen(t)
	// Even a replay after the next interval needs a newly reviewed head.
	time.Sleep(time.Until(time.Unix(first.NextUnix, 0)))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Sequence = &first.LastSequence
	pass.Generation = first.LastGeneration
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.PassID = storage.Hash([]byte("second pass"))
	pass.Generation = other
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Generation = first.LastGeneration
	pass.Operation = other
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Operation = ""
	second, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if second.LastSequence != 2 || second.Attempts != 2 || second.LastGeneration == first.LastGeneration || second.PassID != pass.PassID {
		t.Fatal("reviewed successor did not advance exactly once", second)
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePassResumesOnlyReviewedPendingOperation(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	f.a.Fault = func(point string) error {
		if point == "source-agent-intent-durable" {
			return errors.New("stop before recording pending operation in schedule")
		}
		return nil
	}
	prepared, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if prepared.Phase != "RETRY_WAIT" || prepared.Attempts != 1 || prepared.PassID != pass.PassID || prepared.Operation != "" {
		t.Fatal("attempt identity missing at intent publication", prepared)
	}
	f.reopen(t)
	pending, err := f.a.Status(ctx)
	must(t, err)
	if pending.Phase != "PREPARING" || pending.Operation == "" {
		t.Fatal("pending operation missing", pending)
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Operation = storage.Hash([]byte("another operation"))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Operation = pending.Operation
	bad := pass
	bad.PassID = storage.Hash([]byte("foreign attempt"))
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
	time.Sleep(time.Until(time.Unix(prepared.RetryUnix, 0)))
	f.a.Fault = func(point string) error {
		if point == "source-agent-active-durable" {
			return errors.New("stop after activation")
		}
		return nil
	}
	retry, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if retry.Phase != "RETRY_WAIT" || retry.Attempts != 2 || retry.Operation != pending.Operation || retry.LastSequence != 0 || retry.PassID != pass.PassID {
		t.Fatal("lost interrupted operation", retry)
	}
	f.reopen(t)
	active, err := f.a.Status(ctx)
	must(t, err)
	if active.Phase != "ACTIVE" || active.Operation != pending.Operation {
		t.Fatal("wrong active operation", active)
	}
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
	bad = pass
	bad.Operation = ""
	rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
	time.Sleep(time.Until(time.Unix(retry.RetryUnix, 0)))
	done, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	head, err := f.a.Status(ctx)
	must(t, err)
	if done.Attempts != 3 || done.PassID != pass.PassID || done.LastSequence != 1 || done.LastGeneration != head.Generation ||
		head.Phase != "COMPLETE" || head.Operation != pending.Operation || head.Sequence != done.LastSequence {
		t.Fatal("resumed a different operation", done, head)
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePassPreservesReplacementAndReconcilesCommittedHead(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	paused := pass.Config
	paused.Enabled = false
	paused.Revision++
	var replacement ScheduleStatus
	f.a.Fault = func(point string) error {
		if point == "source-schedule-head-observed" {
			if err := f.a.ConfigureSchedule(ctx, paused); err != nil {
				return err
			}
			var err error
			replacement, err = f.a.ScheduleStatus(ctx)
			return err
		}
		return nil
	}
	if _, err := f.a.RunSchedulePass(ctx, pass); !errors.Is(err, ErrScheduleChanged) {
		t.Fatal("replacement was not reported", err)
	}
	f.a.Fault = nil
	status, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if status != replacement || status.Phase != "PAUSED" || status.LastSequence != 0 || status.RetryUnix != 0 || status.PassID != pass.PassID {
		t.Fatal("old attempt overwrote replacement schedule", status, replacement)
	}
	head, err := f.a.Status(ctx)
	must(t, err)
	if head.Phase != "COMPLETE" || head.Sequence != 1 {
		t.Fatal("committed head lost", head)
	}
	pass.Sequence, pass.Generation = &head.Sequence, head.Generation
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.Config.Revision = paused.Revision + 1
	must(t, f.a.ConfigureSchedule(ctx, pass.Config))
	f.reopen(t)
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.ReconcileOnly = true
	foreign := pass
	foreign.PassID = storage.Hash([]byte("foreign reconciliation"))
	rejectSchedulePass(t, f.a, foreign, ErrScheduleChanged)
	status, err = f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if status.LastSequence != head.Sequence || status.LastGeneration != head.Generation || status.Attempts != 1 || status.PassID != pass.PassID {
		t.Fatal("reconciliation repeated accepted capture", status)
	}
	time.Sleep(time.Until(time.Unix(status.NextUnix, 0)))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePassRejectsManualIntentAndHead(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	must(t, f.a.Next(ctx))
	pending, err := f.a.Status(ctx)
	must(t, err)
	pass.Operation = pending.Operation
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	must(t, f.a.Run(ctx))
	head, err := f.a.Status(ctx)
	must(t, err)
	pass.Sequence, pass.Generation = &head.Sequence, head.Generation
	pass.Operation, pass.ReconcileOnly = "", true
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePassFailureBeforeIntentAndLoopOwnership(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	f.a.Fault = func(point string) error {
		if point == "source-schedule-pass-durable" {
			return errors.New("stop before preparing intent")
		}
		return nil
	}
	retry, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if retry.Phase != "RETRY_WAIT" || retry.Attempts != 1 || retry.PassID != pass.PassID || retry.Operation != "" {
		t.Fatal("attempt was not recorded before intent", retry)
	}
	f.reopen(t)
	head, err := f.a.Status(ctx)
	must(t, err)
	if head.Phase != "IDLE" {
		t.Fatal("failed pass created an intent", head)
	}
	time.Sleep(time.Until(time.Unix(retry.RetryUnix, 0)))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	pass.PassID = storage.Hash([]byte("fresh retry"))
	done, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if done.LastSequence != 1 || done.Attempts != 2 || done.PassID != pass.PassID {
		t.Fatal("fresh attempt did not replace the failed attempt", done)
	}
	time.Sleep(time.Until(time.Unix(done.NextUnix, 0)))
	must(t, f.a.scheduleStep(ctx))
	f.reopen(t)
	status, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if status.PassID != "" || status.LastSequence != 2 || status.Attempts != 3 {
		t.Fatal("ordinary loop retained the console identity", status)
	}
	raw, err := f.a.store.Read("schedule.json")
	must(t, err)
	if bytes.Contains(raw, []byte(`"passID"`)) {
		t.Fatal("empty ID changed the legacy signed schedule format")
	}
}

func TestSourceSchedulePassWaitsForCaptureLeaseWithoutRecordingRetry(t *testing.T) {
	f := newFixture(t)
	pass := initialSchedulePass(t, f)
	ctx := t.Context()
	initial, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	must(t, f.a.lease.WithLock(ctx, func() error {
		wait, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if _, err := f.a.RunSchedulePass(wait, pass); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("pass did not wait for capture lease", err)
		}
		return nil
	}))
	after, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if after != initial {
		t.Fatal("lock wait changed schedule", after)
	}
}
