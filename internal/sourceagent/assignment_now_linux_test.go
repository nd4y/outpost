package sourceagent

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

func TestImmediateAssignmentAppliesOnceAndRetainsIntervalAcrossReopen(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	f.order.StartNow = true
	doc, err := sourceorder.SignOrder(f.order, f.service)
	must(t, err)
	f.input.Document = doc
	c := f.openControl(t)
	f.rejectAssignment(t, c, f.input)
	f.input.AllowImmediate = true
	lost := errors.New("installation reply lost")
	c.agent.Fault = func(point string) error {
		if point == "source-assignment-durable" {
			return lost
		}
		return nil
	}
	if r, e := c.ApplyAssignment(ctx, f.input); !errors.Is(e, lost) || len(r.Receipt) != 0 {
		t.Fatal("expected interruption after schedule commit", e)
	}
	f.reopen(t)
	c = f.openControl(t)
	installed, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	conf := installed.Status.Config
	if !conf.AssignmentStartNow || conf.StartUnix != conf.AssignmentAppliedUnix ||
		installed.Status.NextUnix != conf.StartUnix || installed.Status.Attempts != 0 ||
		conf.IntervalSeconds != 900 || conf.AssignmentDigest != storage.Hash(doc) {
		t.Fatal("first start time not bound to the committed assignment")
	}
	disabled := conf
	disabled.AssignmentStartNow = false
	if disabled.valid() {
		t.Fatal("accepted immediate start without the assignment marker")
	}
	delayed := conf
	delayed.StartUnix += delayed.IntervalSeconds
	if delayed.valid() {
		t.Fatal("accepted a delayed start with an immediate marker")
	}
	invalid := f.input.Expected
	invalid.AssignmentStartNow = true
	if invalid.valid() {
		t.Fatal("local schedule claimed an assignment marker")
	}

	// A different order cannot be used to keep restarting an enabled profile.
	next := f.input
	next.Expected = conf
	newer := f.order
	newer.OperationID = storage.Hash([]byte("next immediate order"))
	newer.Revision++
	next.Document, err = sourceorder.SignOrder(newer, f.service)
	must(t, err)
	f.rejectAssignment(t, c, next)

	pass := SchedulePass{Format: SchedulePassFormat, Profile: f.grant.Profile, PassID: storage.Hash([]byte("owner first attempt")), Config: conf, Sequence: new(uint64)}
	done, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if done.LastSequence != 1 || done.Attempts != 1 || !storage.ID(done.LastGeneration) || done.LastCompletedUnix < conf.StartUnix || done.NextUnix != done.LastCompletedUnix+900 || done.PassID != pass.PassID {
		t.Fatal("first run did not retain the ordinary cadence")
	}
	f.reopen(t)
	c = f.openControl(t)
	again, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if !bytes.Equal(again.Receipt, installed.Receipt) || again.Status != done {
		t.Fatal("a replay reset the due time or receipt")
	}
	// A new poll observes the same, settled generation.
	pass.Sequence = &done.LastSequence
	pass.Generation = done.LastGeneration
	pass.PassID = storage.Hash([]byte("later poll"))
	idle, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if idle != done {
		t.Fatal("a new poll triggered a second capture")
	}

	paused := conf
	paused.Enabled = false
	paused.Revision++
	must(t, c.Configure(ctx, paused))
	f.rejectAssignment(t, c, f.input)
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	next.Expected = paused
	next.MinimumMinutes = 30
	newer.IntervalMinutes = 60
	next.Document, err = sourceorder.SignOrder(newer, f.service)
	must(t, err)
	limited, err := c.ApplyAssignment(ctx, next)
	must(t, err)
	if limited.Status.NextUnix != done.LastCompletedUnix+1800 || limited.Status.Config.StartUnix != limited.Status.Config.AssignmentAppliedUnix ||
		limited.Status.Config.IntervalSeconds != 3600 {
		t.Fatal("pause and immediate enable bypassed the local minimum")
	}
	f.reopen(t)
	pass.Config = limited.Status.Config
	still, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if still != limited.Status {
		t.Fatal("restart bypassed the existing local minimum")
	}
}

func TestImmediateAssignmentKeepsFailureRetryAcrossHold(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	f.order.StartNow = true
	f.input.AllowImmediate = true
	var err error
	f.input.Document, err = sourceorder.SignOrder(f.order, f.service)
	must(t, err)
	c := f.openControl(t)
	first, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	retry := time.Now().Unix() + first.Status.Config.RetrySeconds
	must(t, f.a.store.WithLock(ctx, func() error {
		s, err := f.a.loadSchedule()
		if err != nil {
			return err
		}
		s.Phase, s.RetryUnix, s.ErrorCode = "RETRY_WAIT", retry, "IO_UNAVAILABLE"
		s.Attempts, s.PassID = 1, storage.Hash([]byte("first failed attempt"))
		return f.a.saveSchedule(s)
	}))
	paused := first.Status.Config
	paused.Enabled = false
	paused.Revision++
	must(t, c.Configure(ctx, paused))
	f.reopen(t)
	c = f.openControl(t)
	status, err := c.Status(ctx)
	must(t, err)
	if status.Phase != "PAUSED" || status.RetryUnix != retry || status.NextUnix < retry || status.ErrorCode != "" {
		t.Fatal("local hold dropped the backoff", status)
	}
	f.input.Expected = paused
	f.order.Revision++
	f.order.OperationID = storage.Hash([]byte("immediate order during backoff"))
	f.input.Document, err = sourceorder.SignOrder(f.order, f.service)
	must(t, err)
	applied, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if applied.Status.RetryUnix != retry || applied.Status.NextUnix != retry || applied.Status.Phase != "READY" ||
		applied.Status.Attempts != 1 || applied.Status.LastSequence != 0 {
		t.Fatal("new assignment reset a pending retry")
	}
	f.reopen(t)
	pass := SchedulePass{Format: SchedulePassFormat, Profile: f.grant.Profile, PassID: storage.Hash([]byte("early poll")),
		Config: applied.Status.Config, Sequence: new(uint64)}
	waiting, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if waiting != applied.Status {
		t.Fatal("early poll bypassed the failed attempt deadline", waiting)
	}
}
