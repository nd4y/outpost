package management

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReporterPullStaleObservationAndLostAckAcrossRestart(t *testing.T) {
	h := newHTTPFixture(t)
	r, opts, _ := reporterFixture(t, h)
	ctx := context.Background()
	enrollment, err := r.Enrollment(ctx)
	must(t, err)
	schedule := DispatchConfig{Format: DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 3, AttemptSeconds: 5}
	must(t, r.SetDispatch(ctx, schedule))
	old := reporterSnapshot(t, h.f, time.Now().Unix()-60)
	raw, err := r.EnqueuePull(ctx, enrollment, schedule, old)
	must(t, err)
	must(t, r.Close())
	r, err = OpenReporter(opts)
	must(t, err)
	defer r.Close()
	pending, err := r.PullPending(ctx, enrollment, schedule)
	must(t, err)
	if !bytes.Equal(pending, raw) {
		t.Fatal("re-sampled an outstanding observation")
	}
	receipt, err := h.f.r.PublishReport(ctx, h.f.e.Node, h.f.e.Tenant, h.f.e.Node, raw)
	must(t, err)
	view, err := h.f.r.Report(ctx, h.f.p, h.f.e.Tenant, h.f.e.Node, opts.Domain, 5*time.Second)
	must(t, err)
	if view.State != "STALE" || view.ObservedUnix != old.ObservedUnix {
		t.Fatal("late delivery refreshed observation")
	}
	for _, change := range []func(*Receipt){
		func(a *Receipt) { a.ObservedUnix++ }, func(a *Receipt) { a.State = "FAILED" },
		func(a *Receipt) { a.RequestDigest = id("different") }, func(a *Receipt) { a.Operation = id("different") },
		func(a *Receipt) { a.ResultDigest = id("different") }, func(a *Receipt) { a.ErrorCode = "DENIED" },
		func(a *Receipt) { a.Format = "different" },
	} {
		wrong := receipt
		change(&wrong)
		if err = r.AcknowledgePull(ctx, enrollment, schedule, wrong); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted altered acknowledgement", err)
		}
	}
	r.Fault = func(point string) error {
		if point == "management-reporter-ack-durable" {
			return errors.New("reply lost")
		}
		return nil
	}
	if err = r.AcknowledgePull(ctx, enrollment, schedule, receipt); err == nil {
		t.Fatal("ack loss not simulated")
	}
	r.Fault = nil
	must(t, r.AcknowledgePull(ctx, enrollment, schedule, receipt))
	latest := reporterSnapshot(t, h.f, time.Now().Unix())
	next, err := r.EnqueuePull(ctx, enrollment, schedule, latest)
	must(t, err)
	must(t, r.AcknowledgePull(ctx, enrollment, schedule, receipt))
	pending, err = r.PullPending(ctx, enrollment, schedule)
	must(t, err)
	if !bytes.Equal(next, pending) {
		t.Fatal("delayed ack dropped newer report")
	}
	newest := reportReceipt(next, latest.ObservedUnix)
	must(t, r.AcknowledgePull(ctx, enrollment, schedule, newest))
	if err = r.AcknowledgePull(ctx, enrollment, schedule, receipt); !errors.Is(err, ErrConflict) {
		t.Fatal("receipt older than last ack accepted", err)
	}
}

func TestReporterPullFencesScheduleGrantAndJournal(t *testing.T) {
	h := newHTTPFixture(t)
	r, opts, _ := reporterFixture(t, h)
	defer r.Close()
	ctx := context.Background()
	grant, err := r.Enrollment(ctx)
	must(t, err)
	off := DispatchConfig{Format: DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 10, AttemptSeconds: 5}
	if _, err = r.PullPending(ctx, grant, off); err == nil {
		t.Fatal("missing dispatch accepted")
	}
	must(t, r.SetDispatch(ctx, off))
	snap := reporterSnapshot(t, h.f, time.Now().Unix())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = r.EnqueuePull(canceled, grant, off, snap); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled enqueue accepted", err)
	}
	on := off
	on.Revision++
	on.Enabled = true
	must(t, r.SetDispatch(ctx, on))
	if _, err = r.EnqueuePull(ctx, grant, off, snap); !errors.Is(err, ErrDenied) {
		t.Fatal("stale dispatch accepted", err)
	}
	if _, err = r.PullPending(ctx, grant, on); !errors.Is(err, ErrDenied) {
		t.Fatal("concurrent push allowed", err)
	}
	off.Revision = 3
	must(t, r.SetDispatch(ctx, off))
	raw, err := r.EnqueuePull(ctx, grant, off, snap)
	must(t, err)
	ack := reportReceipt(raw, snap.ObservedUnix)
	if err = r.AcknowledgePull(canceled, grant, off, ack); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled ack accepted", err)
	}
	next := h.f.e
	next.Revision++
	fresh, err := SignEnrollment(next, h.f.owner)
	must(t, err)
	must(t, r.Renew(ctx, fresh))
	if _, err = r.PullPending(ctx, grant, off); !errors.Is(err, ErrDenied) {
		t.Fatal("obsolete grant accepted", err)
	}
	if err = r.AcknowledgePull(ctx, grant, off, ack); !errors.Is(err, ErrDenied) {
		t.Fatal("obsolete grant ack accepted", err)
	}
	if err = r.AcknowledgePull(ctx, fresh, off, ack); !errors.Is(err, ErrConflict) {
		t.Fatal("superseded report ack accepted", err)
	}
	must(t, os.Remove(filepath.Join(opts.Directory, "reporter.json")))
	if _, err = r.PullPending(ctx, fresh, off); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing queue recreated", err)
	}
}
