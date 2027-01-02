package sourceagent

import (
	"errors"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceScheduleProgressFollowsOnlyTheAdmittedCapture(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f)
	pass.Config.Revision++
	pass.Config.IntervalSeconds = 3600
	must(t, f.a.ConfigureSchedule(ctx, pass.Config))

	// Stop after durable capture but before its acknowledgement by the
	// scheduler. COMPLETE on this observer cannot substitute for that receipt.
	f.a.Fault = func(point string) error {
		if point == "source-schedule-head-observed" {
			return errors.New("stop before schedule completion")
		}
		return nil
	}
	var samples []capture.Progress
	waiting, err := f.a.RunSchedulePassWithCaptureProgress(ctx, pass, func(p capture.Progress) {
		samples = append(samples, p)
	})
	must(t, err)
	f.a.Fault = nil
	head, err := f.a.load()
	must(t, err)
	if waiting.Phase != "RETRY_WAIT" || waiting.Attempts != 1 || waiting.PassID != pass.PassID ||
		waiting.LastSequence != 0 || head.Phase != "COMPLETE" || head.Sequence != 1 {
		t.Fatal("missing durable successor awaiting reconciliation")
	}
	n := len(samples)
	if n < 3 || samples[0].Phase != "PLANNED" || samples[0].CompletedFiles != 0 || samples[1].Phase != "CAPTURING" ||
		samples[n-1].Phase != "COMPLETE" || samples[n-1].CompletedFiles != 1 {
		t.Fatal("missing capture progress for the admitted pass")
	}
	const size = int64(len("source") * 65536)
	var read bool
	for _, p := range samples {
		if p.TotalFiles != 1 || p.ObservedUnix <= 0 {
			t.Fatal("unexpected capture counters")
		}
		if p.Phase == "CAPTURING" && p.CurrentFileBytes == size && p.CurrentFileSize == size && p.CompletedFiles == 0 {
			read = true
		}
	}
	if !read {
		t.Fatal("missing byte progress for the captured file")
	}

	var unexpected int
	observe := func(capture.Progress) { unexpected++ }
	pass.Sequence, pass.Generation, pass.ReconcileOnly = &head.Sequence, head.Generation, true
	other := pass
	other.PassID = storage.Hash([]byte("other scheduled attempt"))
	if _, err := f.a.RunSchedulePassWithCaptureProgress(ctx, other, observe); !errors.Is(err, ErrScheduleChanged) {
		t.Fatal("reconciled a different attempt")
	}
	done, err := f.a.RunSchedulePassWithCaptureProgress(ctx, pass, observe)
	must(t, err)
	if done.Phase != "READY" || done.Attempts != 1 || done.PassID != pass.PassID ||
		done.LastSequence != head.Sequence || done.LastGeneration != head.Generation {
		t.Fatal("failed to reconcile the original capture")
	}
	other.ReconcileOnly = false
	deferred, err := f.a.RunSchedulePassWithCaptureProgress(ctx, other, observe)
	must(t, err)
	if deferred != done || unexpected != 0 || len(samples) != n {
		t.Fatal("rejection, reconciliation or deferred work emitted progress or changed the next attempt")
	}

	// Make the next pass due on the same agent, without any progress observer.
	other.Config.Revision++
	must(t, f.a.ConfigureSchedule(ctx, other.Config))
	next, err := f.a.RunSchedulePass(ctx, other)
	must(t, err)
	if next.LastSequence != 2 || next.Attempts != 2 || next.PassID != other.PassID || unexpected != 0 || len(samples) != n {
		t.Fatal("next capture failed or retained a previous observer")
	}
}
