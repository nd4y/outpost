package sourceagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceSchedulePassDeadlineValidation(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	control := f.openControl(t)
	installed, err := control.ApplyAssignment(ctx, f.input)
	must(t, err)
	pass := SchedulePass{Format: SchedulePassFormat, Profile: f.grant.Profile, PassID: storage.Hash([]byte("deadline")),
		Config: installed.Status.Config, Sequence: new(uint64)}
	legacy, err := json.Marshal(pass)
	must(t, err)
	if bytes.Contains(legacy, []byte("deadlineUnix")) {
		t.Fatal("an omitted pass deadline changed the legacy request")
	}
	for _, invalid := range []int64{-1, 1<<40 + 1} {
		pass.DeadlineUnix = invalid
		rejectSchedulePass(t, f.a, pass, ErrInvalid)
	}
	pass.DeadlineUnix = time.Now().Unix()
	rejectSchedulePass(t, f.a, pass, ingress.ErrDenied)
	pass.DeadlineUnix = 1 << 40
	// A later caller deadline neither extends the assignment nor makes it due.
	unchanged, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if unchanged != installed.Status {
		t.Fatal("pass deadline changed the installed schedule")
	}
	expired := pass
	expired.Config.AssignmentAppliedUnix = time.Now().Unix() - 2
	expired.Config.StartUnix = expired.Config.AssignmentAppliedUnix + expired.Config.IntervalSeconds
	expired.Config.AssignmentUntilUnix = expired.Config.AssignmentAppliedUnix + 1
	rejectSchedulePass(t, f.a, expired, ingress.ErrDenied)
	pass.Config.Enabled = false
	pass.Config.Revision++
	must(t, control.Configure(ctx, pass.Config))
	pass.ReconcileOnly = true
	rejectSchedulePass(t, f.a, pass, ErrInvalid)
}

func TestSourceSchedulePassDeadlineBoundsBothLeases(t *testing.T) {
	f := newFixture(t)
	pass := initialSchedulePass(t, f)
	ctx := t.Context()
	scheduler, err := statefile.OpenAt(f.a.root, "scheduler", 4096, false)
	must(t, err)
	defer scheduler.Close()
	var requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	f.registryMu.Unlock()
	for _, lease := range []*statefile.Store{scheduler, f.a.lease} {
		before, err := f.a.ScheduleStatus(ctx)
		must(t, err)
		must(t, lease.WithLock(ctx, func() error {
			outer, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			pass.DeadlineUnix = time.Now().Unix() + 2
			got, err := f.a.RunSchedulePass(outer, pass)
			if !errors.Is(err, context.DeadlineExceeded) || outer.Err() != nil ||
				time.Now().Unix() < pass.DeadlineUnix || got != (ScheduleStatus{}) {
				t.Fatalf("local deadline did not end lease wait: %v, %v", got, err)
			}
			return nil
		}))
		// Once the lease is free, even an exact retry cannot start past the cutoff.
		rejectSchedulePass(t, f.a, pass, ingress.ErrDenied)
		after, err := f.a.ScheduleStatus(ctx)
		must(t, err)
		head, err := f.a.Status(ctx)
		must(t, err)
		if after != before || head.Phase != "IDLE" || requests.Load() != 0 {
			t.Fatal("expired lease wait admitted a capture or recorded a retry")
		}
	}
}

func TestSourceSchedulePassDeadlineInterruptsTransferAndResumesSameOperation(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	prior, err := f.a.Status(ctx)
	must(t, err)
	checkpoint, err := f.a.Checkpoint(ctx)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(f.tree, "private.bin"), []byte("new scheduled version"), 0640))
	config := testSchedule()
	config.AttemptSeconds = 600
	must(t, f.a.ConfigureSchedule(ctx, config))
	pass := SchedulePass{Format: SchedulePassFormat, Profile: f.grant.Profile, PassID: storage.Hash([]byte("second version")),
		Config: config, Sequence: &prior.Sequence, Generation: prior.Generation}
	// Stage all objects before starting the short clock. Only the real catalog
	// exchange is held, independent of how long the initial disk writes took.
	f.a.Fault = func(point string) error {
		if point == "source-catalog-durable" {
			return errors.New("stop before catalog publication")
		}
		return nil
	}
	staged, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	f.a.Fault = nil
	pending, err := f.a.Status(ctx)
	must(t, err)
	if prior.Sequence != 1 || staged.Phase != "RETRY_WAIT" || staged.Attempts != 1 || staged.Operation == "" ||
		pending.Phase != "ACTIVE" || pending.Operation != staged.Operation || pending.Job == nil ||
		pending.Job.Phase != "SEALED" || !storage.ID(pending.Job.Generation) || pending.Job.Generation == prior.Generation {
		t.Fatal("expected a sealed successor to the original generation")
	}
	pass.Operation = staged.Operation
	time.Sleep(time.Until(time.Unix(staged.RetryUnix, 0)))
	var requests atomic.Int64
	disconnected := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	pass.DeadlineUnix = time.Now().Unix() + 6
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if requests.Add(1) != 1 || r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/catalog") ||
			time.Now().Unix() >= pass.DeadlineUnix {
			t.Error("unexpected request during bounded publication")
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		// Drain HTTP/1 before waiting for the peer to cancel the request.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
			close(disconnected)
		case <-release:
		}
		return true
	}
	f.registryMu.Unlock()
	outer, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	retry, err := f.a.RunSchedulePass(outer, pass)
	must(t, err)
	select {
	case <-disconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline did not cancel the pending catalog request")
	}
	if outer.Err() != nil || time.Now().Unix() < pass.DeadlineUnix || retry.Phase != "RETRY_WAIT" ||
		retry.ErrorCode != "TIMEOUT" || retry.Attempts != 2 || retry.Operation != pass.Operation || retry.PassID != pass.PassID ||
		retry.LastSequence != prior.Sequence || retry.LastGeneration != prior.Generation {
		t.Fatal("deadline lost the previous generation or retry binding", retry)
	}
	f.reopen(t)
	rejectSchedulePass(t, f.a, pass, ingress.ErrDenied)
	saved, err := f.a.Checkpoint(ctx)
	must(t, err)
	target, err := f.replica.Status(ctx)
	must(t, err)
	if !bytes.Equal(saved, checkpoint) || target.LatestComplete != prior.Generation || len(target.Complete) != 1 || requests.Load() != 1 {
		t.Fatal("interruption changed the checkpoint, published a successor or sent an extra request")
	}
	f.registryMu.Lock()
	f.intercept = nil
	f.registryMu.Unlock()
	time.Sleep(time.Until(time.Unix(retry.RetryUnix, 0)))
	pass.DeadlineUnix = time.Now().Unix() + 150
	done, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	head, err := f.a.Status(ctx)
	must(t, err)
	if done.Phase != "READY" || done.Attempts != 3 || done.PassID != pass.PassID || done.LastSequence != 2 ||
		done.LastGeneration != pending.Job.Generation || head.Phase != "COMPLETE" ||
		head.Operation != pass.Operation || head.Generation != done.LastGeneration || head.Sequence != done.LastSequence {
		t.Fatal("a fresh window did not finish the exact staged operation", done, head)
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}
