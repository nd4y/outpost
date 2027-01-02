package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

// The selected fixture file holds exactly one block. Hold each journal sample
// outside the locks so concurrent reporting and pause admission can proceed.
func TestWorkerRestoreProgressSignedWhileRunningPauseAndReceipt(t *testing.T) {
	f := newFixture(t)
	f.domain.Placement.Edges = nil
	f.cfg.Limits.OperationMillis = (45 * time.Second).Milliseconds()
	_, makeCommand := workerCommandFixture(t, f, 0, nil)
	w := f.nodes[0]
	ctx := t.Context()
	x, p := recoveryFixture(t, f)
	w.recovery = x
	raw := makeCommand("restore", f.generation, 1)
	env, _, err := command.VerifyEnvelope(raw, w.owner)
	must(t, err)
	enrollment := commandEnrollment(t, f)
	grant, err := management.VerifyEnrollment(enrollment, w.owner)
	must(t, err)
	reached, advance, abort := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(abort)
	w.Fault = func(point string) error {
		if point != "worker-restore-progress-durable" {
			return nil
		}
		select {
		case reached <- struct{}{}:
		case <-abort:
			return context.Canceled
		}
		select {
		case <-advance:
			return nil
		case <-abort:
			return context.Canceled
		}
	}
	sample := func(attempt uint64, checked int) {
		t.Helper()
		select {
		case <-reached:
		case <-time.After(35 * time.Second):
			t.Fatal("restore progress not recorded", actionRecord(t, w, raw).Work)
		}
		op := actionRecord(t, w, raw)
		if !op.runningRestore() || op.Work.Attempts != attempt || op.Work.TotalObjects != 1 || op.Work.VerifiedObjects != checked ||
			op.Envelope != storage.Hash(raw) || op.Generation != f.generation {
			t.Fatal("unexpected active restore sample", op.Work)
		}
	}
	ack, err := w.ExecuteCommand(ctx, raw)
	must(t, err)
	if len(ack) != 0 {
		t.Fatal("admission reported completion")
	}
	stop := start(t, w)
	sample(1, 0)
	advance <- struct{}{}
	sample(1, 1)
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	snapshot, err := w.ManagementSnapshot(bounded, enrollment, env.Request.Domain)
	must(t, err)
	reporter, err := w.OpenReporter(bounded, storage.Hash([]byte("restore-progress")), env.Request.Domain, enrollment, true)
	must(t, err)
	encoded, err := reporter.Enqueue(bounded, snapshot)
	must(t, err)
	must(t, reporter.Close())
	report, err := management.VerifyReport(encoded, grant, time.Now())
	must(t, err)
	if len(report.Commands) != 1 {
		t.Fatal("expected one scoped command")
	}
	c := report.Commands[0]
	if c.Operation != env.Request.Operation || c.EnvelopeDigest != storage.Hash(raw) || c.Phase != "RUNNING" ||
		c.Attempts != 1 || c.VerifiedObjects != 1 || c.TotalObjects != 1 || c.NextAttemptMillis != 0 || !c.CleanupPending ||
		c.FinishedUnix != 0 || c.Restore != nil || c.Verification != "" || c.VerifiedUnix != 0 || c.ResultDigest != "" || c.ErrorCode != "" {
		t.Fatal("staged blocks were lost or mistaken for a verified restore")
	}
	if bytes.Contains(encoded, []byte(p.Directory)) || bytes.Contains(encoded, []byte("dataset/")) {
		t.Fatal("private recovery metadata leaked")
	}
	pause := makeCommand("pause", "", 2)
	paused := make(chan error, 1)
	go func() {
		_, err := w.ExecuteCommand(ctx, pause)
		paused <- err
	}()
	wait(t, func() bool {
		state, err := w.Status(ctx)
		return err == nil && state.Controls.Domains[env.Request.Domain]
	})
	advance <- struct{}{}
	select {
	case err := <-paused:
		must(t, err)
	case <-time.After(12 * time.Second):
		t.Fatal("pause did not join the restore")
	}
	op := actionRecord(t, w, raw)
	if op.Work.Phase != "QUEUED" || op.Work.TotalObjects != 0 || op.Work.VerifiedObjects != 0 || len(op.Ack) != 0 || len(op.Result) != 0 {
		t.Fatal("pause retained progress or confirmed a result", op.Work)
	}
	output := filepath.Join(p.Directory, "results", env.Request.Operation)
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("paused result was published", err)
	}
	_, err = w.ExecuteCommand(ctx, makeCommand("resume", "", 3))
	must(t, err)
	sample(2, 0)
	advance <- struct{}{}
	sample(2, 1)
	advance <- struct{}{}
	waitFor(t, 35*time.Second, func() bool {
		op = actionRecord(t, w, raw)
		return len(op.Ack) != 0
	})
	stop()
	signed := verifyWorkerAck(t, w, raw, op.Ack)
	if signed.State != "COMPLETE" || signed.ResultDigest != storage.Hash(op.Result) || op.Work.CleanupPending ||
		op.Work.VerifiedObjects != 0 || op.Work.TotalObjects != 0 || op.Work.Attempts != 2 {
		t.Fatal("completion did not replace attempt progress with the signed result", op.Work)
	}
	body, err := os.ReadFile(filepath.Join(output, "data", "dataset", "данные.bin"))
	must(t, err)
	if !bytes.Equal(body, f.content) {
		t.Fatal("restored bytes changed")
	}
	snapshot, err = w.ManagementSnapshot(ctx, enrollment, env.Request.Domain)
	must(t, err)
	if len(snapshot.Commands) != 1 || snapshot.Commands[0].Restore == nil || snapshot.Commands[0].ResultDigest != signed.ResultDigest ||
		snapshot.Commands[0].VerifiedObjects != 0 || snapshot.Commands[0].TotalObjects != 0 {
		t.Fatal("completion report lost the authenticated receipt or kept staged counters")
	}
}

func TestWorkerRestoreProgressRejectsInvalidSignedState(t *testing.T) {
	f := newFixture(t)
	f.domain.Placement.Edges = nil
	_, makeCommand := workerCommandFixture(t, f, 0, nil)
	w := f.nodes[0]
	raw := makeCommand("restore", f.generation, 1)
	env, _, err := command.VerifyEnvelope(raw, w.owner)
	must(t, err)
	_, err = w.ExecuteCommand(t.Context(), raw)
	must(t, err)
	s, err := w.Status(t.Context())
	must(t, err)
	id := env.Request.Operation
	sample := s.Controls.Operations[id]
	// Old queued commands have no progress, which must remain readable.
	must(t, w.validateControls(s.Controls))
	sample.Work = &CommandWork{Phase: "RUNNING", Attempts: 1, CleanupPending: true, VerifiedObjects: 1, TotalObjects: 2}
	s.Controls.Operations[id] = sample
	must(t, w.signControls(s.Controls))
	must(t, w.validateControls(s.Controls))
	for _, mutate := range []func(*CommandRecord){
		func(op *CommandRecord) { op.Work.Phase = "QUEUED" },
		func(op *CommandRecord) { op.Work.Phase = "RETRY_WAIT" },
		func(op *CommandRecord) { op.Work.Attempts = 0 },
		func(op *CommandRecord) { op.Work.CleanupPending = false },
		func(op *CommandRecord) { op.Work.NextMillis = 1 },
		func(op *CommandRecord) { op.Work.ErrorCode = "CANCELED" },
		func(op *CommandRecord) { op.Work.VerifiedObjects = 3 },
		func(op *CommandRecord) { op.Work.TotalObjects = int(maxRestoreProgressBlocks + 1) },
		func(op *CommandRecord) { op.Result = []byte("premature") },
		func(op *CommandRecord) { op.Ack = []byte("premature") },
	} {
		op, work := sample, *sample.Work
		op.Work = &work
		mutate(&op)
		s.Controls.Operations[id] = op
		must(t, w.signControls(s.Controls))
		if !errors.Is(w.validateControls(s.Controls), ErrDenied) {
			t.Fatal("invalid progress persisted outside a running attempt", work)
		}
		if _, err := commandObservations(s, op.Tenant, op.Domain); err == nil {
			t.Fatal("invalid restore progress was reportable", work)
		}
	}
}

func TestWorkerRestoreProgressRestartRequeuesInterruptedAttempt(t *testing.T) {
	f := newFixture(t)
	f.domain.Placement.Edges = nil
	f.cfg.Limits.OperationMillis = (75 * time.Second).Milliseconds()
	_, makeCommand := workerCommandFixture(t, f, 0, nil)
	w := f.nodes[0]
	ctx := t.Context()
	_, p := recoveryFixture(t, f)
	raw := makeCommand("restore", f.generation, 1)
	// Kill after staging and before the publication gate. The fresh worker
	// reads the original signed state before reconciling on its execution lease.
	in := commandChild{planningChild: planningChild{
		Directory: w.dir, Node: w.node, Point: "recovery-data-durable", Owner: w.owner,
		Certificate: w.cert.Certificate[0], CA: f.ca.cert.Raw, Key: w.cert.PrivateKey.(ed25519.PrivateKey),
	}, Envelope: raw, Run: true, Recovery: &p}
	data, err := json.Marshal(in)
	must(t, err)
	file := filepath.Join(f.base, "recovery-progress-child.json")
	must(t, os.WriteFile(file, data, 0600))
	// Allow the operation budget plus startup time, within the envelope's
	// 120-second window. A timeout kill must never count as a fault injection.
	bounded, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, os.Args[0], "-test.run=^TestWorkerCommandSIGKILLChild$")
	child.WaitDelay = 5 * time.Second
	child.Env = append(os.Environ(), "OUTPOST_WORKER_COMMAND_CHILD="+file)
	output, err := child.CombinedOutput()
	if bounded.Err() != nil {
		t.Fatalf("restore child timed out or was canceled: %v", bounded.Err())
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("restore child did not reach interruption: %v %.600s", err, output)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected child exit: %v %.600s", err, output)
	}
	other, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, err)
	defer other.Close()
	staged := actionRecord(t, other, raw)
	if !staged.runningRestore() || staged.Work.VerifiedObjects != 1 || staged.Work.TotalObjects != 1 {
		t.Fatal("missing durable staged progress after interruption", staged.Work)
	}
	// A keyless worker reconciles the command but cannot begin a new restore.
	stop := start(t, other)
	waitFor(t, 20*time.Second, func() bool { return actionRecord(t, other, raw).Work.Phase == "QUEUED" })
	stop()
	queued := actionRecord(t, other, raw)
	if queued.Work.Attempts != 1 || queued.Work.VerifiedObjects != 0 || queued.Work.TotalObjects != 0 ||
		!queued.Work.CleanupPending || len(queued.Result) != 0 || len(queued.Ack) != 0 {
		t.Fatal("interrupted restore progress escaped its attempt", queued.Work)
	}
}
