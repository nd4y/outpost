package worker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
)

func TestWorkerHistoricalRepairWithdrawnBeforeReplay(t *testing.T) {
	f := newFixture(t)
	w := f.nodes[0]
	bindFixture(t, f, w)
	ctx := t.Context()
	run := startExternalHistory(t, f, auditFixtureInterval)
	run.stop()
	puts := run.putAttempts.Load()
	before, err := w.Status(ctx)
	must(t, err)
	if puts == 0 || len(before.Jobs) != 2 || run.cfg.Domains[0].ExternalRepairGenerations != 0 {
		t.Fatal("auditing retained generations authorized a historical repair by default")
	}

	// Stop inside the scheduler, after the durable admission and before it
	// can dispatch the new job. Run joins all workers before we change policy.
	f.domain.ExternalRepairGenerations = 2
	f.cfg.Revision++
	broad := f.config(t, 0, nil)
	active, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	w.Fault = func(point string) error {
		if point == "external-repair-after-admission" {
			cancel()
			return active.Err()
		}
		return nil
	}
	must(t, w.Run(active))
	w.Fault = nil
	if active.Err() != context.Canceled || ctx.Err() != nil {
		t.Fatal("historical repair did not reach durable admission")
	}
	missing, err := w.ScheduledExternalAuditStatus(ctx, run.firstOp)
	must(t, err)
	if missing.State != "MISSING" || missing.Generation != f.generation || missing.Repair == nil ||
		"part-"+missing.Repair.Part != run.oldPart || missing.Repair.ObservedUnix != missing.FinishedUnix {
		t.Fatal("admission did not identify the lost historical part")
	}
	latest, err := w.ScheduledExternalAuditStatus(ctx, run.nextOp)
	must(t, err)
	raw, grant, ok := broad.UploadDelegation(before.Jobs[run.firstOp].Job.Delegation)
	if !ok || !grant.AllowMissingRepair {
		t.Fatal("missing planner authorization")
	}
	repair := control.UploadRepairJob(raw, grant, f.generation, w.node, *missing.Repair)
	queued, err := w.Status(ctx)
	must(t, err)
	pending := queued.Jobs[repair.Operation]
	if queued.Revision != broad.Revision || len(queued.Jobs) != 3 || pending.Binding != binding(repair) ||
		pending.Phase != "QUEUED" || pending.Attempts != 0 || len(pending.Receipt) != 0 || run.putAttempts.Load() != puts {
		t.Fatal("historical repair was not stopped in the queue before its first attempt")
	}

	// Keep the broad audit and both grants. Only the repair window changes.
	f.domain.ExternalRepairGenerations = 0
	f.cfg.Revision++
	narrow := f.config(t, 0, nil)
	if d := narrow.Domains[0]; d.ExternalAuditGenerations != 2 || !d.ExternalRepairMissing || d.ExternalRepairGenerations != 0 {
		t.Fatal("expected historical audits with repair limited to the latest generation")
	}
	reopened, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots, Resolve: w.resolve, Guard: w.guard})
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	stop := start(t, reopened)
	waitFor(t, 90*time.Second, func() bool {
		old, err := reopened.ScheduledExternalAuditStatus(ctx, run.firstOp)
		if err != nil || old.Generation != f.generation || old.FinishedUnix <= missing.FinishedUnix ||
			old.State != "MISSING" || old.Repair != nil || old.Receipt != nil {
			return false
		}
		current, err := reopened.ScheduledExternalAuditStatus(ctx, run.nextOp)
		return err == nil && current.FinishedUnix > latest.FinishedUnix && current.State == "VERIFIED_CIPHERTEXT" &&
			current.Receipt != nil && current.Receipt.Generation == run.next && current.Receipt.Target == grant.Profile.ID()
	})
	stop()
	after, err := reopened.Status(ctx)
	must(t, err)
	withdrawn := after.Jobs[repair.Operation]
	if after.Revision != narrow.Revision || len(after.Jobs) != 3 || withdrawn.Phase != "WITHDRAWN" ||
		withdrawn.ErrorCode != "POLICY_WITHDRAWN" || withdrawn.Binding != pending.Binding ||
		withdrawn.Attempts != 0 || withdrawn.NextMillis != 0 || len(withdrawn.Receipt) != 0 {
		t.Fatal("reopened worker did not withdraw the queued historical repair before execution")
	}
	for _, op := range []string{run.firstOp, run.nextOp} {
		got := after.Jobs[op]
		if got.Phase != "COMPLETE" || len(got.Receipt) == 0 || !bytes.Equal(got.Receipt, before.Jobs[op].Receipt) {
			t.Fatal("withdrawal changed an original upload receipt")
		}
	}
	// Recover into an empty replica so the worker's local objects cannot
	// conceal a loss of access to the current generation.
	backend, err := reopened.resolve(ctx, grant.Profile)
	must(t, err)
	defer backend.Close()
	destination := filepath.Join(f.base, "current-from-target")
	must(t, os.Mkdir(destination, 0700))
	replica, err := generation.Open(destination, f.domain.Trust, true)
	must(t, err)
	defer replica.Close()
	must(t, backend.Recover(ctx, run.next, replica))
	must(t, replica.VerifyComplete(ctx, run.next))
	if _, err := os.Stat(run.target.Path(run.oldPart)); !errors.Is(err, os.ErrNotExist) ||
		run.putAttempts.Load() != puts || !reflect.DeepEqual(run.writes, run.target.Snapshot().Writes) {
		t.Fatal("withdrawn repair attempted a write or the lost part reappeared")
	}
}
