package worker

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

func TestWorkerHistoricalMissingRepairAfterNewGeneration(t *testing.T) {
	f := newFixture(t)
	w := f.nodes[0]
	bindFixture(t, f, w)
	ctx := t.Context()
	run := startExternalHistory(t, f, auditFixtureInterval)
	status, err := w.Status(ctx)
	must(t, err)
	previous, err := w.ScheduledExternalAuditStatus(ctx, run.firstOp)
	must(t, err)
	if previous.State != "MISSING" || previous.Repair != nil || len(status.Jobs) != 2 ||
		!reflect.DeepEqual(run.writes, run.target.Snapshot().Writes) {
		t.Fatal("a wider audit window alone admitted historical repair")
	}
	receipts := make(map[string][]byte)
	for _, op := range []string{run.firstOp, run.nextOp} {
		item := status.Jobs[op]
		if item.Phase != "COMPLETE" || len(item.Receipt) == 0 {
			t.Fatal("original upload receipt missing")
		}
		receipts[op] = bytes.Clone(item.Receipt)
	}
	plan, err := w.state.Read("upload-plan-" + run.firstOp + ".json")
	must(t, err)
	raw, grant, ok := run.cfg.UploadDelegation(status.Jobs[run.firstOp].Job.Delegation)
	if !ok || !grant.AllowMissingRepair {
		t.Fatal("missing planner authorization")
	}
	f.domain.ExternalRepairGenerations = 2
	f.cfg.Revision++
	f.config(t, 0, nil)

	// Let each real scheduler window elapse without continuously rereading the ledger.
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	awaitAudit := func(state string, after int64) ExternalAuditStatus {
		t.Helper()
		var result ExternalAuditStatus
		waitFor(t, 90*time.Second, func() bool {
			<-poll.C
			result, err = w.ScheduledExternalAuditStatus(ctx, run.firstOp)
			return err == nil && result.State == state && result.FinishedUnix > after
		})
		return result
	}
	part := strings.TrimPrefix(run.oldPart, "part-")
	path := run.target.Path(run.oldPart)
	for loss := 1; loss <= 2; loss++ {
		if loss == 2 {
			must(t, os.Remove(path))
		}
		t.Logf("waiting for historical loss %d and its independent repair", loss)
		missing := awaitAudit("MISSING", previous.FinishedUnix)
		if missing.Repair == nil || missing.Repair.Part != part || missing.Repair.ObservedUnix != missing.FinishedUnix {
			t.Fatal("historical loss did not identify the missing part")
		}
		job := control.UploadRepairJob(raw, grant, f.generation, w.node, *missing.Repair)
		if _, exists := receipts[job.Operation]; exists {
			t.Fatal("new loss reused a completed operation")
		}
		waitFor(t, 90*time.Second, func() bool {
			<-poll.C
			status, err = w.Status(ctx)
			must(t, err)
			item := status.Jobs[job.Operation]
			if item.Phase == "BLOCKED" || item.Phase == "WITHDRAWN" {
				t.Fatal("historical repair did not run", item.Phase, item.ErrorCode)
			}
			return item.Phase == "COMPLETE"
		})
		item := status.Jobs[job.Operation]
		var receipt upload.Receipt
		must(t, json.Unmarshal(item.Receipt, &receipt))
		if !reflect.DeepEqual(item.Job, job) || receipt.Operation != job.Operation ||
			receipt.Generation != f.generation || receipt.Target != job.Target || receipt.Executor != w.node {
			t.Fatal("repair receipt belongs to a different operation")
		}
		receipts[job.Operation] = bytes.Clone(item.Receipt)
		previous = awaitAudit("VERIFIED_CIPHERTEXT", missing.FinishedUnix)
		proof := previous.Receipt
		if proof == nil || proof.Plan != storage.Hash(plan) || proof.Generation != f.generation ||
			proof.Target != job.Target || proof.ObservedUnix <= missing.FinishedUnix || previous.Repair != nil {
			t.Fatal("scheduled audit did not reverify the original upload after repair")
		}
		payload, err := os.ReadFile(path)
		must(t, err)
		if storage.Hash(payload) != part {
			t.Fatal("repaired ciphertext differs from the original part")
		}
		writes := run.target.Snapshot().Writes
		if writes[run.oldPart] != run.writes[run.oldPart]+loss {
			t.Fatal("expected one successful write per loss")
		}
		for name, count := range writes {
			if strings.HasPrefix(name, "part-") && name != run.oldPart && count != run.writes[name] {
				t.Fatal("repair rewrote an unrelated part")
			}
		}
		current, err := w.Status(ctx)
		must(t, err)
		if len(current.Jobs) != len(receipts) {
			t.Fatal("unexpected repair operation count")
		}
		for op, original := range receipts {
			if current.Jobs[op].Phase != "COMPLETE" || !bytes.Equal(current.Jobs[op].Receipt, original) {
				t.Fatal("repair changed previously committed evidence")
			}
		}
	}
	run.stop()
	restoreRepairedHistory(t, f, run)
}

func restoreRepairedHistory(t *testing.T, f *fixture, run externalHistoryRun) {
	t.Helper()
	ctx := t.Context()
	w := f.nodes[0]
	trust := f.domain.Trust
	nextContent, err := os.ReadFile(filepath.Join(f.base, "changed-input"))
	must(t, err)
	kit := filepath.Join(f.base, "source-kit")
	store, err := filekit.OpenStore(kit, f.dataOwner, false)
	must(t, err)
	_, first, err := store.LoadVersion(f.version)
	must(t, err)
	_, next, err := store.LoadVersion(run.nextVersion)
	must(t, err)
	must(t, store.Close())
	for _, path := range []string{filepath.Join(f.base, "input"), filepath.Join(f.base, "changed-input"),
		kit, filepath.Join(DomainDirectory(w.dir, trust), "replica")} {
		must(t, os.Rename(path, path+"-unavailable"))
	}

	owner := f.dataOwner
	owner.SigningKey = nil
	before := run.putAttempts.Load()
	backend, err := w.resolve(ctx, run.cfg.Targets[0].Profile)
	must(t, err)
	defer backend.Close()
	for i, want := range []struct {
		id, version, name string
		content           []byte
	}{
		{f.generation, f.version, first.Names[0], f.content},
		{run.next, run.nextVersion, next.Names[0], nextContent},
	} {
		raw, err := backend.Catalog(ctx, want.id, trust)
		must(t, err)
		dest := filepath.Join(f.base, "recovered-"+want.id)
		selection := generation.RecoverySelection{Versions: []string{want.version}}
		receipt, err := generation.RecoverCatalog(ctx, want.id, raw, trust, owner, selection, backend.ReadBlob, dest)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(dest, want.name))
		must(t, err)
		if !receipt.CheckpointMatch || receipt.Generation != want.id || receipt.Sequence != uint64(i+1) ||
			receipt.Restored.Files != 1 || !bytes.Equal(got, want.content) {
			t.Fatalf("independent external recovery of generation %d failed", i+1)
		}
	}
	if run.putAttempts.Load() != before {
		t.Fatal("external recovery attempted a write")
	}
}
