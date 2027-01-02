package worker

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

func TestWorkerHistoricalRepairsShareSingleSlot(t *testing.T) {
	f := newFixture(t)
	w := f.nodes[0]
	bindFixture(t, f, w)
	ctx := t.Context()
	// The first operation's timeout cannot free the slot within the test.
	f.cfg.Limits.OperationMillis = 180000
	run := startExternalHistory(t, f, auditFixtureInterval)
	run.stop()
	before, err := w.Status(ctx)
	must(t, err)
	if run.cfg.Limits.Parallel != 1 || len(before.Jobs) != 2 {
		t.Fatal("expected only the two original uploads on one worker slot")
	}

	// Remove another distinct dependency of the old version, leaving
	// the current version intact. The original signed map defines read order.
	tasks := func(op string) []upload.Task {
		t.Helper()
		raw, err := w.state.Read("upload-plan-" + op + ".json")
		must(t, err)
		p, err := upload.Verify(raw, upload.Authority{Generation: f.domain.Trust, Planner: f.domain.Planner})
		must(t, err)
		parts, err := p.Tasks()
		must(t, err)
		return parts
	}
	current := make(map[string]bool)
	for _, task := range tasks(run.nextOp) {
		current[task.Part.ID] = true
	}
	first, second := strings.TrimPrefix(run.oldPart, "part-"), ""
	for _, task := range tasks(run.firstOp) {
		if id := task.Part.ID; id != first && !current[id] {
			second = id
			break
		}
	}
	if second == "" {
		t.Fatal("expected two independent parts in the historical generation")
	}
	must(t, os.Remove(run.target.Path("part-"+second)))
	f.domain.ExternalRepairGenerations = 2
	f.cfg.Revision++
	f.config(t, 0, nil)
	stop := start(t, w)
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	waitFor(t, 90*time.Second, func() bool {
		<-poll.C
		s, err := w.Status(ctx)
		must(t, err)
		complete := 0
		for _, item := range s.Jobs {
			if item.Job.MissingRepair == nil {
				continue
			}
			if item.Phase == "BLOCKED" || item.Phase == "WITHDRAWN" {
				t.Fatal("historical repair lost its active authorization", item.Phase, item.ErrorCode)
			}
			if item.Phase == "COMPLETE" {
				complete++
			}
		}
		if complete != 2 {
			return false
		}
		proof, err := w.ScheduledExternalAuditStatus(ctx, run.firstOp)
		return err == nil && proof.State == "VERIFIED_CIPHERTEXT" && proof.Receipt != nil &&
			proof.Receipt.Generation == f.generation && proof.Repair == nil
	})
	stop()
	after, err := w.Status(ctx)
	must(t, err)
	if len(after.Jobs) != 4 {
		t.Fatal("expected two upload and two repair receipts")
	}
	for _, op := range []string{run.firstOp, run.nextOp} {
		item := after.Jobs[op]
		if item.Phase != "COMPLETE" || len(item.Receipt) == 0 || !bytes.Equal(item.Receipt, before.Jobs[op].Receipt) {
			t.Fatal("repair changed the original upload evidence")
		}
	}
	byPart := make(map[string]JobState)
	for op, item := range after.Jobs {
		if repair := item.Job.MissingRepair; repair != nil {
			var receipt upload.Receipt
			must(t, json.Unmarshal(item.Receipt, &receipt))
			if item.Phase != "COMPLETE" || receipt.Operation != op || receipt.Generation != f.generation ||
				receipt.Executor != w.node || receipt.Target != run.cfg.Targets[0].ID {
				t.Fatal("repair receipt does not identify this operation and generation")
			}
			byPart[repair.Part] = item
		}
	}
	a, b := byPart[first], byPart[second]
	if a.Attempts < 2 || b.Attempts < 1 || a.Job.MissingRepair.ObservedUnix >= b.Job.MissingRepair.ObservedUnix {
		t.Fatal("first repair did not yield to a separate later observation of the second loss")
	}
	writes := run.target.Snapshot().Writes
	for _, part := range []string{first, second} {
		name := "part-" + part
		data, err := os.ReadFile(run.target.Path(name))
		must(t, err)
		if storage.Hash(data) != part || writes[name] != run.writes[name]+1 {
			t.Fatal("missing part did not receive exactly one verified replacement")
		}
	}
}
