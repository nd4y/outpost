package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func TestJournalCoalescedProgressIsAtomicAndRechecksLease(t *testing.T) {
	f := fixtureBytes(t, 4<<20)
	target := f.server(t, "s3", 0, nil)
	raw := f.plan(t, target, 2, 1000)
	dir := filepath.Join(f.base, "coalesced")
	must(t, os.Mkdir(dir, 0700))
	j, err := Open(dir, raw, f.workers[0].ID, f.authority, true)
	must(t, err)
	defer func() { j.Close() }()
	tasks, err := j.plan.Tasks()
	must(t, err)
	if len(tasks) < 2*maxProgressBatch {
		t.Fatal("need two distinct full plan batches")
	}
	ctx := t.Context()
	var first, next []string
	var acks []partAcknowledgement
	for i := 0; i < maxProgressBatch; i++ {
		id := tasks[i].Part.ID
		first = append(first, id)
		next = append(next, tasks[i+maxProgressBatch].Part.ID)
		acks = append(acks, partAcknowledgement{id: id, round: 1, submitted: int64(i)})
	}
	must(t, j.beginParts(ctx, first, 0))
	snapshot := func() []byte {
		t.Helper()
		value, err := os.ReadFile(filepath.Join(dir, "state.json"))
		must(t, err)
		return value
	}
	before := snapshot()
	reject := func(parts []partAcknowledgement, ids []string, want error) {
		t.Helper()
		err := j.commitParts(ctx, parts, ids, 2)
		if !errors.Is(err, want) || !bytes.Equal(before, snapshot()) {
			t.Fatal("failed combined transaction changed the journal or returned the wrong error", err)
		}
	}
	reject(acks[:maxProgressBatch-1], next, ErrDenied)
	reject(append(acks, acks[0]), next, ErrDenied)
	reject(acks, append(next, next[0]), ErrDenied)
	reject(acks, []string{next[0], first[0]}, ErrDenied)
	reject(acks, []string{next[0], next[0]}, ErrDenied)
	bad := append([]partAcknowledgement(nil), acks...)
	bad[len(bad)-1].submitted = -1
	reject(bad, next, ErrDenied)
	j.Guard = func(context.Context) error { return storage.ErrUnavailable }
	reject(acks, next, storage.ErrUnavailable)
	j.Guard = nil
	j.Admit = func(string, int) (func(bool) error, error) { return nil, storage.ErrDenied }
	reject(acks, next, storage.ErrDenied)
	var guards, commits int
	j.Guard = func(context.Context) error { guards++; return nil }
	j.Admit = func(name string, size int) (func(bool) error, error) {
		return func(committed bool) error {
			if name != "state.json" || !committed || size != len(snapshot()) {
				t.Fatal("wrong combined admission")
			}
			commits++
			return nil
		}, nil
	}
	must(t, j.commitParts(ctx, acks, next, 2))
	if guards != 1 || commits != 1 {
		t.Fatal("expected one guarded, admitted state replacement", guards, commits)
	}
	must(t, j.Close())
	j, err = Open(dir, raw, f.workers[0].ID, f.authority, false)
	must(t, err)
	state, err := j.Status(ctx)
	must(t, err)
	if len(state.Parts) != 2*maxProgressBatch || state.Receipt != nil || state.Phase != "TRANSFERRING" {
		t.Fatal("wrong durable scope after reopening")
	}
	for i, ack := range acks {
		p, q := state.Parts[ack.id], state.Parts[next[i]]
		if !p.Complete || p.Round != ack.round || p.SubmittedBytes != ack.submitted ||
			q.Complete || q.Round != 2 || q.Attempts != 1 || q.SubmittedBytes != 0 {
			t.Fatal("one side of the journal update was lost")
		}
	}
	// The same signed two-worker plan rotates away from the original owner.
	// An intent cannot grant network access in the following slot.
	id := next[0]
	start := time.UnixMilli(j.plan.StartMillis + 2*j.plan.SlotMillis)
	round, end, owned := j.currentPartLease(id, start)
	newRound, _, newOwned := j.currentPartLease(id, end)
	if round != 2 || newRound != 3 || owned == newOwned ||
		newOwned != (j.plan.owner(id, 3) == j.worker) {
		t.Fatal("stale network authority after a slot boundary")
	}
}

func TestColdAuditCheckpointBoundaries(t *testing.T) {
	end := time.Unix(100, 0)
	slot := 500 * time.Millisecond
	cold := &cloudAudit{}
	warm := &cloudAudit{proofs: map[string]blobEvidence{"object": {}}}
	for _, c := range []struct {
		audit     *cloudAudit
		workers   int
		round     int64
		remaining time.Duration
		want      bool
	}{
		{nil, 2, 13, slot, false},
		{nil, 1, 10, slot + 1, false},
		{nil, 1, 10, slot, true},
		{nil, 1, 10, -slot, true},
		{nil, 1, 13, 2 * slot, false},
		{cold, 1, 10, slot + 1, false},
		{cold, 1, 12, 2 * slot, false},
		{cold, 1, 13, 2 * slot, true},
		{cold, 1, 9, 2 * slot, true},
		{cold, 1, 10, slot, true},
		{cold, 1, 10, -slot, true},
		{cold, 2, 10, 2 * slot, true},
		{warm, 1, 10, 2 * slot, true},
	} {
		if checkpointAtSlot(c.audit, c.workers, 10, c.round, end, end.Add(c.remaining), slot) != c.want {
			t.Fatalf("unexpected checkpoint at round %d for %d worker(s), time remaining %v, want %t", c.round, c.workers, c.remaining, c.want)
		}
	}
}

func TestJournalWorkerCoalescesOnlyAdjacentFullBatches(t *testing.T) {
	f := fixtureBytes(t, 2<<20)
	target := f.server(t, "s3", 0, nil)
	raw := f.plan(t, target, 1, 180000)
	dir := filepath.Join(f.base, "worker-coalesced")
	must(t, os.Mkdir(dir, 0700))
	j, err := Open(dir, raw, f.workers[0].ID, f.authority, true)
	must(t, err)
	defer j.Close()
	tasks, err := j.plan.Tasks()
	must(t, err)
	if len(tasks) <= maxProgressBatch || len(tasks) >= 2*maxProgressBatch {
		t.Fatal("need a full batch followed by a short batch")
	}
	type counts struct{ intents, complete int }
	var updates []counts
	j.Admit = func(name string, _ int) (func(bool) error, error) {
		return func(committed bool) error {
			if !committed || name != "state.json" {
				return nil
			}
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			var s State
			if err = json.Unmarshal(data, &s); err != nil {
				return err
			}
			if s.Phase == "TRANSFERRING" && len(s.Parts) > 0 {
				c := counts{intents: len(s.Parts)}
				for _, part := range s.Parts {
					if part.Complete {
						c.complete++
					}
				}
				updates = append(updates, c)
			}
			return nil
		}, nil
	}
	backend := f.backend(t, target, 0)
	result, err := j.Run(t.Context(), f.replicas[0], backend, f.keys[0])
	must(t, err)
	state, err := j.Status(t.Context())
	must(t, err)
	if result.CleanupPending || state.Phase != "COMPLETE" || state.Receipt == nil ||
		len(updates) != 3 || updates[0] != (counts{maxProgressBatch, 0}) ||
		updates[1] != (counts{len(tasks), maxProgressBatch}) || updates[2] != (counts{len(tasks), len(tasks)}) {
		t.Fatal("expected initial intents, a combined replacement and a separate final flush", updates)
	}
}
