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
	"github.com/nd4y/outpost/internal/teststore"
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

func TestPreparedPartAdmissionMatchesCanonicalSize(t *testing.T) {
	dir := teststore.Root(t)
	root, err := os.OpenRoot(dir)
	must(t, err)
	defer root.Close()
	id, other := storage.Hash([]byte("pending")), storage.Hash([]byte("other"))
	j := Journal{root: root, planID: storage.Hash([]byte("plan")), worker: storage.Hash([]byte("worker")), tasks: map[string]bool{id: true, other: true}}
	path := filepath.Join(dir, "state.json")
	encode := func(revision, attempts uint64, round int64) []byte {
		t.Helper()
		s := State{Format: Format, Plan: j.planID, Worker: j.worker, Revision: revision, Phase: "TRANSFERRING",
			Parts: map[string]Progress{
				id:    {Round: round, Attempts: attempts, SubmittedBytes: 123},
				other: {Round: 8, Attempts: 3, Complete: true, SubmittedBytes: 65536},
			}}
		data, err := json.Marshal(s)
		must(t, err)
		return data
	}
	const limit = ^uint64(0)
	const lastRound = int64(limit >> 1)
	for _, c := range []struct {
		revision, attempts uint64
		old, next          int64
	}{
		{0, 1, 0, 0},
		{9, 99, 9, 10},
		{99, 8, 100, 9},
		{8, 9, 0, lastRound},
		{limit - 1, limit - 1, lastRound, 0},
	} {
		before := encode(c.revision, c.attempts, c.old)
		must(t, os.WriteFile(path, before, 0600))
		want := len(encode(c.revision+1, c.attempts+1, c.next))
		calls := 0
		j.CheckWrite = func(_ context.Context, name string, size int) error {
			calls++
			if name != "state.json" || size != want {
				t.Fatalf("case %+v: checked %q size %d, want state.json size %d", c, name, size, want)
			}
			return nil
		}
		must(t, j.checkPreparedPart(t.Context(), id, c.next))
		after, err := os.ReadFile(path)
		must(t, err)
		if calls != 1 || !bytes.Equal(before, after) {
			t.Fatal("expected one admission and no durable change", c)
		}
	}

	checks := 0
	j.CheckWrite = func(context.Context, string, int) error {
		checks++
		return storage.ErrCapacity
	}
	valid := encode(9, 9, 9)
	for _, c := range []struct {
		raw   []byte
		round int64
		want  error
	}{
		{encode(limit, 1, 0), 0, ErrDenied},
		{encode(1, limit, 0), 0, ErrDenied},
		{valid, -1, ErrDenied},
		{append(valid, ' '), 10, ErrConflict},
		{valid, 10, storage.ErrCapacity},
	} {
		must(t, os.WriteFile(path, c.raw, 0600))
		if err = j.checkPreparedPart(t.Context(), id, c.round); !errors.Is(err, c.want) {
			t.Fatalf("expected %v, got %v", c.want, err)
		}
	}
	j.Guard = func(context.Context) error { return storage.ErrUnavailable }
	if !errors.Is(j.checkPreparedPart(t.Context(), id, 10), storage.ErrUnavailable) || checks != 1 {
		t.Fatal("invalid state or guard refusal reached admission")
	}
}
