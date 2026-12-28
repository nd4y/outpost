package generation

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
)

// A pre-upgrade permit has IDs but no signed sequence numbers. Access to
// retained bytes and a forward checkpoint must not depend on filling that gap.
func TestLegacyRetirementBlocksAmbiguousHistoryOnly(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "legacy")
	r := openTest(t, dir, tt)
	one, data := synthetic(t, tt, writer, 1, "prior")
	old, err := r.Receive(ctx, one, fetch(data))
	ok(t, err)
	latest, data := synthetic(t, tt, writer, 3, "retained")
	head, err := r.Receive(ctx, latest, fetch(data))
	ok(t, err)
	_, err = r.Maintain(ctx, permit(t, r, maintenance, old))
	ok(t, err)
	ok(t, r.locked(ctx, func(s *state) error {
		if s.Format != BranchStateFormat || len(s.GC) != 1 || s.Conflict != nil {
			t.Fatal("missing post-retirement sequence history")
		}
		for op, record := range s.GC {
			if len(record.Retired) != 1 || record.Retired[0] != (retiredCatalog{ID: old, Sequence: 1}) {
				t.Fatal("wrong retired sequence")
			}
			record.Retired = nil
			s.GC[op] = record
		}
		s.Format = MaintenanceStateFormat
		return r.save(*s)
	}))
	ok(t, r.Close())
	r, err = Open(dir, tt, false)
	ok(t, err)
	defer r.Close()
	before := forkFileBytes(t, dir, "state.json")
	if _, err = r.BeginHistorical(ctx, one); !errors.Is(err, ErrProtected) {
		t.Fatal("retired ID was forgotten", err)
	}
	for _, n := range []uint64{1, 2} {
		other, _ := synthetic(t, tt, writer, n, "unknown after legacy retirement")
		if _, err = r.BeginHistorical(ctx, other); !errors.Is(err, ErrMigrationRequired) {
			t.Fatal("inferred missing legacy sequence", err)
		}
	}
	ok(t, r.VerifyComplete(ctx, head))
	if !bytes.Equal(before, forkFileBytes(t, dir, "state.json")) {
		t.Fatal("legacy read changed the index")
	}
	later, objects := synthetic(t, tt, writer, 4, "later")
	next, err := r.Receive(ctx, later, fetch(objects))
	ok(t, err)
	ok(t, r.VerifyComplete(ctx, next))
	ok(t, r.VerifyComplete(ctx, head))
	status, err := r.Status(ctx)
	ok(t, err)
	if status.LatestComplete != next || status.Conflict != nil {
		t.Fatal("missing historical evidence caused a false fork")
	}
}

func reopenBranchHistory(t *testing.T, r *Replica, dir string) *Replica {
	t.Helper()
	tt := r.Trust()
	ok(t, r.Close())
	reopened, err := Open(dir, tt, false)
	ok(t, err)
	t.Cleanup(func() { reopened.Close() })
	return reopened
}

// Model a v5 decision already committed before the upgrade. That version
// could retire an unfinished head and retained no sequence bindings beyond
// the high-water mark. Complete the frozen plan through normal recovery.
func retireLegacyHead(t *testing.T, r *Replica, dir string, permission []byte) *Replica {
	t.Helper()
	p, err := verifyPermit(permission, r.trust)
	ok(t, err)
	ok(t, r.locked(ctx, func(s *state) error {
		retiring := map[string]bool{}
		for _, id := range p.Retire {
			retiring[id] = true
		}
		if p.Revision != s.Revision || !retiring[s.HighestID] || s.Generations[s.HighestID].Complete ||
			retiring[s.Latest] || len(s.Generations) != len(retiring)+1 || len(s.Receipts) != 0 || s.Conflict != nil {
			t.Fatal("expected only the latest complete catalog to survive legacy retirement")
		}
		_, keep, err := r.get(s, s.Latest, true)
		if err != nil {
			return err
		}
		operation := Hash(permission)
		_, digest, err := r.gcPlan(ctx, p, operation, "", keep, retiring, s)
		if err != nil {
			return err
		}
		if err := r.recordRetirement(s, permission); err != nil {
			return err
		}
		for id := range retiring {
			delete(s.Generations, id)
		}
		s.Receipts[p.Operation] = operation
		s.GC = map[string]gcRecord{p.Operation: {Plan: digest}}
		s.Format = CatalogStateFormat
		s.Revision++
		return r.save(*s)
	}))
	r = reopenBranchHistory(t, r, dir)
	_, err = r.Maintain(ctx, permission)
	ok(t, err)
	result, err := r.MaintenanceResult(ctx, p.Operation)
	ok(t, err)
	if result.AbsentCatalogs != len(p.Retire) {
		t.Fatal("legacy retirement did not finish", result)
	}
	return reopenBranchHistory(t, r, dir)
}

func TestLegacyRetiredHeadSurvivesForwardAdmission(t *testing.T) {
	for _, path := range []string{"ordinary", "historical"} {
		t.Run(path, func(t *testing.T) {
			tt, writer, maintenance := trust(t)
			dir := filepath.Join(temp(t), "legacy-head")
			r := openTest(t, dir, tt)
			one, data := synthetic(t, tt, writer, 1, "retained")
			original, err := r.Receive(ctx, one, fetch(data))
			ok(t, err)
			two, _ := synthetic(t, tt, writer, 2, "unfinished")
			retired, err := r.Begin(ctx, two)
			ok(t, err)
			r = retireLegacyHead(t, r, dir, permit(t, r, maintenance, retired))
			before, err := r.Status(ctx)
			ok(t, err)
			if before.HighestSequence != 2 || before.LatestComplete != original || len(before.Receiving) != 0 {
				t.Fatal("legacy head missing before forward admission", before)
			}

			four, data := synthetic(t, tt, writer, 4, "later")
			if path == "historical" {
				// Lose the reply just after the high-water mark has moved.
				r.Fault = func(point string) error {
					if point == "state-durable" {
						return ioFailure
					}
					return nil
				}
				if _, err = r.Begin(ctx, four); !errors.Is(err, ioFailure) {
					t.Fatal("forward admission did not reach durable state", err)
				}
				r = reopenBranchHistory(t, r, dir)
			}
			head, err := r.Receive(ctx, four, fetch(data))
			ok(t, err)
			r = reopenBranchHistory(t, r, dir)
			if _, err = r.BeginHistorical(ctx, two); !errors.Is(err, ErrProtected) {
				t.Fatal("retired head was not protected", err)
			}
			three, missing := synthetic(t, tt, writer, 3, "unseen")
			id, err := r.BeginHistorical(ctx, three)
			ok(t, err)
			for key, body := range missing {
				ok(t, r.Put(ctx, id, key, body))
			}
			ok(t, r.Complete(ctx, id))
			current, err := r.Status(ctx)
			ok(t, err)
			if current.Conflict != nil || current.LatestComplete != head || current.HighestSequence != 4 || len(current.Complete) != 3 {
				t.Fatal("historical gap disturbed current head", current)
			}

			begin := r.Begin
			if path == "historical" {
				begin = r.BeginHistorical
			}
			fork, _ := synthetic(t, tt, writer, 2, "different retired head")
			if _, err = begin(ctx, fork); !errors.Is(err, ErrConflict) {
				t.Fatal("former high-water mark was forgotten", err)
			}
			r = reopenBranchHistory(t, r, dir)
			s := requireSignedFork(t, r, 2, retired, Hash(fork))
			if s.Revision != current.Revision+1 || s.LatestComplete != head || s.HighestSequence != 4 || len(s.Receiving) != 0 {
				t.Fatal("retired sequence conflict changed retained history", s)
			}
			for _, retained := range []string{original, id, head} {
				ok(t, r.VerifyComplete(ctx, retained))
			}
		})
	}
}

func TestLegacyRetiredHeadDoesNotResolveOtherRetirements(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "legacy-mixed")
	r := openTest(t, dir, tt)
	one, data := synthetic(t, tt, writer, 1, "old")
	old, err := r.Receive(ctx, one, fetch(data))
	ok(t, err)
	// Leave an earlier gap. Even by exclusion the old receipt cannot
	// establish whether the other retired ID had sequence 1 or 2.
	three, data := synthetic(t, tt, writer, 3, "retained")
	retained, err := r.Receive(ctx, three, fetch(data))
	ok(t, err)
	four, _ := synthetic(t, tt, writer, 4, "unfinished")
	retired, err := r.Begin(ctx, four)
	ok(t, err)
	r = retireLegacyHead(t, r, dir, permit(t, r, maintenance, old, retired))
	six, data := synthetic(t, tt, writer, 6, "later")
	head, err := r.Receive(ctx, six, fetch(data))
	ok(t, err)
	r = reopenBranchHistory(t, r, dir)
	before := forkFileBytes(t, dir, "state.json")
	for _, raw := range [][]byte{one, four} {
		if _, err = r.BeginHistorical(ctx, raw); !errors.Is(err, ErrProtected) {
			t.Fatal("exact retired catalog lost protection", err)
		}
	}
	for _, sequence := range []uint64{1, 2, 5} {
		unknown, _ := synthetic(t, tt, writer, sequence, "unproven")
		if _, err = r.BeginHistorical(ctx, unknown); !errors.Is(err, ErrMigrationRequired) {
			t.Fatal("inferred the sequence of another retired ID", sequence, err)
		}
	}
	if !bytes.Equal(before, forkFileBytes(t, dir, "state.json")) {
		t.Fatal("ambiguous offers changed the index")
	}
	fork, _ := synthetic(t, tt, writer, 4, "known conflict")
	if _, err = r.BeginHistorical(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatal("an unresolved retirement hid a proven conflict", err)
	}
	r = reopenBranchHistory(t, r, dir)
	s := requireSignedFork(t, r, 4, retired, Hash(fork))
	if s.HighestSequence != 6 || s.LatestComplete != head || len(s.Complete) != 2 || len(s.Receiving) != 0 {
		t.Fatal("mixed retirement changed retained history", s)
	}
	ok(t, r.VerifyComplete(ctx, retained))
	ok(t, r.VerifyComplete(ctx, head))
}

func TestBranchIndexRejectsInconsistentSequenceEvidence(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	a, data := synthetic(t, tt, writer, 1, "retired")
	old, err := r.Receive(ctx, a, fetch(data))
	ok(t, err)
	b, data := synthetic(t, tt, writer, 2, "retained")
	head, err := r.Receive(ctx, b, fetch(data))
	ok(t, err)
	_, err = r.Maintain(ctx, permit(t, r, maintenance, old))
	ok(t, err)
	fork, _ := synthetic(t, tt, writer, 1, "conflict")
	if err := r.ObserveCatalog(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	saved := forkFileBytes(t, dir, "state.json")
	cases := []struct {
		name   string
		change func(*state)
	}{
		{"downgrade", func(s *state) { s.Format = MaintenanceStateFormat }},
		{"wrong-sequence", func(s *state) { s.Conflict.Sequence = 2 }},
		{"same-digest", func(s *state) { s.Conflict.RejectedID = old }},
		{"already-live", func(s *state) { s.Conflict.RejectedID = head }},
		{"false-staging", func(s *state) { s.Conflict.Staged = true }},
		{"missing-history", func(s *state) {
			for op, rec := range s.GC {
				rec.Retired = nil
				s.GC[op] = rec
			}
		}},
		{"retired-shadows-live", func(s *state) {
			for _, rec := range s.GC {
				rec.Retired[0].Sequence = 2
			}
		}},
		{"duplicate-legacy-binding", func(s *state) {
			s.LegacyHead = &retiredCatalog{ID: old, Sequence: 1}
		}},
		{"legacy-shadows-live", func(s *state) {
			s.LegacyHead = &retiredCatalog{ID: head, Sequence: 1}
		}},
		{"unadvanced-legacy-binding", func(s *state) {
			s.LegacyHead = &retiredCatalog{ID: Hash([]byte("retired")), Sequence: 2}
		}},
		{"duplicate-binding", func(s *state) {
			for op, rec := range s.GC {
				rec.Retired = append(rec.Retired, rec.Retired[0])
				s.GC[op] = rec
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := r.decodeIndex(saved)
			ok(t, err)
			tc.change(&s)
			raw, err := json.Marshal(s)
			ok(t, err)
			if _, err = r.decodeIndex(raw); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid index accepted", err)
			}
		})
	}
	ok(t, r.VerifyComplete(ctx, head))
}
