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
