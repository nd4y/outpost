package generation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordedMediaSurvivesRepairGCAndIndexRecovery(t *testing.T) {
	for _, tc := range []struct {
		name             string
		catalog, missing bool
	}{
		{"corrupt-object", false, false},
		{"missing-object", false, true},
		{"corrupt-catalog", true, false},
		{"missing-catalog", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tt, writer, maintenance := trust(t)
			_, node, err := ed25519.GenerateKey(rand.Reader)
			ok(t, err)
			dir := filepath.Join(temp(t), "replica")
			ok(t, os.Mkdir(dir, 0700))
			open := func(init bool) *Replica {
				t.Helper()
				r, e := OpenWorkerAt(nil, dir, tt, init, node)
				ok(t, e)
				t.Cleanup(func() { r.Close() })
				return r
			}
			read := func() (RecordedMedia, error) {
				return ReadRecordedMediaAt(ctx, nil, dir, tt, node)
			}
			want := RecordedMedia{Format: RecordedMediaFormat, State: "NO_RECORDED_EVIDENCE"}
			check := func() {
				t.Helper()
				got, e := read()
				ok(t, e)
				if got != want {
					t.Fatalf("recorded media = %+v, want %+v", got, want)
				}
			}
			r := open(true)
			raw, objects := synthetic(t, tt, writer, 1, tc.name)
			id, err := r.Receive(ctx, raw, fetch(objects))
			ok(t, err)
			check()
			ok(t, r.EnableIndexCopy(ctx))
			want.SignedIndex = true
			check()

			refs, err := Dependencies(raw, tt)
			ok(t, err)
			victim := refs[0].ID
			name, original := filepath.Join(dir, "objects", victim), objects[victim]
			detection := ErrIncomplete
			if tc.catalog {
				name, original = filepath.Join(dir, "catalogs", id), raw
				detection = ErrCatalogUnavailable
			}
			if tc.missing {
				ok(t, os.Remove(name))
			} else {
				bad := bytes.Clone(original)
				bad[0] ^= 1
				ok(t, os.WriteFile(name, bad, 0600))
			}
			// A status read must not run a scrub or diagnose unrecorded damage.
			check()
			_, err = r.VerifyWindow(ctx, id, Hash([]byte("detect")), 2, MaxObject)
			if !errors.Is(err, detection) {
				t.Fatal("damage not detected", err)
			}
			journal, err := r.Integrity(ctx)
			ok(t, err)
			want.State, want.Active = "REVIEW_REQUIRED", 1
			want.LastDetectedUnix = journal.Damage[victim].DetectedUnix
			if tc.catalog {
				want.LastDetectedUnix = journal.CatalogDamage[id].DetectedUnix
			}
			if want.LastDetectedUnix <= 0 {
				t.Fatal("missing detection time")
			}
			check()
			needs, err := r.RepairNeeds(ctx)
			ok(t, err)
			if len(needs) != 1 || needs[0].Generation != id {
				t.Fatal("unexpected repair scope", needs)
			}
			repair := func() error {
				if tc.catalog {
					return r.RepairCatalogFor(ctx, id, needs[0].Token, raw)
				}
				return r.RepairPutFor(ctx, id, victim, needs[0].Token, original)
			}
			if tc.missing {
				want.Missing = 1
			} else {
				want.State, want.Mismatches = "MEDIA_SUSPECTED", 1
				want.LastMismatchDetectedUnix = want.LastDetectedUnix
			}
			// Resume the same incident twice. Replacing the bytes does not
			// complete the journal entry until readback and the final commit.
			for _, point := range []string{"repair-intent-durable", "repair-object-durable"} {
				stop := errors.New(point)
				r.Fault = func(p string) error {
					if p == point {
						return stop
					}
					return nil
				}
				if err = repair(); !errors.Is(err, stop) {
					t.Fatal("did not stop at", point, err)
				}
				ok(t, r.Close())
				r = open(false)
				check()
			}
			ok(t, repair())
			want.Active, want.Completed = 0, 1
			check()
			result, err := r.VerifyWindow(ctx, id, Hash([]byte("after repair")), 2, MaxObject)
			ok(t, err)
			if !result.Complete {
				t.Fatal("repaired generation is not complete")
			}
			next, data := synthetic(t, tt, writer, 2, "replacement")
			head, err := r.Receive(ctx, next, fetch(data))
			ok(t, err)
			_, err = r.Maintain(ctx, permit(t, r, maintenance, id))
			ok(t, err)
			if _, err = os.Stat(name); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("retired dependency survived GC", err)
			}
			check()
			ok(t, r.Close())
			ok(t, os.Remove(filepath.Join(dir, "state.json")))
			if got, e := read(); !errors.Is(e, ErrIndexRecovery) || got != (RecordedMedia{}) {
				t.Fatal("status without the primary index", got, e)
			}
			changed, err := RecoverIndexCopyAt(nil, ctx, dir, tt, node, nil)
			ok(t, err)
			if !changed {
				t.Fatal("signed index was not restored")
			}
			r = open(false)
			ok(t, r.VerifyComplete(ctx, head))
			check()
		})
	}
}

func TestRecordedMediaCombinesHistoryByDetectionTime(t *testing.T) {
	tt, _, _ := trust(t)
	_, node, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	dir := filepath.Join(temp(t), "replica")
	ok(t, os.Mkdir(dir, 0700))
	r, err := OpenWorkerAt(nil, dir, tt, true, node)
	ok(t, err)
	defer r.Close()
	ok(t, r.EnableIndexCopy(ctx))
	r.Fault = func(point string) error {
		if point == "replica-index-copy-durable" {
			return ioFailure
		}
		return nil
	}
	// Seed history with distinct times so completion cannot stand in for
	// detection. A later missing object cannot clear a catalog mismatch.
	err = r.locked(ctx, func(s *state) error {
		s.Format = CatalogStateFormat
		s.Repairs = map[string]RepairRecord{
			Hash([]byte("missing case")): {
				Object:       Object{ID: Hash([]byte("object")), Bytes: 6},
				DetectedUnix: 30, CompletedUnix: 40, Missing: true,
			},
		}
		s.CatalogRepairs = map[string]RepairRecord{
			Hash([]byte("mismatch case")): {
				Object:       Object{ID: Hash([]byte("catalog")), Bytes: 7},
				DetectedUnix: 10, CompletedUnix: 20, OriginalHash: Hash([]byte("changed")), OriginalBytes: 7,
			},
		}
		s.Revision++
		return r.save(*s)
	})
	if !errors.Is(err, ioFailure) {
		t.Fatal("signed index interruption not reached", err)
	}
	ok(t, r.Close())
	if got, e := ReadRecordedMediaAt(ctx, nil, dir, tt, node); !errors.Is(e, ErrIndexRecovery) || got != (RecordedMedia{}) {
		t.Fatal("divergent indices produced a report", got, e)
	}
	changed, err := RecoverIndexCopyAt(nil, ctx, dir, tt, node, nil)
	ok(t, err)
	got, err := ReadRecordedMediaAt(ctx, nil, dir, tt, node)
	ok(t, err)
	want := RecordedMedia{Format: RecordedMediaFormat, State: "MEDIA_SUSPECTED", Completed: 2, Mismatches: 1, Missing: 1, LastDetectedUnix: 30, LastMismatchDetectedUnix: 10, SignedIndex: true}
	if !changed || got != want {
		t.Fatalf("recovered = %t, recorded media = %+v, want %+v", changed, got, want)
	}
}
