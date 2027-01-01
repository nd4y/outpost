package generation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPublicationPendingCapacityEstimatesOnlyUnsettledWrites(t *testing.T) {
	journal := PublicationJournalWrites()
	for _, tc := range []struct {
		point  string
		tail   []int
		result string
	}{
		{"publication-admitted", []int{len(publicationIdle)}, ""},
		{"publication-index-durable", []int{4096, len(publicationIdle)}, "RECONCILED"},
		{"publication-receipt-durable", []int{len(publicationIdle)}, "PUBLISHED"},
	} {
		t.Run(tc.point, func(t *testing.T) {
			r, dir, id, intent, _, revision := stagedPublication(t, true)
			ctx := t.Context()
			raw, refs := pendingCapacityCatalog(t, r, id)
			estimate := func() (PublicationWrites, PublicationWrites) {
				t.Helper()
				ordinary, err := r.EstimatePublication(ctx, raw, refs)
				ok(t, err)
				peer, err := r.EstimatePeerPublication(ctx, raw, refs, "")
				ok(t, err)
				return ordinary, peer
			}
			ordinary, peer := estimate()
			assertPendingCapacityWrites(t, peer, ordinary, journal[:]...)
			interrupted := errors.New("publication interrupted")
			r.Fault = func(point string) error {
				if point == tc.point {
					return interrupted
				}
				return nil
			}
			scoped := WithPublication(ctx, intent)
			if err := r.Complete(scoped, id); !errors.Is(err, interrupted) {
				t.Fatalf("want interruption at %s, got %v", tc.point, err)
			}
			r.Fault = nil
			slot, index, receipt := pendingCapacityFiles(t, dir, revision)
			if len(slot) == 0 || bytes.Equal(slot, []byte(publicationIdle)) {
				t.Fatal("interruption did not leave a pending slot")
			}
			if (len(receipt) != 0) != (tc.result == "PUBLISHED") {
				t.Fatal("unexpected durable receipt before estimation")
			}
			r.Admit = func(string, int) (func(bool) error, error) {
				t.Error("capacity estimate attempted to write replica metadata")
				return nil, errors.New("write attempted by capacity estimate")
			}
			pendingOrdinary, pendingPeer := estimate()
			readSlot, readIndex, readReceipt := pendingCapacityFiles(t, dir, revision)
			if !bytes.Equal(slot, readSlot) || !bytes.Equal(index, readIndex) || !bytes.Equal(receipt, readReceipt) {
				t.Fatal("capacity estimate changed publication state")
			}
			r.Admit = nil

			// Settle the interrupted journal without changing the generation index.
			// In the first case this leaves the generation RECEIVING.
			ok(t, r.exclusive(ctx, func() error { return r.finishPublication("RECONCILED") }))
			settled, settledIndex, settledReceipt := pendingCapacityFiles(t, dir, revision)
			if !bytes.Equal(settled, []byte(publicationIdle)) || !bytes.Equal(index, settledIndex) {
				t.Fatal("settlement did not clear just the pending slot")
			}
			ordinary, peer = estimate()
			assertPendingCapacityWrites(t, pendingOrdinary, ordinary, tc.tail...)
			assertPendingCapacityWrites(t, pendingPeer, peer, tc.tail...)
			if tc.result == "" {
				if len(settledReceipt) != 0 {
					t.Fatal("uncommitted admission produced a receipt")
				}
				assertPendingCapacityWrites(t, peer, ordinary, journal[:]...)
			} else {
				if tc.result == "PUBLISHED" && !bytes.Equal(receipt, settledReceipt) {
					t.Fatal("settlement replaced an already durable receipt")
				}
				record, err := r.Publication(ctx, revision)
				ok(t, err)
				if record.Result != tc.result || record.Generation != id || record.PublicationIntent != intent {
					t.Fatal("settlement recorded the wrong original publication")
				}
			}

			ok(t, r.Complete(scoped, id))
			_, completed := estimate()
			if len(completed.MetadataSizes) != 0 || len(completed.ObjectSizes) != 0 {
				t.Fatalf("settled COMPLETE peer replay requires no writes: %+v", completed)
			}
			ok(t, r.Complete(scoped, id))
			_, replay := estimate()
			assertPendingCapacityWrites(t, replay, completed)
		})
	}
}

func TestPublicationPendingCapacityRejectsInvalidJournal(t *testing.T) {
	for _, fault := range []string{"publication-index-durable", "publication-receipt-durable"} {
		t.Run(fault, func(t *testing.T) {
			r, dir, id, intent, _, revision := stagedPublication(t, true)
			ctx := t.Context()
			raw, refs := pendingCapacityCatalog(t, r, id)
			interrupted := errors.New("publication interrupted")
			r.Fault = func(point string) error {
				if point == fault {
					return interrupted
				}
				return nil
			}
			if err := r.Complete(WithPublication(ctx, intent), id); !errors.Is(err, interrupted) {
				t.Fatalf("want interruption at %s, got %v", fault, err)
			}
			r.Fault = nil
			if fault == "publication-index-durable" {
				slot, _, _ := pendingCapacityFiles(t, dir, revision)
				ok(t, os.WriteFile(filepath.Join(dir, publicationSlot), append(slot, '\n'), 0600))
			} else {
				// The receipt remains correctly signed for this holder but belongs
				// to a different operation and cannot settle this admission.
				record, err := r.Publication(ctx, revision)
				ok(t, err)
				record.Operation = Hash([]byte("unrelated publication"))
				ok(t, r.exclusive(ctx, func() error {
					return r.writePublication(publicationName(revision), record)
				}))
			}
			badSlot, index, badReceipt := pendingCapacityFiles(t, dir, revision)
			if _, err := r.EstimatePublication(ctx, raw, refs); err == nil {
				t.Fatal("ordinary estimate accepted an invalid publication journal")
			}
			if _, err := r.EstimatePeerPublication(ctx, raw, refs, ""); err == nil {
				t.Fatal("peer estimate accepted an invalid publication journal")
			}
			afterSlot, afterIndex, afterReceipt := pendingCapacityFiles(t, dir, revision)
			if !bytes.Equal(badSlot, afterSlot) || !bytes.Equal(index, afterIndex) || !bytes.Equal(badReceipt, afterReceipt) {
				t.Fatal("failed estimate altered publication state")
			}
		})
	}
}

func pendingCapacityCatalog(t *testing.T, r *Replica, id string) ([]byte, []Object) {
	t.Helper()
	s, err := r.load()
	ok(t, err)
	raw, err := r.catalogRaw(id, s.Generations[id])
	ok(t, err)
	refs, err := Dependencies(raw, r.trust)
	ok(t, err)
	return raw, refs
}

func pendingCapacityFiles(t *testing.T, dir string, revision uint64) (slot, index, receipt []byte) {
	t.Helper()
	slot, err := os.ReadFile(filepath.Join(dir, publicationSlot))
	ok(t, err)
	index, err = os.ReadFile(filepath.Join(dir, "state.json"))
	ok(t, err)
	receipt, err = os.ReadFile(filepath.Join(dir, publicationName(revision)))
	if !errors.Is(err, os.ErrNotExist) {
		ok(t, err)
	}
	return slot, index, receipt
}

func assertPendingCapacityWrites(t *testing.T, got, base PublicationWrites, extra ...int) {
	t.Helper()
	want := append(slices.Clone(base.MetadataSizes), extra...)
	actual := slices.Clone(got.MetadataSizes)
	slices.Sort(want)
	slices.Sort(actual)
	if !slices.Equal(got.ObjectSizes, base.ObjectSizes) || !slices.Equal(actual, want) {
		t.Fatalf("want metadata sizes %v and object sizes %v, got %+v", want, base.ObjectSizes, got)
	}
}
