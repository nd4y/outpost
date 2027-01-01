package generation

import (
	"errors"
	"os"
	"testing"
)

func TestPublicationAuditHoldsFinalReservationsBeforeIndexCommit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt bool
	}{
		{name: "published"},
		{name: "interrupted after index commit", interrupt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			replica, _, id, intent, _, revision := stagedPublication(t, true)
			type reservation struct {
				name      string
				finished  int
				committed bool
			}
			var heldReceipt, heldIdle *reservation
			var writes []*reservation
			var admitted, indexAdmitted bool
			replica.Admit = func(name string, size int) (func(bool) error, error) {
				entry := &reservation{name: name}
				writes = append(writes, entry)
				switch name {
				case publicationSlot:
					if size == len(publicationIdle) {
						if heldIdle != nil {
							t.Error("idle replacement was reserved more than once")
						}
						heldIdle = entry
					} else if size > len(publicationIdle) {
						if admitted || heldIdle != nil {
							t.Error("idle replacement was reserved before the pending slot's first write")
						}
						admitted = true
					} else {
						t.Errorf("unexpected pending slot reservation size %d", size)
					}
				case publicationName(revision):
					if size != maxPublication || heldReceipt != nil {
						t.Errorf("want one receipt reservation of %d bytes, got %d", maxPublication, size)
					}
					heldReceipt = entry
				case "state.json":
					indexAdmitted = true
					if !admitted || heldReceipt == nil || heldIdle == nil || heldReceipt.finished != 0 || heldIdle.finished != 0 {
						t.Error("index admission did not hold both final publication reservations")
					}
				}
				return func(committed bool) error {
					entry.finished++
					entry.committed = committed
					return nil
				}, nil
			}

			type observation struct {
				id       string
				sequence uint64
			}
			var observed []observation
			replica.OnPublished = func(generation string, sequence uint64) {
				observed = append(observed, observation{generation, sequence})
			}
			checkObservation := func() {
				t.Helper()
				if len(observed) != 1 || observed[0] != (observation{id, 1}) {
					t.Errorf("want one publication event for generation %s at sequence 1, got %v", id, observed)
				}
			}
			interrupted := errors.New("stop after durable publication index")
			if tc.interrupt {
				replica.Fault = func(point string) error {
					if point == "publication-index-durable" {
						checkObservation()
						return interrupted
					}
					return nil
				}
			}

			scoped := WithPublication(ctx, intent)
			err := replica.Complete(scoped, id)
			if tc.interrupt {
				if !errors.Is(err, interrupted) {
					t.Fatalf("want interruption after durable index, got %v", err)
				}
			} else {
				ok(t, err)
			}
			if !admitted || !indexAdmitted || heldReceipt == nil || heldIdle == nil {
				t.Fatal("publication did not admit its pending slot, index and final reservations")
			}
			for _, write := range writes {
				if write.finished != 1 {
					t.Errorf("reservation for %s finished %d times, want one", write.name, write.finished)
				}
			}
			wantCommitted := !tc.interrupt
			if heldReceipt.committed != wantCommitted || heldIdle.committed != wantCommitted {
				t.Fatalf("unexpected committed flags for receipt and idle replacement: %t, %t", heldReceipt.committed, heldIdle.committed)
			}
			checkObservation()

			want := "PUBLISHED"
			if tc.interrupt {
				if _, err := replica.Publication(ctx, revision); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("interrupted publication exposed a final receipt: %v", err)
				}
				replica.Fault = nil
				replica.Admit = nil
				ok(t, replica.Complete(scoped, id))
				checkObservation()
				want = "RECONCILED"
			}
			record, err := replica.Publication(ctx, revision)
			ok(t, err)
			if record.Result != want || record.Generation != id || record.Sequence != 1 {
				t.Fatalf("want %s receipt for the original generation, got %+v", want, record)
			}
		})
	}
}
