package generation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/statefile"
)

func TestPublicationAuditRecoversSignedIndexAndFinalizesReceipt(t *testing.T) {
	for _, cut := range []struct {
		point       string
		receiptFull bool
	}{
		{point: "replica-index-copy-durable"},
		{point: "replica-index-anchor-durable", receiptFull: true},
	} {
		t.Run(cut.point, func(t *testing.T) {
			ctx := t.Context()
			replica, dir, id, intent, key, revision := stagedPublication(t, true)
			indexPath := filepath.Join(dir, "state.json")
			receiptPath := filepath.Join(dir, publicationName(revision))
			predecessor, err := os.ReadFile(indexPath)
			ok(t, err)
			replica.Fault = func(point string) error {
				if point == cut.point {
					return ioFailure
				}
				return nil
			}
			if err := replica.Complete(WithPublication(ctx, intent), id); !errors.Is(err, ioFailure) {
				t.Fatal("publication did not stop before updating the primary index", err)
			}
			index, err := os.ReadFile(indexPath)
			ok(t, err)
			if !bytes.Equal(index, predecessor) {
				t.Fatal("publication changed the primary index before the fault")
			}
			rawPending, err := os.ReadFile(filepath.Join(dir, publicationSlot))
			ok(t, err)
			admitted, err := replica.parsePublication(rawPending)
			ok(t, err)
			if admitted.Result != "ADMITTED" || admitted.PublicationIntent != intent {
				t.Fatal("interruption lost the admitted operation")
			}

			if cut.receiptFull {
				blockReceipt := func(name string, _ int) (func(bool) error, error) {
					if name == publicationName(revision) {
						return nil, statefile.ErrCapacity
					}
					return func(bool) error { return nil }, nil
				}
				changed, err := RecoverIndexCopyAt(nil, ctx, dir, replica.trust, key, blockReceipt)
				if changed || !errors.Is(err, statefile.ErrCapacity) {
					t.Fatal("index recovery reported success before finalization", changed, err)
				}
				index, err := os.ReadFile(indexPath)
				ok(t, err)
				if !bytes.Equal(index, predecessor) {
					t.Fatal("capacity refusal modified the primary before reserving room for the receipt")
				}
				// An independent I/O failure can still occur after the
				// rename even when all budget checks succeeded.
				afterRename := func(name string, _ int) (func(bool) error, error) {
					return func(committed bool) error {
						if name == "state.json" && committed {
							return ioFailure
						}
						return nil
					}, nil
				}
				changed, err = RecoverIndexCopyAt(nil, ctx, dir, replica.trust, key, afterRename)
				if changed || !errors.Is(err, ioFailure) {
					t.Fatal("missing post-rename failure", changed, err)
				}
				index, err = os.ReadFile(indexPath)
				ok(t, err)
				if Hash(index) != admitted.After {
					t.Fatal("post-rename fault did not retain the exact primary index")
				}
				if _, err := ReadRecordedPublicationAt(ctx, nil, dir, replica.trust, key, revision); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unfinished receipt was visible", err)
				}
			}

			changed, err := RecoverIndexCopyAt(nil, ctx, dir, replica.trust, key, nil)
			ok(t, err)
			if changed == cut.receiptFull {
				t.Fatal("recovery misreported whether the primary index changed")
			}
			record, err := ReadRecordedPublicationAt(ctx, nil, dir, replica.trust, key, revision)
			ok(t, err)
			if record.Result != "RECONCILED" || record.Generation != id || record.PublicationIntent != intent ||
				record.AdmittedUnix != admitted.AdmittedUnix || record.ConfirmedUnix < admitted.AdmittedUnix {
				t.Fatal("recovery did not settle the original admission")
			}
			confirmed, err := os.ReadFile(receiptPath)
			ok(t, err)
			changed, err = RecoverIndexCopyAt(nil, ctx, dir, replica.trust, key, nil)
			ok(t, err)
			replayed, err := os.ReadFile(receiptPath)
			ok(t, err)
			if changed || !bytes.Equal(confirmed, replayed) {
				t.Fatal("repeating recovery rewrote the receipt or its confirmation time")
			}
		})
	}
}

func TestPublicationAuditIndexRecoveryRejectsConflictingAdmission(t *testing.T) {
	ctx := t.Context()
	replica, dir, id, intent, key, revision := stagedPublication(t, true)
	replica.Fault = func(point string) error {
		if point == "replica-index-copy-durable" {
			return ioFailure
		}
		return nil
	}
	if err := replica.Complete(WithPublication(ctx, intent), id); !errors.Is(err, ioFailure) {
		t.Fatal("did not leave an interrupted signed index copy", err)
	}
	pending, err := os.ReadFile(filepath.Join(dir, publicationSlot))
	ok(t, err)
	record, err := replica.parsePublication(pending)
	ok(t, err)
	record.After = Hash([]byte("unrelated state"))
	ok(t, replica.writePublication(publicationSlot, record))

	saved := make(map[string][]byte)
	for _, name := range []string{"state.json", indexAnchorName, indexCopyName, publicationSlot} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		ok(t, err)
		saved[name] = raw
	}
	changed, err := RecoverIndexCopyAt(nil, ctx, dir, replica.trust, key, nil)
	if changed || !errors.Is(err, ErrConflict) {
		t.Fatal("incompatible admission did not refuse index recovery", changed, err)
	}
	for name, before := range saved {
		after, err := os.ReadFile(filepath.Join(dir, name))
		ok(t, err)
		if !bytes.Equal(before, after) {
			t.Fatalf("rejected recovery changed %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, publicationName(revision))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected recovery created a final receipt", err)
	}
}
