package generation

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReceiveBatchCatalogBoundaries(t *testing.T) {
	for _, mode := range []struct {
		name  string
		steps []int
	}{
		{"direct", []int{2, 4, 5}},
		{"staged", []int{2, 3, 4, 5}},
		{"ordinary", []int{2, 5}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			receive := func(r *Replica, raw []byte, load func(Object) ([]byte, error), parent func(Object) bool) (BatchResult, error) {
				switch mode.name {
				case "direct":
					return r.ReceiveBatch(ctx, raw, 2, MaxObject, load)
				case "staged":
					return r.ReceiveIngressBatch(ctx, raw, load, parent)
				default:
					return r.ReceiveOrdinaryIngressBatch(ctx, raw, load, parent)
				}
			}

			t.Run("matching-input", func(t *testing.T) {
				tt, key, _ := trust(t)
				r := openTest(t, filepath.Join(temp(t), "replica"), tt)
				raw, objects := batchWorkCatalog(t, tt, key, 1, "caller-owned", 4)
				id, err := r.Begin(ctx, raw)
				ok(t, err)
				refs, err := Dependencies(raw, tt)
				ok(t, err)
				bad := invalidReceiveSignature(t, raw, tt)
				parent := func(ref Object) bool {
					return mode.name != "direct" && (ref == refs[0] || ref == refs[1])
				}
				for _, ref := range refs {
					if parent(ref) {
						ok(t, r.Put(ctx, id, ref.ID, objects[ref.ID]))
					}
				}

				done := 0
				for _, end := range mode.steps {
					reads, matches, loads := 0, 0, 0
					r.Fault = func(point string) error {
						switch point {
						case "catalog-content-read":
							reads++
						case "catalog-input-match":
							matches++
						}
						return nil
					}
					input := bytes.Clone(raw)
					step, err := receive(r, input, func(ref Object) ([]byte, error) {
						if done+loads >= end || ref != refs[done+loads] || parent(ref) {
							t.Fatal("unexpected object fetch")
						}
						// Caller-owned memory may change between selection and commit.
						copy(input, bad)
						loads++
						return objects[ref.ID], nil
					}, parent)
					ok(t, err)
					var read, written int64
					for _, ref := range refs[done:end] {
						read += int64(ref.Bytes)
						if !parent(ref) {
							written += int64(ref.Bytes)
						}
					}
					if reads != 3 || matches != 3 || step.Generation != id || step.TotalObjects != len(refs) ||
						step.VerifiedObjects != end || step.Complete != (end == len(refs)) ||
						step.ReadBytes != read || step.WrittenBytes != written || (loads == 0) != (written == 0) {
						t.Fatal("unexpected catalog or object work", step, reads, matches, loads)
					}
					if loads != 0 {
						if !bytes.Equal(input, bad) {
							t.Fatal("receiver changed the caller's input buffer")
						}
						retry, err := receive(r, input, func(Object) ([]byte, error) {
							t.Fatal("bad input reached fetch")
							return nil, ErrInvalid
						}, parent)
						if !errors.Is(err, ErrInvalid) || retry.Complete || reads != 3 || matches != 3 {
							t.Fatal("new call reused previous input validation", retry, err, reads, matches)
						}
					}
					r.Fault = nil
					done = end
				}
				stored, err := r.Catalog(ctx, id)
				ok(t, err)
				if !bytes.Equal(stored, raw) {
					t.Fatal("caller mutation changed the published catalog")
				}
				ok(t, r.VerifyComplete(ctx, id))
			})

			for _, fault := range []struct {
				name string
				read int
			}{{"changed-at-selection", 2}, {"changed-at-commit", 3}} {
				t.Run(fault.name, func(t *testing.T) {
					tt, key, _ := trust(t)
					dir := filepath.Join(temp(t), "replica")
					r := openTest(t, dir, tt)
					raw, objects := batchWorkCatalog(t, tt, key, 1, "stored-bytes", 2)
					id := Hash(raw)
					// Leave exactly one missing dependency. This call would
					// publish COMPLETE if it trusted only the initial read.
					first, err := r.ReceiveBatch(ctx, raw, len(objects)-1, MaxObject, fetch(objects))
					ok(t, err)
					if first.Complete || first.VerifiedObjects != len(objects)-1 {
						t.Fatal("fixture did not leave one unfinished dependency")
					}
					progress := filepath.Join(dir, "verification", id)
					before, err := os.ReadFile(progress)
					ok(t, err)
					bad := invalidReceiveSignature(t, raw, tt)
					reads, matches, loads, commits := 0, 0, 0, 0
					r.Fault = func(point string) error {
						switch point {
						case "catalog-content-read":
							reads++
							if reads == fault.read {
								// In-place damage affects the already open file.
								return os.WriteFile(filepath.Join(dir, "catalogs", id), bad, 0600)
							}
						case "catalog-input-match":
							matches++
						case "verification-batch-durable", "before-complete":
							commits++
						}
						return nil
					}
					step, err := receive(r, raw, func(ref Object) ([]byte, error) {
						loads++
						return objects[ref.ID], nil
					}, func(Object) bool { return false })
					r.Fault = nil
					if !errors.Is(err, ErrCatalogUnavailable) || step.Complete || reads != fault.read ||
						matches != fault.read-1 || loads != fault.read-2 || commits != 0 {
						t.Fatal("catalog change crossed a publication boundary", step, err, reads, matches, loads, commits)
					}
					after, err := os.ReadFile(progress)
					ok(t, err)
					if !bytes.Equal(before, after) {
						t.Fatal("failed batch advanced the verification checkpoint")
					}
					status, err := r.Status(ctx)
					ok(t, err)
					if status.LatestComplete != "" || len(status.Complete) != 0 || len(status.Corrupt) != 1 || status.Corrupt[0] != id {
						t.Fatal("damaged catalog was not fenced", status)
					}
				})
			}
		})
	}
}

// Keep canonical encoding and length intact; only the signature is invalid.
func invalidReceiveSignature(t *testing.T, raw []byte, tt Trust) []byte {
	t.Helper()
	catalog, err := VerifyCatalog(raw, tt)
	ok(t, err)
	catalog.Signature[0] ^= 1
	bad, err := json.Marshal(catalog)
	ok(t, err)
	if len(bad) != len(raw) || bytes.Equal(bad, raw) {
		t.Fatal("expected same-length catalog corruption")
	}
	return bad
}

// Matching the catalog ID alone must not qualify a different trust binding.
func TestReceiveCatalogRequiresExactBinding(t *testing.T) {
	tt, key, _ := trust(t)
	other, _, _ := trust(t)
	raw, _ := batchWorkCatalog(t, tt, key, 1, "pinned-binding", 2)
	cat, refs, err := verifyCatalogWithRefs(raw, tt)
	ok(t, err)
	proof := receiveCatalog{raw: bytes.Clone(raw), trust: tt, catalog: cat, refs: refs}
	if !proof.matches(raw, tt, cat.Sequence) || proof.matches(raw, tt, cat.Sequence+1) || proof.matches(raw[:len(raw)-1], tt, cat.Sequence) {
		t.Fatal("received bytes and sequence must match exactly")
	}
	for i := 0; i < 5; i++ {
		changed := tt
		switch i {
		case 0:
			changed.Domain = Hash([]byte("other domain"))
		case 1:
			changed.Repository = Hash([]byte("other repository"))
		case 2:
			changed.Epoch++
		case 3:
			changed.Writer = other.Writer
		case 4:
			changed.Maintenance = other.Maintenance
		}
		if proof.matches(raw, changed, cat.Sequence) {
			t.Fatal("changed trust binding matched", i)
		}
	}
}
