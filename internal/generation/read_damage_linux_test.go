package generation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/statefile"
)

func TestReadObjectRevokesSharedPublications(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			tt, writer, _ := trust(t)
			_, node, err := ed25519.GenerateKey(rand.Reader)
			ok(t, err)
			dir := filepath.Join(temp(t), "replica")
			ok(t, os.Mkdir(dir, 0700))
			r, err := OpenWorkerAt(nil, dir, tt, true, node)
			ok(t, err)
			t.Cleanup(func() { r.Close() })
			receive := func(seq uint64, marker string) string {
				t.Helper()
				raw, objects := synthetic(t, tt, writer, seq, marker)
				id, err := r.Receive(ctx, raw, fetch(objects))
				ok(t, err)
				return id
			}
			healthy := receive(1, "independent")
			first := receive(2, "shared")
			latest := receive(3, "shared")
			pin := Hash([]byte("retained kit"))
			ok(t, r.Pin(ctx, pin, first, "kit"))
			ok(t, r.EnableIndexCopy(ctx))
			before, err := r.Status(ctx)
			ok(t, err)
			raw, err := r.Catalog(ctx, latest)
			ok(t, err)
			catalog, err := VerifyCatalog(raw, tt)
			ok(t, err)
			ref := catalog.Kits[0].Objects[0]
			name := filepath.Join(dir, "objects", ref.ID)
			want := os.ErrNotExist
			if mode == "missing" {
				ok(t, os.Remove(name))
			} else {
				data, err := os.ReadFile(name)
				ok(t, err)
				data[0] ^= 1
				ok(t, os.WriteFile(name, data, 0600))
				want = ErrIncomplete
			}

			// A refused metadata write must expose both failures. A later
			// read retries detection without requiring a scheduled scrub.
			r.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
			if data, err := r.ReadObject(ctx, latest, ref); data != nil || !errors.Is(err, want) || !errors.Is(err, statefile.ErrCapacity) {
				t.Fatal("read lost the integrity or admission error", err)
			}
			r.Admit = nil
			unchanged, err := r.Status(ctx)
			ok(t, err)
			if !reflect.DeepEqual(unchanged, before) {
				t.Fatal("rejected admission changed publication state")
			}
			if data, err := r.ReadObject(ctx, latest, ref); data != nil || !errors.Is(err, want) {
				t.Fatal("damaged object returned bytes or lost its error", err)
			}
			after, err := r.Status(ctx)
			ok(t, err)
			if after.Revision != before.Revision+1 || after.LatestComplete != healthy || !slices.Equal(after.Complete, []string{healthy}) ||
				len(after.Corrupt) != 2 || !slices.Contains(after.Corrupt, first) || !slices.Contains(after.Corrupt, latest) ||
				!reflect.DeepEqual(before.Pins, after.Pins) {
				t.Fatal("read did not isolate exactly the shared publications and preserve pins")
			}
			ok(t, r.Close())
			reopened, err := OpenWorkerAt(nil, dir, tt, false, node)
			ok(t, err)
			defer reopened.Close()
			if data, err := reopened.ReadObject(ctx, first, ref); data != nil || !errors.Is(err, want) {
				t.Fatal("repeated read lost the original failure", err)
			}
			again, err := reopened.Status(ctx)
			ok(t, err)
			inventory, err := reopened.Inventory(ctx)
			ok(t, err)
			needs, err := reopened.RepairNeeds(ctx)
			ok(t, err)
			if !reflect.DeepEqual(again, after) || len(inventory) != 1 || inventory[0].Generation != healthy ||
				len(needs) != 2 || needs[0].Generation != first || needs[1].Generation != latest {
				t.Fatal("reopening or retry changed damage, healthy inventory or repair needs")
			}
			ok(t, reopened.VerifyComplete(ctx, healthy))
		})
	}
}

func TestReadObjectIgnoresUnconfirmedDamage(t *testing.T) {
	tt, writer, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	first, objects := synthetic(t, tt, writer, 1, "healthy")
	healthy, err := r.Receive(ctx, first, fetch(objects))
	ok(t, err)
	refs, err := Dependencies(first, tt)
	ok(t, err)
	next, incoming := synthetic(t, tt, writer, 2, "incoming")
	pending, err := r.Begin(ctx, next)
	ok(t, err)
	missing, err := Dependencies(next, tt)
	ok(t, err)
	before, err := r.Status(ctx)
	ok(t, err)
	reject := func(c context.Context, id string, ref Object, want error) {
		t.Helper()
		if data, err := r.ReadObject(c, id, ref); data != nil || !errors.Is(err, want) {
			t.Fatalf("read returned bytes or wrong error: got %v, want %v", err, want)
		}
	}
	reject(ctx, pending, missing[0], os.ErrNotExist)
	reject(ctx, healthy, missing[0], ErrInvalid)
	wrong := refs[0]
	wrong.Bytes++
	reject(ctx, healthy, wrong, ErrInvalid)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	reject(canceled, healthy, refs[0], context.Canceled)
	after, err := r.Status(ctx)
	ok(t, err)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("incomplete reception or invalid read changed history")
	}
	got, err := r.ReadObject(ctx, healthy, refs[0])
	ok(t, err)
	if !bytes.Equal(got, objects[refs[0].ID]) {
		t.Fatal("healthy object unavailable")
	}
	_, err = r.Receive(ctx, next, fetch(incoming))
	ok(t, err)
	ok(t, r.VerifyComplete(ctx, pending))
}
