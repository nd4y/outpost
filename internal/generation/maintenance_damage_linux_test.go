package generation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/statefile"
)

func TestMaintenanceRevokesSharedPublications(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt-replay"} {
		t.Run(mode, func(t *testing.T) {
			tt, writer, maintenance := trust(t)
			_, node, err := ed25519.GenerateKey(rand.Reader)
			ok(t, err)
			dir := filepath.Join(temp(t), "replica")
			ok(t, os.Mkdir(dir, 0700))
			open := func(initialize bool) *Replica {
				t.Helper()
				replica, err := OpenWorkerAt(nil, dir, tt, initialize, node)
				ok(t, err)
				t.Cleanup(func() { replica.Close() })
				return replica
			}
			r := open(true)
			receive := func(seq uint64, marker string) string {
				t.Helper()
				raw, objects := synthetic(t, tt, writer, seq, marker)
				id, err := r.Receive(ctx, raw, fetch(objects))
				ok(t, err)
				return id
			}
			old := receive(1, "retire")
			healthy := receive(2, "independent")
			first := receive(3, "shared")
			latest := receive(4, "shared")
			ok(t, r.Pin(ctx, Hash([]byte("retained kit")), first, "kit"))
			ok(t, r.EnableIndexCopy(ctx))
			permission := permit(t, r, maintenance, old)
			p, err := VerifyPermit(permission, tt)
			ok(t, err)
			wantInventory := []InventoryEntry{{Generation: old, Sequence: 1}, {Generation: healthy, Sequence: 2}}
			var plan []byte
			if mode == "corrupt-replay" {
				// Stop after retirement, with the original objects still present.
				r.Fault = func(point string) error {
					if point == "retirement-durable" {
						return ioFailure
					}
					return nil
				}
				if n, err := r.Maintain(ctx, permission); n != 0 || !errors.Is(err, ioFailure) {
					t.Fatal("expected interruption before deletion", n, err)
				}
				r.Fault = nil
				plan, err = r.MaintenancePlanCheckpoint(ctx, p.Operation)
				ok(t, err)
				wantInventory = wantInventory[1:]
			}
			before, err := r.Status(ctx)
			ok(t, err)
			raw, err := r.Catalog(ctx, latest)
			ok(t, err)
			catalog, err := VerifyCatalog(raw, tt)
			ok(t, err)
			name := filepath.Join(dir, "objects", catalog.Kits[0].Objects[0].ID)
			if mode == "missing" {
				ok(t, os.Remove(name))
			} else {
				data, err := os.ReadFile(name)
				ok(t, err)
				data[0] ^= 1
				ok(t, os.WriteFile(name, data, 0600))
			}
			contents := func() map[string]string {
				t.Helper()
				files := make(map[string]string)
				for _, area := range []string{"objects", "catalogs"} {
					entries, err := os.ReadDir(filepath.Join(dir, area))
					ok(t, err)
					for _, entry := range entries {
						path := filepath.Join(area, entry.Name())
						raw, err := os.ReadFile(filepath.Join(dir, path))
						ok(t, err)
						files[path] = Hash(raw)
					}
				}
				return files
			}
			original := contents()
			reject := func(replica *Replica, signed []byte) error {
				t.Helper()
				n, err := replica.Maintain(ctx, signed)
				if n != 0 || !errors.Is(err, ErrIncomplete) || mode == "missing" && !errors.Is(err, os.ErrNotExist) {
					t.Fatal("expected failed verification before deletion", n, err)
				}
				return err
			}
			r.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
			if err := reject(r, permission); !errors.Is(err, statefile.ErrCapacity) {
				t.Fatal("lost the damage recording failure", err)
			}
			r.Admit = nil
			unchanged, err := r.Status(ctx)
			ok(t, err)
			if !reflect.DeepEqual(before, unchanged) {
				t.Fatal("denied metadata write changed the index")
			}
			ok(t, r.Close())
			r = open(false)
			reject(r, permission)
			after, err := r.Status(ctx)
			ok(t, err)
			if after.Revision != before.Revision+1 || after.LatestComplete != healthy || len(after.Corrupt) != 2 ||
				!slices.Contains(after.Corrupt, first) || !slices.Contains(after.Corrupt, latest) || !reflect.DeepEqual(after.Pins, before.Pins) {
				t.Fatal("maintenance did not isolate exactly the shared publications and retain pins")
			}
			ok(t, r.Close())
			r = open(false)
			if plan == nil {
				if n, err := r.Maintain(ctx, permission); n != 0 || !errors.Is(err, ErrRollback) {
					t.Fatal("old permit survived the new damage revision", n, err)
				}
				reject(r, permit(t, r, maintenance, old))
				if _, err := r.MaintenanceResult(ctx, p.Operation); !errors.Is(err, ErrMigrationRequired) {
					t.Fatal("failed verification recorded retirement", err)
				}
			} else {
				reject(r, permission)
				saved, err := r.MaintenancePlanCheckpoint(ctx, p.Operation)
				ok(t, err)
				if !bytes.Equal(plan, saved) {
					t.Fatal("damage changed the frozen plan")
				}
				if _, err := r.MaintenanceResult(ctx, p.Operation); !errors.Is(err, ErrIncomplete) {
					t.Fatal("interrupted plan was reported complete", err)
				}
			}
			again, err := r.Status(ctx)
			ok(t, err)
			inventory, err := r.Inventory(ctx)
			ok(t, err)
			needs, err := r.RepairNeeds(ctx)
			ok(t, err)
			if !reflect.DeepEqual(after, again) || !slices.Equal(inventory, wantInventory) ||
				len(needs) != 2 || needs[0].Generation != first || needs[1].Generation != latest || !reflect.DeepEqual(original, contents()) {
				t.Fatal("restart or retry changed damage, history, repair needs or files")
			}
			ok(t, r.VerifyComplete(ctx, healthy))
		})
	}
}

func TestMaintenanceRejectsUnreadableObjectDirectoryWithoutDamage(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	raw, objects := synthetic(t, tt, writer, 1, "healthy")
	id, err := r.Receive(ctx, raw, fetch(objects))
	ok(t, err)
	before, err := r.Status(ctx)
	ok(t, err)
	permission := permit(t, r, maintenance)
	// ENOTDIR prevents opening the object. Its contents have not been checked.
	path := filepath.Join(dir, "objects")
	ok(t, os.Rename(path, path+".saved"))
	ok(t, os.WriteFile(path, nil, 0600))
	if n, err := r.Maintain(ctx, permission); n != 0 || !errors.Is(err, syscall.ENOTDIR) || errors.Is(err, ErrIncomplete) {
		t.Fatal("directory read error was treated as confirmed object damage", n, err)
	}
	ok(t, os.Remove(path))
	ok(t, os.Rename(path+".saved", path))
	after, err := r.Status(ctx)
	ok(t, err)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("directory read error changed publication state")
	}
	ok(t, r.VerifyComplete(ctx, id))
}
