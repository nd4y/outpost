package sourceagent

import (
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

type operationalStorage struct {
	SharedObjects, AddedObjects, OldOnlyObjects int64
	SharedBytes, AddedBytes, OldOnlyBytes       int64
	CatalogBytes, AllocatedBytes                int64
}

// Measure the two signed catalogs and their object closure on a stopped
// holder. For B also record the names eligible for the upcoming retirement.
// Opening a worker could replay pending work and change the observation.
func measureOperationalHistory(t *testing.T, x *asymmetricFixture, holder int, first, second string) (operationalStorage, []string) {
	t.Helper()
	if holder < 0 || holder >= len(x.dirs) || !storage.ID(first) || !storage.ID(second) || first == second {
		t.Fatal("invalid operational history selection")
	}
	trust := x.f.grant.Trust
	root, err := localfs.OpenRoot(x.dirs[holder])
	must(t, err)
	defer func() { must(t, root.Close()) }()
	replica, err := localfs.OpenAt(root, filepath.Join(worker.DomainDirectory("", trust), "replica"), false)
	must(t, err)
	defer func() { must(t, replica.Close()) }()

	read := func(directory, id string, limit int) ([]byte, syscall.Stat_t) {
		t.Helper()
		file, err := localfs.OpenFile(replica, directory+"/"+id, os.O_RDONLY, 0)
		must(t, err)
		defer func() { must(t, file.Close()) }()
		before, err := file.Stat()
		must(t, err)
		if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > int64(limit) {
			t.Fatal("unexpected file in operational history")
		}
		raw, err := io.ReadAll(io.LimitReader(file, before.Size()+1))
		must(t, err)
		after, err := file.Stat()
		must(t, err)
		if int64(len(raw)) != before.Size() || before.Size() != after.Size() || before.ModTime() != after.ModTime() || generation.Hash(raw) != id {
			t.Fatal("operational history content changed or failed verification")
		}
		return raw, *after.Sys().(*syscall.Stat_t)
	}
	var catalogs [2]syscall.Stat_t
	var refs [2][]generation.Object
	for i, id := range []string{first, second} {
		raw, stat := read("catalogs", id, generation.MaxCatalog)
		catalogs[i] = stat
		refs[i], err = generation.Dependencies(raw, trust)
		must(t, err)
	}
	cost, oldOnly := countOperationalHistory(t, catalogs, refs, func(id string) syscall.Stat_t {
		_, stat := read("objects", id, generation.MaxObject)
		return stat
	})
	if holder != 1 {
		return cost, nil
	}

	// B's fresh maintenance also collects objects outside both signed
	// catalogs. Account for these separately from the history cost.
	objects, err := localfs.OpenFile(replica, "objects", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	must(t, err)
	names, err := objects.Readdirnames(generation.MaxObjects*4 + 1)
	must(t, objects.Close())
	must(t, err)
	if len(names) > generation.MaxObjects*4 {
		t.Fatal("unexpected object count before B maintenance")
	}
	known := make(map[string]bool, len(names))
	for _, list := range refs {
		for _, ref := range list {
			known[ref.ID] = true
		}
	}
	expected := oldOnly
	for _, name := range names {
		if !storage.ID(name) {
			t.Fatal("unexpected object name before B maintenance")
		}
		if known[name] {
			delete(known, name)
		} else {
			expected = append(expected, name)
		}
	}
	if len(oldOnly) == 0 || int64(len(oldOnly)) != cost.OldOnlyObjects || len(known) != 0 {
		t.Fatal("B object directory disagrees with signed history")
	}
	return cost, expected
}

func countOperationalHistory(t *testing.T, catalogs [2]syscall.Stat_t, refs [2][]generation.Object, object func(string) syscall.Stat_t) (operationalStorage, []string) {
	t.Helper()
	var cost operationalStorage
	// Linux st_blocks is in 512-byte units. This is an allocation observation,
	// not a peak, an estimate of reclaimable space or a count of shared extents.
	seen := make(map[[2]uint64]bool)
	charge := func(s syscall.Stat_t) {
		key := [2]uint64{s.Dev, s.Ino}
		if !seen[key] {
			if s.Blocks < 0 || s.Blocks > (math.MaxInt64-cost.AllocatedBytes)/512 {
				t.Fatal("invalid allocated block count")
			}
			cost.AllocatedBytes += s.Blocks * 512
			seen[key] = true
		}
	}
	versions := make(map[generation.Object]uint8)
	for i, catalog := range catalogs {
		cost.CatalogBytes += catalog.Size
		charge(catalog)
		for _, ref := range refs[i] {
			versions[ref] |= 1 << i
		}
	}
	var oldOnly []string
	for ref, mask := range versions {
		stat := object(ref.ID)
		if stat.Size != int64(ref.Bytes) {
			t.Fatal("object size differs from signed operational history")
		}
		charge(stat)
		switch mask {
		case 1:
			oldOnly = append(oldOnly, ref.ID)
			cost.OldOnlyObjects++
			cost.OldOnlyBytes += stat.Size
		case 2:
			cost.AddedObjects++
			cost.AddedBytes += stat.Size
		case 3:
			cost.SharedObjects++
			cost.SharedBytes += stat.Size
		}
	}
	return cost, oldOnly
}

func TestOperationalStorageCountsSharedReferencesAndUniqueInodes(t *testing.T) {
	shared := generation.Object{ID: "both", Bytes: 19}
	old := generation.Object{ID: "old", Bytes: 11}
	added := generation.Object{ID: "new", Bytes: 13}
	catalogs := [2]syscall.Stat_t{
		{Dev: 1, Ino: 1, Size: 19, Blocks: 8},
		{Dev: 1, Ino: 2, Size: 23, Blocks: 16},
	}
	objects := map[string]syscall.Stat_t{
		"both": catalogs[0],                            // same inode under another name
		"old":  {Dev: 2, Ino: 1, Size: 11, Blocks: 32}, // same inode number on a different device
		"new":  {Dev: 1, Ino: 3, Size: 13, Blocks: 0},
	}
	refs := [2][]generation.Object{{old, shared, shared, old}, {shared, added}}
	reads := 0
	got, removed := countOperationalHistory(t, catalogs, refs, func(id string) syscall.Stat_t {
		reads++
		return objects[id]
	})
	want := operationalStorage{
		SharedObjects: 1, AddedObjects: 1, OldOnlyObjects: 1,
		SharedBytes: 19, AddedBytes: 13, OldOnlyBytes: 11,
		CatalogBytes: 42, AllocatedBytes: (8 + 16 + 32) * 512,
	}
	if got != want || reads != 3 || len(removed) != 1 || removed[0] != old.ID {
		t.Fatalf("operational storage %+v, reads %d, old-only %v", got, reads, removed)
	}
}
