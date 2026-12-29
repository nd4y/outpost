package sourceagent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/worker"
)

type operationalKit struct {
	directory, file, version              string
	exportTime                            time.Duration
	objects, logicalBytes, allocatedBytes int64
}

// Export the first signed version from stopped B before it retires that version.
// Only ExportKit itself is timed. Inventory and the independent read are separate.
func exportOperationalKit(t *testing.T, ctx context.Context, x *asymmetricFixture, first operationalSQLite, history operationalStorage) operationalKit {
	t.Helper()
	trust := x.f.grant.Trust
	key, ok := x.f.replicaCertificate.PrivateKey.(ed25519.PrivateKey)
	if !ok || first.version != 1 {
		t.Fatal("invalid B kit export fixture")
	}
	root, err := localfs.OpenRoot(x.dirs[1])
	must(t, err)
	defer func() { must(t, root.Close()) }()
	replica, err := generation.OpenWorkerAt(root, filepath.Join(worker.DomainDirectory("", trust), "replica"), trust, false, key)
	must(t, err)
	defer func() { must(t, replica.Close()) }()
	raw, err := replica.Catalog(ctx, first.generation)
	must(t, err)
	c, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	wantKits := 1
	if first.payloadBytes > 0 {
		wantKits = 2
	}
	if generation.Hash(raw) != first.generation || c.Sequence != 1 || first.payloadBytes < 0 || len(c.Kits) != wantKits {
		t.Fatal("unexpected first checkpoint for the SQLite kit")
	}
	selected := c.Kits[0]
	wantObjects := history.SharedObjects + history.OldOnlyObjects
	wantBytes := history.SharedBytes + history.OldOnlyBytes
	if first.payloadBytes > 0 {
		recovery := x.f.owner
		recovery.SigningKey = nil
		fetch := func(ctx context.Context, ref generation.Object) ([]byte, error) {
			return replica.ReadObject(ctx, first.generation, ref)
		}
		// Directory selection also matches descendants. Exact summaries rule
		// out aliases, subdirectories and other entries in this flat export.
		for _, scope := range []struct {
			name string
			want filekit.RecoverySummary
		}{
			{"", filekit.RecoverySummary{Files: 2, Bytes: first.size + first.payloadBytes}},
			{"application.sqlite", filekit.RecoverySummary{Files: 1, Bytes: first.size}},
			{"content.bin", filekit.RecoverySummary{Files: 1, Bytes: first.payloadBytes}},
		} {
			plan, err := generation.PlanRecoveryCatalog(ctx, first.generation, raw, trust, recovery, generation.RecoverySelection{Directory: scope.name}, fetch)
			must(t, err)
			if plan != scope.want {
				t.Fatal("mixed checkpoint differs from the signed export")
			}
		}
		versions, err := generation.PlanRecoveryCatalogVersions(ctx, first.generation, raw, trust, recovery, generation.RecoverySelection{Directory: "application.sqlite"}, fetch)
		must(t, err)
		var payload generation.Kit
		selected, payload, ok = splitOperationalKits(c.Kits, versions)
		if !ok {
			t.Fatal("ambiguous SQLite kit or shared payload in the mixed checkpoint")
		}
		// B's first-generation totals include both encrypted roots and their
		// dependencies. Exclude exactly the disjoint content.bin closure.
		wantObjects -= int64(1 + len(payload.Objects))
		wantBytes -= int64(payload.Root.Bytes)
		for _, ref := range payload.Objects {
			wantBytes -= int64(ref.Bytes)
		}
	}
	kit := operationalKit{directory: filepath.Join(x.f.base, "offline-b-kit"), file: selected.File, version: selected.Version}
	started := time.Now()
	err = replica.ExportKit(ctx, first.generation, kit.version, kit.directory)
	kit.exportTime = time.Since(started)
	must(t, err)
	kit.measure(t, selected)
	if kit.exportTime <= 0 || kit.objects != wantObjects || kit.logicalBytes != wantBytes {
		t.Fatal("exported kit observation disagrees with B's signed history")
	}
	return kit
}

// Catalog order follows opaque identifiers, not plaintext names. These two
// independently encrypted fixture files must have disjoint signed closures.
func splitOperationalKits(kits []generation.Kit, versions []string) (generation.Kit, generation.Kit, bool) {
	if len(kits) != 2 || len(versions) != 1 {
		return generation.Kit{}, generation.Kit{}, false
	}
	sqlite, payload := kits[0], kits[1]
	if sqlite.Version != versions[0] {
		sqlite, payload = payload, sqlite
	}
	if sqlite.Version != versions[0] || payload.Version == sqlite.Version || payload.File == sqlite.File {
		return generation.Kit{}, generation.Kit{}, false
	}
	members := map[string]bool{sqlite.Root.ID: true}
	for _, ref := range sqlite.Objects {
		members[ref.ID] = true
	}
	if members[payload.Root.ID] {
		return generation.Kit{}, generation.Kit{}, false
	}
	for _, ref := range payload.Objects {
		if members[ref.ID] {
			return generation.Kit{}, generation.Kit{}, false
		}
	}
	return sqlite, payload, true
}

// Include kit.json and every encrypted member exactly once. Reject extra
// files, links back into a replica and bytes outside the signed closure.
func (k *operationalKit) measure(t *testing.T, selected generation.Kit) {
	t.Helper()
	want := map[string]generation.Object{"kit.json": selected.Root}
	for _, ref := range selected.Objects {
		want["objects/"+ref.ID[:2]+"/"+ref.ID] = ref
	}
	root, err := localfs.OpenRoot(k.directory)
	must(t, err)
	defer func() { must(t, root.Close()) }()
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		ref, ok := want[name]
		if !ok || !entry.Type().IsRegular() {
			t.Fatal("unexpected member of independent SQLite kit")
		}
		file, err := localfs.OpenFile(root, name, os.O_RDONLY, 0)
		must(t, err)
		defer func() { must(t, file.Close()) }()
		raw, err := io.ReadAll(io.LimitReader(file, int64(ref.Bytes)+1))
		must(t, err)
		info, err := file.Stat()
		must(t, err)
		if len(raw) != ref.Bytes || generation.Hash(raw) != ref.ID || !k.charge(*info.Sys().(*syscall.Stat_t), ref.Bytes) {
			t.Fatal("kit member is not an independent copy of the signed object")
		}
		delete(want, name)
		return nil
	})
	must(t, err)
	if len(want) != 0 {
		t.Fatal("incomplete SQLite kit")
	}
}

// st_blocks uses 512-byte units. A separate inode may still share extents.
func (k *operationalKit) charge(s syscall.Stat_t, expected int) bool {
	if s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Nlink != 1 || expected <= 0 || s.Size != int64(expected) ||
		s.Size > math.MaxInt64-k.logicalBytes || s.Blocks < 0 || s.Blocks > (math.MaxInt64-k.allocatedBytes)/512 {
		return false
	}
	k.objects++
	k.logicalBytes += s.Size
	k.allocatedBytes += s.Blocks * 512
	return true
}

// Only the exported directory, recovery material and expected version are
// supplied to the reader. Include the independent SQLite consumer in restoreNS.
func restoreOperationalKit(t *testing.T, ctx context.Context, kit operationalKit, recovery filekit.Owner, first operationalSQLite) (time.Duration, int) {
	t.Helper()
	out := filepath.Join(filepath.Dir(kit.directory), "offline-b-kit-restored")
	if _, err := os.Lstat(out); !os.IsNotExist(err) || len(recovery.SigningKey) != 0 || first.version != 1 {
		t.Fatal("kit recovery requires a fresh destination and read-only material")
	}
	started := time.Now()
	reader, err := filekit.OpenStore(kit.directory, recovery, false)
	must(t, err)
	d, err := reader.Restore(ctx, kit.version, out)
	must(t, reader.Close())
	must(t, err)
	if d.File != kit.file || d.Kind != "" || len(d.Names) != 1 || d.Names[0] != "application.sqlite" || d.Size != first.size || d.SHA256 != first.checksum {
		t.Fatal("kit descriptor does not match the first signed SQLite export")
	}
	file := filepath.Join(out, "application.sqlite")
	first.databaseAttrs.verify(t, file)
	raw, err := os.ReadFile(file)
	must(t, err)
	if int64(len(raw)) != first.size || generation.Hash(raw) != first.checksum {
		t.Fatal("kit recovery differs from the original SQLite bytes")
	}
	response := nativePreparedCommand(t, preparedSQLiteRestore, file, strconv.Itoa(first.version))
	var result struct {
		Marker    int    `json:"marker"`
		Integrity string `json:"integrity"`
		Rows      int    `json:"rows"`
	}
	must(t, json.Unmarshal(response, &result))
	elapsed := time.Since(started)
	must(t, ctx.Err())
	if result.Marker != first.version || result.Integrity != "ok" || result.Rows != 512 || elapsed <= 0 {
		t.Fatal("independent kit did not restore the committed SQLite state")
	}
	return elapsed, result.Rows
}

func TestOperationalKitRejectsAmbiguousMixedSelection(t *testing.T) {
	sqlite := generation.Kit{File: "db", Version: "v1", Root: generation.Object{ID: "root1"}, Objects: []generation.Object{{ID: "data1"}}}
	payload := generation.Kit{File: "bin", Version: "v2", Root: generation.Object{ID: "root2"}, Objects: []generation.Object{{ID: "data2"}}}
	versions := []string{sqlite.Version}
	for _, kits := range [][]generation.Kit{{sqlite, payload}, {payload, sqlite}} {
		selected, other, ok := splitOperationalKits(kits, versions)
		if !ok || selected.File != sqlite.File || other.File != payload.File {
			t.Fatal("kit selection depends on signed catalog order")
		}
	}
	for _, selection := range [][]string{nil, {"unknown"}, {"v1", "v2"}} {
		if _, _, ok := splitOperationalKits([]generation.Kit{sqlite, payload}, selection); ok {
			t.Fatal("missing or ambiguous version accepted")
		}
	}
	for _, change := range []func(*generation.Kit){
		func(k *generation.Kit) { k.Version = sqlite.Version },
		func(k *generation.Kit) { k.File = sqlite.File },
		func(k *generation.Kit) { k.Root = sqlite.Objects[0] },
		func(k *generation.Kit) { k.Objects = []generation.Object{sqlite.Root} },
		func(k *generation.Kit) { k.Objects = sqlite.Objects },
	} {
		bad := payload
		change(&bad)
		if _, _, ok := splitOperationalKits([]generation.Kit{sqlite, bad}, versions); ok {
			t.Fatal("ambiguous or overlapping content kit accepted")
		}
	}
}

func TestOperationalKitRejectsAliasedOrInvalidAllocation(t *testing.T) {
	var kit operationalKit
	stat := syscall.Stat_t{Mode: syscall.S_IFREG, Nlink: 1, Size: 23, Blocks: 8}
	if !kit.charge(stat, 23) {
		t.Fatal("private regular member rejected")
	}
	stat.Blocks = 0
	if !kit.charge(stat, 23) || kit.objects != 2 || kit.logicalBytes != 46 || kit.allocatedBytes != 4096 {
		t.Fatal("incorrect logical or allocated bytes")
	}
	before := kit
	for _, change := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFLNK },
		func(s *syscall.Stat_t) { s.Nlink = 2 },
		func(s *syscall.Stat_t) { s.Size++ },
		func(s *syscall.Stat_t) { s.Blocks = -1 },
		func(s *syscall.Stat_t) { s.Blocks = math.MaxInt64 / 512 },
	} {
		bad := stat
		change(&bad)
		if kit.charge(bad, 23) || kit != before {
			t.Fatal("invalid kit allocation accepted or counted")
		}
	}
}
