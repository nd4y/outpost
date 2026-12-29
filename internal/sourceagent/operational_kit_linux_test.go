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
	directory, version                    string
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
	if generation.Hash(raw) != first.generation || c.Sequence != 1 || len(c.Kits) != 1 {
		t.Fatal("expected the single SQLite kit of the first checkpoint")
	}
	selected := c.Kits[0]
	kit := operationalKit{directory: filepath.Join(x.f.base, "offline-b-kit"), version: selected.Version}
	started := time.Now()
	err = replica.ExportKit(ctx, first.generation, kit.version, kit.directory)
	kit.exportTime = time.Since(started)
	must(t, err)
	kit.measure(t, selected)
	if kit.exportTime <= 0 || kit.objects != history.SharedObjects+history.OldOnlyObjects ||
		kit.logicalBytes != history.SharedBytes+history.OldOnlyBytes {
		t.Fatal("exported kit observation disagrees with B's signed history")
	}
	return kit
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
	if d.Kind != "" || len(d.Names) != 1 || d.Names[0] != "application.sqlite" || d.Size != first.size || d.SHA256 != first.checksum {
		t.Fatal("kit descriptor does not match the first signed SQLite export")
	}
	file := filepath.Join(out, "application.sqlite")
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
