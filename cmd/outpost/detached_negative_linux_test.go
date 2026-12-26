package main

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

// All paths and keys except the selected executable belong to this fresh
// fixture. The reader gets only the recovery material, never a signing key.
func TestCLIDetachedKitRejectsDamageWithoutOutput(t *testing.T) {
	reader := os.Getenv("OUTPOST_FLOW_CURRENT_CLI")
	digest, revision := os.Getenv("OUTPOST_FLOW_CURRENT_SHA256"), os.Getenv("OUTPOST_FLOW_REVISION")
	if reader == "" && digest == "" && revision == "" {
		t.Skip("independently selected offline CLI required")
	}
	info, err := os.Lstat(reader)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || !storage.ID(digest) || len(revision) != 40 {
		t.Fatal("incomplete or invalid offline CLI selection")
	}
	base := teststore.Root(t)
	var identity struct{ Revision string }
	offlineReader(t, base, &identity, "version")
	if identity.Revision != revision {
		t.Fatal("offline CLI reported a different revision")
	}

	kit, key := filepath.Join(base, "kit"), filepath.Join(base, "owner.json")
	data := make([]byte, filekit.MaxObject+(1<<20))
	// Keep the first content-defined cut small and the remaining cuts
	// reproducible. The original owner and all encryption keys stay random.
	_, err = rand.NewChaCha8([32]byte{5}).Read(data[256<<10:])
	containerMust(t, err)
	e, d, previous := exportDetachedCLIKit(t, base, kit, key, data)
	args := func(store, version, out string) []string {
		return []string{"restore-kit", "--key", key, "--store", store, "--version", version, "--output", out}
	}
	// A broken reader, unsuitable filesystem or bad owner must fail the good
	// restore before any nonzero exit is counted as a meaningful refusal.
	control := filepath.Join(base, "control")
	var receipt struct {
		Version string
		Bytes   int64
	}
	offlineReader(t, base, &receipt, args(kit, e.Version, control)...)
	got, err := os.ReadFile(filepath.Join(control, "sample.bin"))
	containerMust(t, err)
	if receipt.Version != e.Version || receipt.Bytes != int64(len(data)) || !bytes.Equal(got, data) {
		t.Fatal("detached positive control differs")
	}
	containerMust(t, os.RemoveAll(control))
	t.Logf("detached kit positive control revision=%s sha256=%s bytes=%d", revision, digest, len(data))

	// A damaged last pack is encountered only after a different good pack
	// has supplied plaintext to the private staging file.
	if len(d.Blocks) < 2 || len(e.Parts) == 0 {
		t.Fatal("missing detached kit dependencies")
	}
	last := d.Blocks[len(d.Blocks)-1].Object
	if d.Blocks[0].Object == last {
		t.Fatal("fixture needs a separate final payload pack")
	}
	descriptor := e.Parts[len(e.Parts)-1]
	a, b := adjacentKitBlocks(t, d.Blocks)
	missing := func([]byte) []byte { return nil }
	for _, test := range []struct {
		name, version, code string
		ref                 filekit.Object
		change              func([]byte) []byte
	}{
		{"missing-final-descriptor", e.Version, "UNAVAILABLE", descriptor, missing},
		{"missing-final-payload", e.Version, "UNAVAILABLE", last, missing},
		{"truncated-final-payload", e.Version, "INCOMPLETE_OR_CORRUPT", last, func(p []byte) []byte { return p[:len(p)-1] }},
		{"wrong-version", previous, "INCOMPLETE_OR_CORRUPT", filekit.Object{}, nil},
		{"changed-descriptor", e.Version, "INCOMPLETE_OR_CORRUPT", descriptor, func(p []byte) []byte { p[0] ^= 1; return p }},
		{"extra-payload-byte", e.Version, "INCOMPLETE_OR_CORRUPT", last, func(p []byte) []byte { return append(p, 0) }},
		{"reordered-ciphertext-blocks", e.Version, "INCOMPLETE_OR_CORRUPT", a.Object, func(p []byte) []byte {
			// Exchange two complete adjacent encrypted blocks without
			// changing the pack's length or the signed dependency list.
			first := bytes.Clone(p[a.Offset:b.Offset])
			copy(p[a.Offset:], p[b.Offset:b.Offset+b.CipherBytes])
			copy(p[a.Offset+b.CipherBytes:], first)
			return p
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := teststore.Root(t)
			copyDir := filepath.Join(dir, "kit")
			containerMust(t, os.Mkdir(copyDir, 0700))
			containerMust(t, os.CopyFS(copyDir, os.DirFS(kit)))
			if test.change != nil {
				changeDetachedObject(t, copyDir, test.ref, test.change)
			}
			target := filepath.Join(dir, "outputs")
			containerMust(t, os.Mkdir(target, 0700))
			code := offlineReader(t, dir, nil, args(copyDir, test.version, filepath.Join(target, "restored"))...)
			entries, err := os.ReadDir(target)
			containerMust(t, err)
			if code != test.code || len(entries) != 0 {
				t.Fatalf("unexpected detached refusal code=%s output-entries=%d", code, len(entries))
			}
			t.Logf("detached kit refusal code=%s output-entries=0", code)
		})
	}
}

func exportDetachedCLIKit(t *testing.T, base, kit, key string, data []byte) (filekit.Envelope, filekit.Descriptor, string) {
	t.Helper()
	producer, err := os.MkdirTemp(base, "producer-")
	containerMust(t, err)
	defer func() { containerMust(t, os.RemoveAll(producer)) }()
	owner, err := filekit.NewOwner()
	containerMust(t, err)
	recovery, err := owner.RecoveryMaterial()
	containerMust(t, err)
	containerMust(t, filekit.WriteOwner(key, recovery))
	store, err := filekit.OpenStore(filepath.Join(producer, "store"), owner, true)
	containerMust(t, err)
	defer func() { containerMust(t, store.Close()) }()
	source := filepath.Join(producer, "sample.bin")
	containerMust(t, os.WriteFile(source, []byte("previous synthetic version"), 0600))
	opts := filekit.BackupOptions{Names: []string{"sample.bin"}}
	old, err := store.Backup(t.Context(), source, opts)
	containerMust(t, err)
	opts.File, opts.Previous = old.File, old.Version
	containerMust(t, os.WriteFile(source, data, 0600))
	current, err := store.Backup(t.Context(), source, opts)
	containerMust(t, err)
	if current.File != old.File || current.Version == old.Version {
		t.Fatal("wrong-version control needs two versions of the same file")
	}
	envelope, descriptor, err := store.LoadVersion(current.Version)
	containerMust(t, err)
	containerMust(t, store.Export(t.Context(), current.Version, kit))
	return envelope, descriptor, old.Version
}

func adjacentKitBlocks(t *testing.T, blocks []filekit.Block) (filekit.Block, filekit.Block) {
	t.Helper()
	for i := 1; i < len(blocks); i++ {
		a, b := blocks[i-1], blocks[i]
		if a.Object == b.Object && a.Offset+a.CipherBytes == b.Offset && a.Hash != b.Hash {
			return a, b
		}
	}
	t.Fatal("fixture needs two distinct adjacent ciphertext blocks in one pack")
	return filekit.Block{}, filekit.Block{}
}

func changeDetachedObject(t *testing.T, dir string, ref filekit.Object, change func([]byte) []byte) {
	t.Helper()
	path := filepath.Join(dir, "objects", ref.ID[:2], ref.ID)
	data, err := os.ReadFile(path)
	containerMust(t, err)
	if len(data) != ref.Bytes || storage.Hash(data) != ref.ID {
		t.Fatal("unmodified detached object differs")
	}
	changed := change(data)
	if changed == nil {
		containerMust(t, os.Remove(path))
		return
	}
	if storage.Hash(changed) == ref.ID {
		t.Fatal("ineffective detached object change")
	}
	containerMust(t, os.WriteFile(path, changed, 0600))
}
