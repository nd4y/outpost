package main

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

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

	exerciseDetachedKitReader(t, base, revision, digest, func(t *testing.T, dir, kit, key, version, dest string, size *int64) string {
		t.Helper()
		args := []string{"restore-kit", "--key", key, "--store", kit, "--version", version, "--output", dest}
		if size == nil {
			return offlineReader(t, dir, nil, args...)
		}
		var receipt struct {
			Version string
			Bytes   int64
		}
		offlineReader(t, dir, &receipt, args...)
		if receipt.Version != version {
			t.Fatal("offline reader reported a different restored version")
		}
		*size = receipt.Bytes
		return ""
	})
}

const detachedMetadataAttr = "user.outpost-detached"

func exerciseDetachedKitReader(t *testing.T, base, revision, digest string,
	restore func(t *testing.T, dir, kit, key, version, dest string, size *int64) string,
) {
	t.Helper()
	kit, key := filepath.Join(base, "kit"), filepath.Join(base, "owner.json")
	data := make([]byte, filekit.MaxObject+(1<<20))
	// Keep the first content-defined cut small and the remaining cuts
	// reproducible. The original owner and all encryption keys stay random.
	_, err := rand.NewChaCha8([32]byte{5}).Read(data[256<<10:])
	containerMust(t, err)
	e, d, previous, priorPart := exportDetachedCLIKitWithSource(t, base, kit, key, data, func(source string) {
		containerMust(t, os.Chmod(source, 0640))
		stamp := time.Unix(1700000000, 123456789)
		containerMust(t, os.Chtimes(source, stamp, stamp))
		containerMust(t, syscall.Setxattr(source, detachedMetadataAttr, []byte("selected version metadata"), 0))
	})
	inputs, err := os.ReadDir(base)
	containerMust(t, err)
	if len(inputs) != 2 || inputs[0].Name() != "kit" || inputs[1].Name() != "owner.json" {
		t.Fatal("unexpected input in detached kit directory")
	}
	recovery, err := filekit.ReadOwner(key)
	containerMust(t, err)
	if len(recovery.SigningKey) != 0 {
		t.Fatal("unexpected signing material")
	}
	// Verify the good restore before counting nonzero exits as corruption refusals.
	control := filepath.Join(base, "control")
	var size int64
	restore(t, base, kit, key, e.Version, control, &size)
	restored := filepath.Join(control, "sample.bin")
	got, err := os.ReadFile(restored)
	containerMust(t, err)
	if size != int64(len(data)) || !bytes.Equal(got, data) {
		t.Fatal("detached positive control differs")
	}
	info, err := os.Stat(restored)
	containerMust(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Mode&07777 != d.Metadata.Mode ||
		stat.Uid != d.Metadata.UID || stat.Gid != d.Metadata.GID || info.ModTime().UnixNano() != d.Metadata.MtimeNS {
		t.Fatal("detached restore changed authenticated file metadata")
	}
	attribute := d.Metadata.Xattrs[detachedMetadataAttr]
	if d.Metadata.Mode != 0640 || d.Metadata.MtimeNS != time.Unix(1700000000, 123456789).UnixNano() || d.Metadata.UID != uint32(os.Geteuid()) || d.Metadata.GID != uint32(os.Getegid()) || !bytes.Equal(attribute, []byte("selected version metadata")) {
		t.Fatal("descriptor differs from the original metadata")
	}
	value := make([]byte, len(attribute)+1)
	n, err := syscall.Getxattr(restored, detachedMetadataAttr, value)
	containerMust(t, err)
	if !bytes.Equal(value[:n], attribute) {
		t.Fatal("detached restore changed authenticated user xattr")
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
		{"substituted-descriptor", e.Version, "INCOMPLETE_OR_CORRUPT", descriptor, func([]byte) []byte { return priorPart }},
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
			code := restore(t, dir, copyDir, key, test.version, filepath.Join(target, "restored"), nil)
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
	envelope, descriptor, previous, _ := exportDetachedCLIKitWithSource(t, base, kit, key, data, nil)
	return envelope, descriptor, previous
}

func exportDetachedCLIKitWithSource(t *testing.T, base, kit, key string, data []byte, prepare func(string)) (filekit.Envelope, filekit.Descriptor, string, []byte) {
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
	prior, _, err := store.LoadVersion(old.Version)
	containerMust(t, err)
	if len(prior.Parts) == 0 {
		t.Fatal("missing previous descriptor")
	}
	ref := prior.Parts[len(prior.Parts)-1]
	part, err := os.ReadFile(filepath.Join(producer, "store", "objects", ref.ID[:2], ref.ID))
	containerMust(t, err)
	if len(part) != ref.Bytes || storage.Hash(part) != ref.ID {
		t.Fatal("invalid previous descriptor")
	}
	opts.File, opts.Previous = old.File, old.Version
	containerMust(t, os.WriteFile(source, data, 0600))
	if prepare != nil {
		prepare(source)
	}
	current, err := store.Backup(t.Context(), source, opts)
	containerMust(t, err)
	if current.File != old.File || current.Version == old.Version {
		t.Fatal("wrong-version control needs two versions of the same file")
	}
	envelope, descriptor, err := store.LoadVersion(current.Version)
	containerMust(t, err)
	containerMust(t, store.Export(t.Context(), current.Version, kit))
	return envelope, descriptor, old.Version, part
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
