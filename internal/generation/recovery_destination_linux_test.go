package generation

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestRecoverMaterializedDestinationBoundary(t *testing.T) {
	base := temp(t)
	tr, key, _ := trust(t)
	owner, err := filekit.NewOwner()
	ok(t, err)
	tr.Domain = owner.Domain
	payload := []byte("synthetic recovery destination content")
	input := filepath.Join(base, "input")
	ok(t, os.WriteFile(input, payload, 0600))
	cache := filepath.Join(base, "cache")
	store, err := filekit.OpenStore(cache, owner, true)
	ok(t, err)
	version, err := store.Backup(ctx, input, filekit.BackupOptions{Names: []string{"folder/item"}})
	ok(t, err)
	dir := filepath.Join(base, "replica")
	replica := openTest(t, dir, tr)
	id, err := Seal(ctx, store, []string{version.Version}, replica, Catalog{
		Format: Format, Domain: tr.Domain, Repository: tr.Repository, Epoch: tr.Epoch,
		Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat,
	}, key)
	ok(t, err)
	ok(t, replica.Close())
	ok(t, store.Close())
	ok(t, os.Remove(input))
	ok(t, os.RemoveAll(cache))
	ok(t, os.Remove(filepath.Join(dir, "state.json")))
	owner.SigningKey = nil

	// Include directories so a leaked empty staging tree also fails the test.
	snapshot := func(t *testing.T) map[string]string {
		t.Helper()
		entries := make(map[string]string)
		ok(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				entries[path] = "directory"
				return nil
			}
			if !entry.Type().IsRegular() {
				t.Fatal("unexpected replica entry type", entry.Type())
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entries[path] = Hash(raw)
			return nil
		}))
		return entries
	}
	before := snapshot(t)
	alias := filepath.Join(base, "alias")
	ok(t, os.Symlink(dir, alias))
	for _, tc := range []struct {
		name, source, dest string
		want               error
	}{
		{"root-parent", dir, filepath.Join(dir, "output"), ErrInvalid},
		{"objects-parent", dir, filepath.Join(dir, "objects", "output"), ErrInvalid},
		{"catalogs-parent", dir, filepath.Join(dir, "catalogs", "output"), ErrInvalid},
		{"existing-root", dir, dir, os.ErrExist},
		{"linked-parent", dir, filepath.Join(alias, "objects", "output"), syscall.ENOTDIR},
		{"linked-replica", alias, filepath.Join(base, "unpublished"), syscall.ENOTDIR},
		{"relative", dir, "unpublished", filekit.ErrInvalid},
		{"unclean", dir, base + "/./unpublished", filekit.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RecoverMaterialized(ctx, tc.source, id, tr, owner, RecoverySelection{}, tc.dest)
			if !errors.Is(err, tc.want) || got != (RecoveryReceipt{}) {
				t.Fatalf("destination rejection: receipt=%+v err=%v, want %v", got, err, tc.want)
			}
			if !maps.Equal(before, snapshot(t)) {
				t.Fatal("rejected recovery changed the replica")
			}
			if _, err := os.Lstat(filepath.Join(base, "unpublished")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("rejected output was not absent", err)
			}
		})
	}

	t.Run("sibling", func(t *testing.T) {
		dest := filepath.Join(base, "replica-output")
		got, err := RecoverMaterialized(ctx, dir, id, tr, owner, RecoverySelection{Directory: "folder"}, dest)
		ok(t, err)
		if got.Generation != id || !got.CheckpointMatch || got.Restored.Files != 1 || got.Restored.Bytes != int64(len(payload)) {
			t.Fatal("wrong recovery receipt", got)
		}
		body, err := os.ReadFile(filepath.Join(dest, "folder", "item"))
		ok(t, err)
		if !bytes.Equal(body, payload) || !maps.Equal(before, snapshot(t)) {
			t.Fatal("sibling recovery changed the payload or replica")
		}
	})
}
