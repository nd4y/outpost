package generation

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestCatalogBudgetRejectsBeforeSigningAndPreservesPreviousCheckpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises the full aggregate metadata limit")
	}
	base := temp(t)
	owner, err := filekit.NewOwner()
	ok(t, err)
	source, err := filekit.OpenStore(filepath.Join(base, "cache"), owner, true)
	ok(t, err)
	defer source.Close()
	input := filepath.Join(base, "input")
	original := []byte("first checkpoint")
	ok(t, os.WriteFile(input, original, 0600))
	first, err := source.Backup(ctx, input, filekit.BackupOptions{Names: []string{"first"}})
	ok(t, err)
	trust, key, _ := trust(t)
	trust.Domain = owner.Domain
	dir := filepath.Join(base, "replica")
	replica := openTest(t, dir, trust)
	c := Catalog{Format: Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat}
	id, err := Seal(ctx, source, []string{first.Version}, replica, c, key)
	ok(t, err)
	c.Sequence, c.Parent, c.SnapshotUnix = 2, id, 2

	// Every empty file fits separately. JSON expands each ampersand to six
	// bytes, so 22 kits fit in 64 MiB while the 23rd crosses the real limit.
	ok(t, os.WriteFile(input, nil, 0600))
	prefix := strings.Repeat(strings.Repeat("&", 240)+"/", 8)
	versions := make([]string, 23)
	for i := range versions {
		names := make([]string, 256)
		for j := range names {
			names[j] = fmt.Sprintf("%s%02d-%03d", prefix, i, j)
		}
		next, err := source.Backup(ctx, input, filekit.BackupOptions{Names: names})
		ok(t, err)
		versions[i] = next.Version
	}
	raw, _, err := BuildCatalog(ctx, source, versions[:22], c, key)
	ok(t, err)
	signed, err := VerifyCatalog(raw, trust)
	ok(t, err)
	if len(signed.Kits) != 22 || signed.Parent != id {
		t.Fatal("wrong predecessor or kit count below limit")
	}
	raw, roots, err := BuildCatalog(ctx, source, versions, c, key)
	if !errors.Is(err, filekit.ErrInvalid) || len(raw) != 0 || len(roots) != 0 {
		t.Fatalf("oversized catalog returned %d bytes, %d roots, error %v", len(raw), len(roots), err)
	}
	next, err := Seal(ctx, source, versions, replica, c, key)
	if !errors.Is(err, filekit.ErrInvalid) || next != "" {
		t.Fatalf("oversized seal returned %q, error %v", next, err)
	}
	recorded, err := replica.Recorded(ctx)
	ok(t, err)
	if len(recorded) != 1 || recorded[0].Generation != id || !recorded[0].Complete {
		t.Fatal("oversized seal changed the publication ledger")
	}
	ok(t, replica.VerifyComplete(ctx, id))
	dest := filepath.Join(base, "recovered")
	receipt, err := RecoverMaterialized(ctx, dir, id, trust, owner, RecoverySelection{}, dest)
	ok(t, err)
	restored, err := os.ReadFile(filepath.Join(dest, "first"))
	ok(t, err)
	if !receipt.CheckpointMatch || receipt.Generation != id || !bytes.Equal(restored, original) {
		t.Fatal("previous checkpoint no longer restores")
	}
}

// A source view must form one restorable tree. Historical file-kit collections
// are still allowed to contain several versions for independent recovery.
func TestSnapshotCatalogRejectsAmbiguousNamesAndUnboundedAncestors(t *testing.T) {
	base := temp(t)
	owner, err := filekit.NewOwner()
	ok(t, err)
	trust, key, _ := trust(t)
	trust.Domain = owner.Domain
	c := Catalog{Format: Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat}
	store, err := filekit.OpenStore(filepath.Join(base, "cache"), owner, true)
	ok(t, err)
	defer store.Close()
	input := filepath.Join(base, "source")
	ok(t, os.WriteFile(input, []byte("original"), 0600))
	first, err := store.Backup(ctx, input, filekit.BackupOptions{Names: []string{"entry", "alias"}})
	ok(t, err)
	ok(t, os.WriteFile(input, []byte("updated"), 0600))
	later, err := store.Backup(ctx, input, filekit.BackupOptions{File: first.File, Previous: first.Version, Names: []string{"renamed"}})
	ok(t, err)
	save := func(names ...string) string {
		t.Helper()
		stats, err := store.Backup(ctx, input, filekit.BackupOptions{Names: names})
		ok(t, err)
		return stats.Version
	}
	child := save("alias/child")
	collision := save("other", "entry")
	// Each of the 256 aliases needs 128 distinct ancestor directories.
	names := make([]string, 256)
	for i := range names {
		names[i] = fmt.Sprintf("%03d/", i) + strings.Repeat("d/", 127) + "file"
	}
	boundary := save(names...)
	for _, versions := range [][]string{{first.Version, later.Version}, {collision, first.Version}, {first.Version, child}, {child, first.Version}, {boundary, child}} {
		raw, roots, err := BuildCatalog(ctx, store, versions, c, key)
		if !errors.Is(err, filekit.ErrInvalid) || len(raw) != 0 || len(roots) != 0 {
			t.Fatalf("unrestorable snapshot returned %d bytes, %d roots, error %v", len(raw), len(roots), err)
		}
	}
	raw, _, err := BuildCatalog(ctx, store, []string{boundary, first.Version}, c, key)
	ok(t, err)
	signed, err := VerifyCatalog(raw, trust)
	ok(t, err)
	if len(signed.Kits) != 2 {
		t.Fatal("valid snapshot at directory limit lost a file")
	}
}
