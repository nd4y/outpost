package generation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestMaintenancePreservesSharedPayloadDuringActiveRestore(t *testing.T) {
	base := temp(t)
	dir := filepath.Join(base, "online")
	sourceDir := filepath.Join(base, "source")
	input := filepath.Join(base, "input")
	owner, err := filekit.NewOwner()
	ok(t, err)
	tt, writer, maintenance := trust(t)
	tt.Domain = owner.Domain
	r := openTest(t, dir, tt)
	store, err := filekit.OpenStore(sourceDir, owner, true)
	ok(t, err)
	t.Cleanup(func() { store.Close() })
	seal := func(seq uint64, parent, version string) string {
		t.Helper()
		id, err := Seal(ctx, store, []string{version}, r, Catalog{
			Format: Format, Domain: tt.Domain, Repository: tt.Repository, Epoch: tt.Epoch,
			Sequence: seq, Parent: parent, SnapshotUnix: int64(seq), Policy: 1, KitFormat: KitFormat,
		}, writer)
		ok(t, err)
		return id
	}

	// A rename creates two independent roots over the same physical payload.
	old := bytes.Repeat([]byte{17}, 64<<10)
	ok(t, os.WriteFile(input, old, 0640))
	ok(t, os.Chmod(input, 0640))
	first, err := store.Backup(ctx, input, filekit.BackupOptions{Names: []string{"original", "alias"}})
	ok(t, err)
	one := seal(1, "", first.Version)
	kitPin := Hash([]byte("retained kit"))
	ok(t, r.Pin(ctx, kitPin, one, "kit"))
	saved := filepath.Join(base, "saved-kit")
	ok(t, r.ExportKit(ctx, one, first.Version, saved))
	names := []string{"renamed", "alias"}
	renamed, err := store.Backup(ctx, input, filekit.BackupOptions{Names: names, File: first.File, Previous: first.Version})
	ok(t, err)
	two := seal(2, one, renamed.Version)
	_, descriptor, err := store.LoadVersion(renamed.Version)
	ok(t, err)
	if len(descriptor.Blocks) != 1 || renamed.Version == first.Version || renamed.NewPayloadBytes != 0 {
		t.Fatal("rename did not share the original payload")
	}
	shared := Object(descriptor.Blocks[0].Object)
	for _, id := range []string{one, two} {
		_, err = r.ReadObject(ctx, id, shared)
		ok(t, err)
	}
	firstRaw, err := r.Catalog(ctx, one)
	ok(t, err)
	firstCatalog, err := VerifyCatalog(firstRaw, tt)
	ok(t, err)
	secondRaw, err := r.Catalog(ctx, two)
	ok(t, err)
	offlineDir := filepath.Join(base, "offline")
	other := openTest(t, offlineDir, tt)
	_, err = other.Receive(ctx, secondRaw, func(o Object) ([]byte, error) { return r.ReadObject(ctx, two, o) })
	ok(t, err)
	ok(t, other.Close())
	ok(t, os.RemoveAll(offlineDir))

	// A changed block makes the repack combine two small ciphertext objects.
	latest := bytes.Repeat([]byte{23}, len(old))
	ok(t, os.WriteFile(input, latest, 0640))
	changed, err := store.Backup(ctx, input, filekit.BackupOptions{Names: names, File: first.File, Previous: renamed.Version})
	ok(t, err)
	repacked, err := store.Repack(ctx)
	ok(t, err)
	if repacked.PayloadObjectsReplaced == 0 {
		t.Fatal("source repack did not replace any physical object")
	}
	_, err = store.Retire(ctx, []string{first.Version, renamed.Version})
	ok(t, err)
	head := seal(3, two, changed.Version)
	ok(t, store.Close())
	ok(t, os.RemoveAll(sourceDir))
	ok(t, os.Remove(input))
	owner.SigningKey = nil

	// Pause a real restore after it has authenticated the descriptor, before
	// it reads the shared payload from the only remaining replica.
	restorePin := Hash([]byte("active restore"))
	ok(t, r.Pin(ctx, restorePin, two, "restore"))
	output := filepath.Join(base, "restored")
	reading, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	readCtx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer func() {
		cancel()
		<-done
	}()
	var result RecoveryReceipt
	var restoreErr error
	go func() {
		defer close(done)
		var requested sync.Once
		fetch := func(c context.Context, ref Object) ([]byte, error) {
			if ref == shared {
				requested.Do(func() { close(reading) })
				select {
				case <-resume:
				case <-c.Done():
					return nil, c.Err()
				}
			}
			return r.ReadObject(c, two, ref)
		}
		result, restoreErr = RecoverCatalog(readCtx, two, secondRaw, tt, owner, RecoverySelection{Versions: []string{renamed.Version}}, fetch, output)
	}()
	select {
	case <-reading:
	case <-done:
		t.Fatal("restore did not request the shared payload", restoreErr)
	case <-readCtx.Done():
		t.Fatal(readCtx.Err())
	}
	for _, id := range []string{one, two} {
		if removed, err := r.Maintain(ctx, permit(t, r, maintenance, id)); removed != 0 || !errors.Is(err, ErrProtected) {
			t.Fatal("maintenance bypassed a kit or restore pin", removed, err)
		}
	}

	// An unreadable catalog must stop deletion even after the kit pin is gone.
	ok(t, r.ReleasePin(ctx, kitPin))
	firstRoot := filepath.Join(dir, "objects", firstCatalog.Kits[0].Root.ID)
	ok(t, os.Remove(filepath.Join(dir, "catalogs", one)))
	if removed, err := r.Maintain(ctx, permit(t, r, maintenance, one)); removed != 0 || !errors.Is(err, ErrCatalogUnavailable) {
		t.Fatal("maintenance admitted an unknown closure", removed, err)
	}
	rootBytes, err := os.ReadFile(firstRoot)
	ok(t, err)
	if Hash(rootBytes) != firstCatalog.Kits[0].Root.ID {
		t.Fatal("unknown dependency changed")
	}
	needs, err := r.RepairNeeds(ctx)
	ok(t, err)
	if len(needs) != 1 || needs[0].Generation != one {
		t.Fatal("missing catalog was not isolated")
	}
	ok(t, r.RepairCatalogFor(ctx, one, needs[0].Token, firstRaw))
	verified, err := r.VerifyWindow(ctx, one, Hash([]byte("repaired kit")), 16, 64<<20)
	ok(t, err)
	if !verified.Complete {
		t.Fatal("catalog repair left an unverified closure")
	}
	removed, err := r.Maintain(ctx, permit(t, r, maintenance, one))
	ok(t, err)
	if _, err := os.Stat(firstRoot); removed == 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unrelated retirement did not remove the unprotected root", removed, err)
	}
	if removed, err := r.Maintain(ctx, permit(t, r, maintenance, two)); removed != 0 || !errors.Is(err, ErrProtected) {
		t.Fatal("last restore pin was ignored", removed, err)
	}
	close(resume)
	<-done
	ok(t, restoreErr)
	got, err := os.ReadFile(filepath.Join(output, "renamed"))
	ok(t, err)
	if result.Generation != two || !result.CheckpointMatch || result.Restored.Files != 1 || result.Restored.Aliases != 1 || !bytes.Equal(got, old) {
		t.Fatal("active restore did not recover the selected version")
	}
	file, err := os.Stat(filepath.Join(output, "renamed"))
	ok(t, err)
	alias, err := os.Stat(filepath.Join(output, "alias"))
	ok(t, err)
	if !os.SameFile(file, alias) || file.Mode().Perm() != 0640 {
		t.Fatal("active restore lost the hardlink or permissions")
	}

	// Releasing protection alone cannot delete bytes. The last signed
	// retirement must remove the shared object and preserve the repacked head.
	ok(t, r.ReleasePin(ctx, restorePin))
	_, err = r.ReadObject(ctx, two, shared)
	ok(t, err)
	removed, err = r.Maintain(ctx, permit(t, r, maintenance, two))
	ok(t, err)
	if _, err := os.Stat(filepath.Join(dir, "objects", shared.ID)); removed == 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("last retirement left the shared payload on disk", removed, err)
	}
	ok(t, r.VerifyComplete(ctx, head))
	newKit := filepath.Join(base, "new-kit")
	ok(t, r.ExportKit(ctx, head, changed.Version, newKit))
	ok(t, r.Close())
	ok(t, os.RemoveAll(dir))
	restoreKit(t, saved, first.Version, owner, old)
	restoreKit(t, newKit, changed.Version, owner, latest)
}
