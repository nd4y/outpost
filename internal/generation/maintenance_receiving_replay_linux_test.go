package generation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestMaintenanceReplayPreservesReceivingDependencies(t *testing.T) {
	base := temp(t)
	dir := filepath.Join(base, "replica")
	owner, err := filekit.NewOwner()
	ok(t, err)
	tt, writer, maintenance := trust(t)
	tt.Domain = owner.Domain
	r := openTest(t, dir, tt)
	sender := openTest(t, filepath.Join(base, "sender"), tt)
	store, err := filekit.OpenStore(filepath.Join(base, "source"), owner, true)
	ok(t, err)
	t.Cleanup(func() { store.Close() })

	input := filepath.Join(base, "input")
	backup := func(body []byte, name string, previous filekit.Stats) filekit.Stats {
		t.Helper()
		ok(t, os.WriteFile(input, body, 0640))
		ok(t, os.Chmod(input, 0640))
		stats, err := store.Backup(ctx, input, filekit.BackupOptions{
			Names: []string{name, "alias"}, File: previous.File, Previous: previous.Version,
		})
		ok(t, err)
		return stats
	}
	seal := func(target *Replica, seq uint64, parent, version string) string {
		t.Helper()
		id, err := Seal(ctx, store, []string{version}, target, Catalog{
			Format: Format, Domain: tt.Domain, Repository: tt.Repository, Epoch: tt.Epoch,
			Sequence: seq, Parent: parent, SnapshotUnix: int64(seq), Policy: 1, KitFormat: KitFormat,
		}, writer)
		ok(t, err)
		return id
	}

	// Only the third generation reuses the first one's ciphertext. The
	// intervening complete generation cannot protect this block by itself.
	body := bytes.Repeat([]byte{17}, 64<<10)
	first := backup(body, "original", filekit.Stats{})
	old := seal(r, 1, "", first.Version)
	oldRaw, err := r.Catalog(ctx, old)
	ok(t, err)
	oldRefs, err := Dependencies(oldRaw, tt)
	ok(t, err)
	second := backup(bytes.Repeat([]byte{23}, len(body)), "original", first)
	head := seal(r, 2, old, second.Version)
	third := backup(body, "renamed", first)
	next := seal(sender, 3, head, third.Version)
	raw, err := sender.Catalog(ctx, next)
	ok(t, err)
	catalog, err := VerifyCatalog(raw, tt)
	ok(t, err)
	root := catalog.Kits[0].Root
	_, descriptor, err := store.LoadVersion(third.Version)
	ok(t, err)
	if len(descriptor.Blocks) != 1 || third.NewPayloadBytes != 0 {
		t.Fatal("expected a single reused payload")
	}
	shared := Object(descriptor.Blocks[0].Object)
	if !slices.Contains(oldRefs, shared) || len(oldRefs) < 2 {
		t.Fatal("expected both shared and obsolete candidates")
	}
	ciphertext, err := r.ReadObject(ctx, old, shared)
	ok(t, err)

	permission := permit(t, r, maintenance, old)
	p, err := VerifyPermit(permission, tt)
	ok(t, err)
	r.Fault = func(point string) error {
		if point == "retirement-durable" {
			return ioFailure
		}
		return nil
	}
	if removed, err := r.Maintain(ctx, permission); removed != 0 || !errors.Is(err, ioFailure) {
		t.Fatal("did not interrupt maintenance before physical deletion", removed, err)
	}
	r = reopenBranchHistory(t, r, dir)
	if _, err := r.MaintenanceResult(ctx, p.Operation); !errors.Is(err, ErrIncomplete) {
		t.Fatal("interrupted plan was not pending", err)
	}

	// Persist the new signed catalog and its root, leaving the encrypted
	// descriptor outstanding. Its payload is already a frozen GC candidate.
	id, err := r.Begin(ctx, raw)
	ok(t, err)
	if id != next {
		t.Fatal("wrong receiving generation")
	}
	rootBytes, err := sender.ReadObject(ctx, next, root)
	ok(t, err)
	ok(t, r.Put(ctx, next, root.ID, rootBytes))
	missing, err := r.Missing(ctx, next)
	ok(t, err)
	if len(missing) == 0 || slices.Contains(missing, shared) || slices.Contains(missing, root) {
		t.Fatal("expected an unfinished receive with durable root and payload")
	}
	r = reopenBranchHistory(t, r, dir)
	removed, err := r.Maintain(ctx, permission)
	ok(t, err)
	receipt, err := r.MaintenanceResult(ctx, p.Operation)
	ok(t, err)
	ok(t, receipt.Validate())
	if receipt.Permit != Hash(permission) || receipt.Operation != p.Operation ||
		receipt.CandidateObjects != len(oldRefs) || receipt.ProtectedObjects != 1 ||
		receipt.AbsentObjects != len(oldRefs)-1 || removed != receipt.AbsentObjects ||
		receipt.CandidateCatalogs != 1 || receipt.AbsentCatalogs != 1 {
		t.Fatal("replay did not preserve exactly the newly referenced candidate", receipt, removed)
	}

	r = reopenBranchHistory(t, r, dir)
	for _, ref := range oldRefs {
		got, err := os.ReadFile(filepath.Join(dir, "objects", ref.ID))
		if ref == shared {
			ok(t, err)
			if !bytes.Equal(got, ciphertext) {
				t.Fatal("receiving payload changed")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("obsolete object survived maintenance", err)
		}
	}
	status, err := r.Status(ctx)
	ok(t, err)
	if status.LatestComplete != head || len(status.Complete) != 1 || !slices.Equal(status.Receiving, []string{next}) {
		t.Fatal("replay lost the previous copy or published the unfinished receive")
	}
	ok(t, r.VerifyComplete(ctx, head))
	if err = r.VerifyComplete(ctx, next); !errors.Is(err, ErrIncomplete) {
		t.Fatal("unfinished generation reported complete", err)
	}
	var requested []Object
	resumed, err := r.Receive(ctx, raw, func(ref Object) ([]byte, error) {
		if !slices.Contains(missing, ref) || slices.Contains(requested, ref) {
			t.Fatal("requested a durable or duplicate object")
		}
		requested = append(requested, ref)
		return sender.ReadObject(ctx, next, ref)
	})
	ok(t, err)
	if resumed != next || len(requested) != len(missing) {
		t.Fatal("did not resume exactly the missing dependencies")
	}
	if removed, err = r.Maintain(ctx, permission); err != nil || removed != 0 {
		t.Fatal("completed replay removed additional data", removed, err)
	}
	again, err := r.MaintenanceResult(ctx, p.Operation)
	ok(t, err)
	if again != receipt {
		t.Fatal("completed replay changed the original receipt")
	}
	ok(t, r.VerifyComplete(ctx, head))
	ok(t, r.VerifyComplete(ctx, next))
	kit := filepath.Join(base, "kit")
	ok(t, r.ExportKit(ctx, next, third.Version, kit))
	restoreKit(t, kit, third.Version, owner, body)
}
