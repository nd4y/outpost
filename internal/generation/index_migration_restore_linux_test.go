package generation

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

// Recreate the embedded-catalog layout of a disposable v1 replica. Keep the
// actual sealed objects, but require migration to recreate both catalog files.
func embedMigrationCatalogs(t *testing.T, r *Replica, dir string) []byte {
	t.Helper()
	s, err := r.load()
	ok(t, err)
	old := legacyState{
		Format: Format, Trust: s.Trust, Revision: s.Revision,
		HighestSequence: s.HighestSequence, HighestID: s.HighestID, Latest: s.Latest,
		Generations: map[string]legacyEntry{}, Pins: s.Pins, Receipts: s.Receipts,
	}
	for id, entry := range s.Generations {
		raw, err := r.Catalog(ctx, id)
		ok(t, err)
		old.Generations[id] = legacyEntry{Catalog: raw, Complete: entry.Complete}
	}
	raw, err := json.Marshal(old)
	ok(t, err)
	ok(t, r.Close())
	ok(t, os.WriteFile(filepath.Join(dir, "state.json"), raw, 0600))
	for id := range old.Generations {
		ok(t, os.Remove(filepath.Join(dir, "catalogs", id)))
	}
	ok(t, os.Remove(filepath.Join(dir, "catalogs")))
	return raw
}

func TestIndexMigrationSIGKILLRestoresBothFileKits(t *testing.T) {
	for _, point := range []string{"migration-before-switch", "state-durable"} {
		t.Run(point, func(t *testing.T) {
			base := temp(t)
			owner, err := filekit.NewOwner()
			ok(t, err)
			store := filepath.Join(base, "source-store")
			source, err := filekit.OpenStore(store, owner, true)
			ok(t, err)
			defer source.Close()
			tr, writer, _ := trust(t)
			tr.Domain = owner.Domain
			dir := filepath.Join(base, "replica")
			r := openTest(t, dir, tr)

			names := []string{"input.bin", "alias.bin"}
			path, alias := filepath.Join(base, names[0]), filepath.Join(base, names[1])
			before := bytes.Repeat([]byte("retained"), 2048)
			after := bytes.Clone(before)
			copy(after[8192:], []byte("modified"))
			ok(t, os.WriteFile(path, before, 0640))
			ok(t, os.Chmod(path, 0640))
			ok(t, os.Link(path, alias))
			first, err := source.Backup(ctx, path, filekit.BackupOptions{Names: names})
			ok(t, err)
			c := Catalog{Format: Format, Domain: tr.Domain, Repository: tr.Repository, Epoch: tr.Epoch, Sequence: 1, SnapshotUnix: 1, Policy: 1}
			one, err := Seal(ctx, source, []string{first.Version}, r, c, writer)
			ok(t, err)
			pin := Hash([]byte("retained restore"))
			ok(t, r.Pin(ctx, pin, one, "restore"))

			ok(t, os.WriteFile(path, after, 0640))
			second, err := source.Backup(ctx, path, filekit.BackupOptions{Names: names, File: first.File, Previous: first.Version})
			ok(t, err)
			c.Sequence, c.SnapshotUnix, c.Parent = 2, 2, one
			two, err := Seal(ctx, source, []string{second.Version}, r, c, writer)
			ok(t, err)
			old := embedMigrationCatalogs(t, r, dir)
			ok(t, source.Close())
			ok(t, os.Remove(path))
			ok(t, os.Remove(alias))
			ok(t, os.RemoveAll(store))
			owner.SigningKey = nil

			killIndexMigration(t, dir, tr, point)
			ok(t, MigrateLocal(ctx, dir, tr, nil))
			migrated, err := Open(dir, tr, false)
			ok(t, err)
			defer migrated.Close()
			status, err := migrated.Status(ctx)
			ok(t, err)
			if len(status.Complete) != 2 || status.LatestComplete != two || status.Pins[pin] != (Pin{Generation: one, Kind: "restore"}) {
				t.Fatal("migration lost retained history or its restore pin")
			}
			for _, item := range []struct {
				id, version string
				want        []byte
			}{{one, first.Version, before}, {two, second.Version, after}} {
				kit := filepath.Join(base, "kit-"+item.id)
				ok(t, migrated.ExportKit(ctx, item.id, item.version, kit))
				restoreKit(t, kit, item.version, owner, item.want)
			}
			ok(t, migrated.Close())
			ok(t, RollbackLocal(ctx, dir, tr, nil))
			raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
			ok(t, err)
			if !bytes.Equal(raw, old) {
				t.Fatal("rollback after export changed the embedded index")
			}
		})
	}
}
