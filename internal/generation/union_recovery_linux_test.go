package generation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

func TestRecoveryFromDeclaredViews(t *testing.T) {
	ctx := t.Context()
	base := temp(t)
	policy, writer, _ := trust(t)
	owner, err := filekit.NewOwner()
	ok(t, err)
	policy.Domain = owner.Domain
	const selectedName = "selected/item"
	const excludedName = "excluded/item"
	payload := []byte("synthetic selected data")
	sourcePath := filepath.Join(base, "source")
	source, err := filekit.OpenStore(sourcePath, owner, true)
	ok(t, err)
	backup := func(label, name string, body []byte) string {
		t.Helper()
		path := filepath.Join(base, label)
		ok(t, os.WriteFile(path, body, 0640))
		ok(t, os.Chmod(path, 0640))
		version, err := source.Backup(ctx, path, filekit.BackupOptions{Names: []string{name}})
		ok(t, err)
		ok(t, os.Remove(path))
		return version.Version
	}
	selected := backup("input-selected", selectedName, payload)
	excluded := backup("input-excluded", excludedName, []byte("independent excluded data"))
	_, descriptor, err := source.LoadVersion(selected)
	ok(t, err)
	if len(descriptor.Blocks) != 1 {
		t.Fatal("expected a single selected file block")
	}
	chunk := descriptor.Blocks[0].Object
	pack := Object{ID: chunk.ID, Bytes: chunk.Bytes}

	replicaPath := filepath.Join(base, "staging")
	replica := openTest(t, replicaPath, policy)
	checkpoint, err := Seal(ctx, source, []string{selected, excluded}, replica, Catalog{
		Format: Format, Domain: policy.Domain, Repository: policy.Repository, Epoch: policy.Epoch,
		Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat,
	}, writer)
	ok(t, err)
	raw, err := replica.Catalog(ctx, checkpoint)
	ok(t, err)
	catalog, err := VerifyCatalog(raw, policy)
	ok(t, err)
	catalog.SnapshotUnix++
	otherCatalog, err := SignCatalog(catalog, writer)
	ok(t, err)
	selection := RecoverySelection{Versions: []string{selected}}
	objects := map[Object][]byte{}
	for _, kit := range catalog.Kits {
		for _, ref := range append([]Object{kit.Root}, kit.Objects...) {
			data, err := replica.ReadObject(ctx, checkpoint, ref)
			ok(t, err)
			objects[ref] = data
		}
	}
	ok(t, source.Close())
	ok(t, replica.Close())
	ok(t, os.RemoveAll(sourcePath))
	ok(t, os.RemoveAll(replicaPath))
	owner.SigningKey = nil
	correct, exists := objects[pack]
	if !exists {
		t.Fatal("selected payload is missing from the catalog")
	}
	corrupt := bytes.Clone(correct)
	corrupt[0] ^= 0xff

	makeView := func(label string, catalog []byte, packBytes []byte) LossView {
		t.Helper()
		dir := filepath.Join(base, label)
		ok(t, os.MkdirAll(filepath.Join(dir, "catalogs"), 0700))
		ok(t, os.Mkdir(filepath.Join(dir, "objects"), 0700))
		ok(t, os.WriteFile(filepath.Join(dir, "catalogs", checkpoint), catalog, 0600))
		for ref, data := range objects {
			if ref == pack {
				if packBytes == nil {
					continue
				}
				data = packBytes
			}
			ok(t, os.WriteFile(filepath.Join(dir, "objects", ref.ID), data, 0600))
		}
		return LossView{Holder: Hash([]byte(label)), Directory: dir}
	}
	wrongLocal := makeView("wrong-local", otherCatalog, correct)
	damagedLocal := makeView("damaged-local", raw, corrupt)
	partial := makeView("partial-local", raw, nil)
	full := makeView("full-local", raw, correct)

	openOutput := func(t *testing.T) (string, *os.Root) {
		t.Helper()
		dir := filepath.Join(temp(t), "output")
		ok(t, os.Mkdir(dir, 0700))
		root, err := os.OpenRoot(dir)
		ok(t, err)
		t.Cleanup(func() { ok(t, root.Close()) })
		return dir, root
	}
	assertEmpty := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		ok(t, err)
		if len(entries) != 0 {
			t.Fatal("failed recovery left output or staging")
		}
	}
	assertRestored := func(t *testing.T, dest string, receipt RecoveryReceipt) {
		t.Helper()
		if receipt.Generation != checkpoint || receipt.Epoch != policy.Epoch || receipt.Sequence != 1 || !receipt.CheckpointMatch ||
			receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(payload)) {
			t.Fatal("recovery receipt does not bind the exact restored file and checkpoint")
		}
		path := filepath.Join(dest, selectedName)
		got, err := os.ReadFile(path)
		ok(t, err)
		info, err := os.Stat(path)
		ok(t, err)
		if !bytes.Equal(got, payload) || info.Mode().Perm() != 0640 {
			t.Fatal("selected output bytes or mode changed")
		}
		if _, err := os.Lstat(filepath.Join(dest, excludedName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("recovery widened the selected version")
		}
	}

	exactCatalog := func(t *testing.T, callCtx context.Context, id string, tr Trust) {
		t.Helper()
		ok(t, callCtx.Err())
		if id != checkpoint || tr.Domain != policy.Domain || tr.Repository != policy.Repository || tr.Epoch != policy.Epoch ||
			!bytes.Equal(tr.Writer, policy.Writer) || !bytes.Equal(tr.Maintenance, policy.Maintenance) {
			t.Fatal("reader requested a different checkpoint or trust")
		}
	}
	remote := func(t *testing.T, label string, catalog []byte, observe func(string), readPack func() ([]byte, error)) ExternalLossReader {
		t.Helper()
		catalogChecked := false
		return ExternalLossReader{
			Target: Hash([]byte(label)),
			Catalog: func(callCtx context.Context, id string, tr Trust) ([]byte, error) {
				exactCatalog(t, callCtx, id, tr)
				observe(label + "-catalog")
				catalogChecked = bytes.Equal(catalog, raw)
				return bytes.Clone(catalog), nil
			},
			ReadBlob: func(callCtx context.Context, ref Object) ([]byte, error) {
				ok(t, callCtx.Err())
				if !catalogChecked {
					t.Fatal("payload request preceded exact remote catalog admission")
				}
				if ref != pack {
					t.Fatal("remote read was unnecessary or outside the selected version")
				}
				observe(label + "-pack")
				return readPack()
			},
		}
	}
	healthy := func() ([]byte, error) { return bytes.Clone(correct), nil }
	t.Run("local-complete", func(t *testing.T) {
		dir, parent := openOutput(t)
		unused := func(string) { t.Fatal("complete local views must never contact an external reader") }
		readers := []ExternalLossReader{remote(t, "unused", raw, unused, healthy)}
		local := []LossView{wrongLocal, damagedLocal, full}
		receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, selection, local, readers, parent, "restored", nil)
		ok(t, err)
		assertRestored(t, filepath.Join(dir, "restored"), receipt)
	})

	t.Run("whole-generation", func(t *testing.T) {
		dir, parent := openOutput(t)
		var calls []string
		readers := []ExternalLossReader{remote(t, "supplement", raw, func(event string) { calls = append(calls, event) }, healthy)}
		receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, RecoverySelection{}, []LossView{partial}, readers, parent, "restored", nil)
		ok(t, err)
		if receipt.Generation != checkpoint || !receipt.CheckpointMatch || receipt.Restored.Files != 2 || !slices.Equal(calls, []string{"supplement-catalog", "supplement-pack"}) {
			t.Fatal("complete recovery did not use the exact catalog and one missing pack")
		}
		for name, want := range map[string][]byte{selectedName: payload, excludedName: []byte("independent excluded data")} {
			got, err := os.ReadFile(filepath.Join(dir, "restored", name))
			ok(t, err)
			if !bytes.Equal(got, want) {
				t.Fatal("complementary recovery changed a file")
			}
		}
	})
	t.Run("ordered-fallback", func(t *testing.T) {
		dir, parent := openOutput(t)
		var contacts, packs []string
		observe := func(event string) { contacts = append(contacts, event) }
		withPack := func(label string, result func() ([]byte, error)) func() ([]byte, error) {
			return func() ([]byte, error) {
				packs = append(packs, label)
				return result()
			}
		}
		never := func() ([]byte, error) {
			t.Fatal("a mismatched remote catalog authorized a payload read")
			return nil, ErrInvalid
		}
		readers := []ExternalLossReader{
			remote(t, "wrong", otherCatalog, observe, never),
			remote(t, "missing", raw, observe, withPack("missing", func() ([]byte, error) { return nil, os.ErrNotExist })),
			remote(t, "damaged", raw, observe, withPack("damaged", func() ([]byte, error) { return bytes.Clone(corrupt), nil })),
			remote(t, "healthy", raw, observe, withPack("healthy", healthy)),
		}
		local := []LossView{wrongLocal, partial, damagedLocal}
		var progress []int
		receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, selection, local, readers, parent, "restored", func(checked, total int) error {
			if total != 1 {
				t.Fatalf("progress total = %d, want the single selected data block", total)
			}
			if checked == 0 && len(packs) != 0 {
				t.Fatal("selected payload fetched before output admission")
			}
			if _, err := parent.Lstat("restored"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("final output visible before recovery finished")
			}
			progress = append(progress, checked)
			return nil
		})
		ok(t, err)
		if !slices.Equal(packs, []string{"missing", "damaged", "healthy"}) ||
			slices.Index(contacts, "wrong-catalog") != 0 ||
			slices.Index(contacts, "wrong-catalog") >= slices.Index(contacts, "missing-pack") ||
			!slices.Equal(progress, []int{0, 1}) {
			t.Fatalf("wrong fallback or progress: contacts=%v payloads=%v progress=%v", contacts, packs, progress)
		}
		assertRestored(t, filepath.Join(dir, "restored"), receipt)
	})

	t.Run("mismatched-checkpoints", func(t *testing.T) {
		dir, parent := openOutput(t)
		var contacts []string
		readers := []ExternalLossReader{remote(t, "wrong", otherCatalog, func(event string) {
			contacts = append(contacts, event)
		}, healthy)}
		receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, selection, []LossView{wrongLocal}, readers, parent, "restored", nil)
		if err == nil || receipt != (RecoveryReceipt{}) || !slices.Contains(contacts, "wrong-catalog") {
			t.Fatal("recovery accepted bytes from a mismatched checkpoint or skipped remote admission")
		}
		assertEmpty(t, dir)
	})

	t.Run("cancelled-during-pack", func(t *testing.T) {
		dir, parent := openOutput(t)
		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var packs int
		ignore := func(string) {}
		readers := []ExternalLossReader{
			remote(t, "interrupted", raw, ignore, func() ([]byte, error) {
				packs++
				cancel()
				return nil, os.ErrNotExist
			}),
			remote(t, "fallback", raw, func(string) {
				if cancelCtx.Err() != nil {
					t.Fatal("cancelled recovery contacted the next reader")
				}
			}, func() ([]byte, error) {
				t.Fatal("cancelled recovery tried the next reader")
				return nil, context.Canceled
			}),
		}
		receipt, err := RecoverFromViewsAtProgress(cancelCtx, checkpoint, raw, policy, owner, selection, []LossView{partial}, readers, parent, "restored", nil)
		if !errors.Is(err, context.Canceled) || receipt != (RecoveryReceipt{}) || packs != 1 {
			t.Fatalf("cancelled read did not stop recovery: reads=%d err=%v", packs, err)
		}
		assertEmpty(t, dir)
	})

	t.Run("output-admission-refused", func(t *testing.T) {
		dir, parent := openOutput(t)
		deny := errors.New("output admission refused")
		packs := 0
		readers := []ExternalLossReader{remote(t, "unused-payload", raw, func(string) {}, func() ([]byte, error) {
			packs++
			return healthy()
		})}
		receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, selection, []LossView{partial}, readers, parent, "restored", func(checked, total int) error {
			if checked != 0 || total != 1 {
				t.Fatal("first progress did not describe the unstarted selection")
			}
			assertEmpty(t, dir)
			return deny
		})
		if !errors.Is(err, deny) || receipt != (RecoveryReceipt{}) || packs != 0 {
			t.Fatalf("recovery ignored a refusal before writing: reads=%d err=%v", packs, err)
		}
		assertEmpty(t, dir)
	})

	t.Run("declared-scope-bounds", func(t *testing.T) {
		dir, parent := openOutput(t)
		tooMany := make([]ExternalLossReader, 16)
		for i := range tooMany {
			unused := func(string) { t.Fatal("invalid combined view scope caused a remote request") }
			tooMany[i] = remote(t, string(rune('a'+i)), raw, unused, healthy)
		}
		for _, readers := range [][]ExternalLossReader{nil, tooMany} {
			receipt, err := RecoverFromViewsAtProgress(ctx, checkpoint, raw, policy, owner, selection, []LossView{full}, readers, parent, "restored", nil)
			if err == nil || receipt != (RecoveryReceipt{}) {
				t.Fatal("recovery accepted a scope without a remote reader or more than 16 total views")
			}
		}
		assertEmpty(t, dir)
	})
	if !t.Failed() {
		t.Log("DECLARED_RECOVERY_PASS")
	}
}
