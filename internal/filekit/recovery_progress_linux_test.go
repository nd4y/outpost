package filekit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRecoveryBlockProgressIndependentSelection(t *testing.T) {
	base, s, source, body := fixture(t, 64)
	ctx := context.Background()
	first := mustBackup(t, s, source, BackupOptions{Names: []string{"chosen/data", "chosen/alias", "outside"}})
	_, d, err := s.LoadVersion(first.Version)
	entryOK(t, err)
	// A repeated block in a signed descriptor is written three times even
	// though the ciphertext pack only needs to be fetched once.
	d.Blocks = append(d.Blocks, d.Blocks[0], d.Blocks[0])
	want := bytes.Repeat(body, 3)
	d.Size, d.SHA256 = int64(len(want)), digest(want)
	envelope, err := s.sealDescriptor(d)
	entryOK(t, err)
	entryOK(t, s.writeEnvelope("versions/"+envelope.Version+".json", envelope))
	second := mustBackup(t, s, source, BackupOptions{Names: []string{"chosen/other"}})
	excluded := mustBackup(t, s, source, BackupOptions{Names: []string{"other/data"}})
	entryOK(t, os.WriteFile(source, nil, 0600))
	empty := mustBackup(t, s, source, BackupOptions{Names: []string{"empty/data"}})
	kits, objects := recoveryMaterial(t, s, []string{envelope.Version, second.Version, excluded.Version, empty.Version})
	owner, cache := s.Owner, s.root.Name()
	owner.SigningKey = nil
	entryOK(t, s.Close())
	entryOK(t, os.RemoveAll(cache))
	entryOK(t, os.Remove(source))
	parent, err := os.OpenRoot(base)
	entryOK(t, err)
	defer parent.Close()
	var calls [][2]int
	progress := func(checked, total int) error {
		calls = append(calls, [2]int{checked, total})
		return nil
	}
	stopped := errors.New("stop after first block")
	_, err = RecoverSetAtProgress(ctx, owner, kits, recoveryRead(objects), "chosen", parent, "result", func(checked, total int) error {
		if checked == 1 {
			return stopped
		}
		return progress(checked, total)
	})
	if !errors.Is(err, stopped) || !slices.Equal(calls, [][2]int{{0, 4}}) {
		t.Fatal("continued after callback error", calls, err)
	}
	entries, err := os.ReadDir(base)
	entryOK(t, err)
	if len(entries) != 0 {
		t.Fatal("interrupted restore left staging or published output")
	}
	calls = nil
	summary, err := RecoverSetAtProgress(ctx, owner, kits, recoveryRead(objects), "chosen", parent, "result", progress)
	entryOK(t, err)
	if !slices.Equal(calls, [][2]int{{0, 4}, {1, 4}, {2, 4}, {3, 4}, {4, 4}}) {
		t.Fatal("wrong selected block counts", calls)
	}
	if summary.Files != 2 || summary.Aliases != 1 || summary.ImplicitDirectories != 1 {
		t.Fatal("wrong selection", summary)
	}
	got, err := parent.ReadFile("result/chosen/data")
	entryOK(t, err)
	if !bytes.Equal(got, want) {
		t.Fatal("repeated block missing from output")
	}
	if _, err := parent.Lstat("result/outside"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unselected alias restored", err)
	}
	calls = nil
	_, err = RecoverSetAtProgress(ctx, owner, kits, recoveryRead(objects), "empty", parent, "zero", progress)
	entryOK(t, err)
	if !slices.Equal(calls, [][2]int{{0, 0}}) {
		t.Fatal("empty file reported payload", calls)
	}
}

func TestRecoveryBlockProgressRequiresValidSelectionAndFullWrite(t *testing.T) {
	base, s, source, _ := fixture(t, 32)
	ctx := context.Background()
	v := mustBackup(t, s, source, BackupOptions{Names: []string{"data"}})
	collision := mustBackup(t, s, source, BackupOptions{Names: []string{"data"}})
	_, d, err := s.LoadVersion(v.Version)
	entryOK(t, err)
	kits, objects := recoveryMaterial(t, s, []string{v.Version, collision.Version})
	dir := filepath.Join(base, "destination")
	entryOK(t, os.Mkdir(dir, 0700))
	parent, err := os.OpenRoot(dir)
	entryOK(t, err)
	defer parent.Close()
	var calls [][2]int
	progress := func(checked, total int) error {
		calls = append(calls, [2]int{checked, total})
		return nil
	}
	_, err = RecoverSetAtProgress(ctx, s.Owner, kits, recoveryRead(objects), "", parent, "invalid", progress)
	if !errors.Is(err, ErrInvalid) || len(calls) != 0 {
		t.Fatal("invalid selection reported progress", calls, err)
	}
	objects[d.Blocks[0].Object.ID][0] ^= 1
	_, err = RecoverSetAtProgress(ctx, s.Owner, kits[:1], recoveryRead(objects), "", parent, "corrupt", progress)
	if err == nil || !slices.Equal(calls, [][2]int{{0, 1}}) {
		t.Fatal("corrupt payload counted", calls, err)
	}
	entries, err := os.ReadDir(dir)
	entryOK(t, err)
	if len(entries) != 0 {
		t.Fatal("failed restore left output")
	}
	err = s.readToProgress(ctx, d, shortRecoveryWriter{}, func() error {
		t.Fatal("short write counted")
		return nil
	})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short write accepted", err)
	}
}

type shortRecoveryWriter struct{}

func (shortRecoveryWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
