package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestKitRejectsRepeatedVersion(t *testing.T) {
	root := teststore.Root(t)
	writer, reader := filepath.Join(root, "owner.json"), filepath.Join(root, "recovery.json")
	store, kit := filepath.Join(root, "store"), filepath.Join(root, "kit")
	source, dest := filepath.Join(root, "source"), filepath.Join(root, "restored")
	want := []byte("selected version")
	if err := os.WriteFile(source, want, 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(args ...string) any {
		t.Helper()
		result, err := run(t.Context(), args)
		if err != nil {
			t.Fatal(args[0], err)
		}
		return result
	}
	invoke("keygen", "--owner", writer)
	invoke("recovery-key", "--owner", writer, "--dest", reader)
	saved := invoke("backup", "--owner", writer, "--store", store, "--source", source, "--name", "sample.txt").(filekit.Stats)
	id := saved.Version
	invoke("export", "--owner", writer, "--store", store, "--version="+id, "--dest", kit)

	// Each last value could restore the real kit if parsing silently replaced the first.
	restore := []string{"restore", "--owner", reader, "--store", kit, "--dest", dest}
	for i, flags := range [][]string{
		{"--version", strings.Repeat("1", 64), "--version=" + id},
		{"-version=" + id, "--version", id},
		{"--version=", "-version", id},
	} {
		var out bytes.Buffer
		err := execute(t.Context(), append(restore, flags...), &out)
		if !errors.Is(err, filekit.ErrInvalid) || out.Len() != 0 {
			t.Fatalf("case %d: ambiguous version produced an unexpected result: %v", i, err)
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("case %d: ambiguous version published a destination: %v", i, err)
		}
	}
	invoke(append(restore, "--version", id)...)
	if got, err := os.ReadFile(filepath.Join(dest, "sample.txt")); err != nil || !bytes.Equal(got, want) {
		t.Fatal("single version did not restore the expected file", err)
	}
}
