package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLISigningKeygenIndependentRolesAndNoOverwrite(t *testing.T) {
	root := teststore.Root(t)
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	checkMode := func(path string, mode os.FileMode) {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != mode || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			t.Fatal("unexpected key material type, permissions or owner")
		}
	}
	var previous []byte
	for _, role := range []string{"owner", "planner"} {
		dir := filepath.Join(root, role)
		args := []string{"signing-keygen", "--role", role, "--output", dir}
		if role == "planner" {
			args = []string{"signing-keygen", "--role=" + role, "--output=" + dir}
		}
		result, err := run(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		checkMode(dir, os.ModeDir|0700)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
			t.Fatal("expected exactly two key files")
		}
		original := make(map[string][]byte)
		readKey := func(name string, size int) []byte {
			t.Helper()
			path := filepath.Join(dir, name+".json")
			checkMode(path, 0600)
			raw, err := os.ReadFile(path)
			var fields map[string]string
			if err != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 {
				t.Fatal("invalid signing key document")
			}
			original[path] = raw
			key, err := base64.StdEncoding.DecodeString(fields[name+"Key"])
			if err != nil || len(key) != size {
				t.Fatal("invalid signing key encoding or size")
			}
			return key
		}
		private := readKey("private", ed25519.PrivateKeySize)
		public := readKey("public", ed25519.PublicKeySize)
		derived := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
		if !bytes.Equal(derived, private) || !bytes.Equal(derived.Public().(ed25519.PublicKey), public) || bytes.Equal(previous, public) {
			t.Fatal("expected matching Ed25519 keys and independent roles")
		}
		previous = public
		report, ok := result.(map[string]string)
		if !ok || len(report) != 2 || report["role"] != role || report["publicKeySHA256"] != storage.Hash(public) {
			t.Fatal("expected only the role and public key fingerprint")
		}
		if _, err := run(t.Context(), args); !errors.Is(err, os.ErrExist) {
			t.Fatal("existing key directory was not refused")
		}
		for path, want := range original {
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
				t.Fatal("existing signing key changed")
			}
		}
	}
}

func TestCLISigningKeygenRejectsAmbiguousArgumentsAndUnsafeParents(t *testing.T) {
	root := teststore.Root(t)
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	dir := filepath.Join(root, "new")
	for i, args := range [][]string{
		{"--output", dir},
		{"--role", "worker", "--output", dir},
		{"--role", "owner"},
		{"-role", "owner", "--output", dir},
		{"--role", "owner", "--role", "planner", "--output", dir},
		{"--role", "owner", "--output", dir, "--output", dir},
		{"--role", "owner", "--output", dir, "--"},
		{"--role", "owner", "--output", "new"},
	} {
		if _, err := run(t.Context(), append([]string{"signing-keygen"}, args...)); !errors.Is(err, errUsage) {
			t.Fatalf("invalid signing-keygen arguments %d did not return usage", i)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("invalid arguments left output")
	}
	create := func(path string) error {
		_, err := run(t.Context(), []string{"signing-keygen", "--role", "owner", "--output", path})
		return err
	}
	parent := filepath.Join(root, "parent")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(create(filepath.Join(parent, "new")), os.ErrPermission) {
		t.Fatal("insecure parent was not refused")
	}
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	if create(filepath.Join(link, "new")) == nil || !errors.Is(create(link), os.ErrExist) {
		t.Fatal("symlink in parent or output was not refused")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("unsafe output left key material")
	}
}
