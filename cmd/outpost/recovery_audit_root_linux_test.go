package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestRecoveryAuditRootRejectsOverlapBeforeWrites(t *testing.T) {
	base := teststore.Root(t)
	audit := filepath.Join(base, "audit")
	child := filepath.Join(audit, "child")
	store := filepath.Join(base, "store")
	output := filepath.Join(base, "output")
	for _, path := range []string{audit, child, store, output} {
		containerMust(t, os.Mkdir(path, 0700))
	}
	file := filepath.Join(child, "file")
	containerMust(t, os.WriteFile(file, []byte("prior"), 0600))
	link := filepath.Join(base, "link")
	containerMust(t, os.Symlink(audit, link))
	alias := filepath.Join(base, "alias")
	containerMust(t, os.Link(file, alias))
	missing := filepath.Join(base, "missing")
	for _, tc := range []struct{ name, dir, source, dest string }{
		{"same source", audit, audit, output},
		{"inside source", audit, base, output},
		{"contains source", audit, child, output},
		{"same output", audit, store, audit},
		{"inside output", audit, store, base},
		{"contains output", audit, store, child},
		{"existing file", audit, store, file},
		{"new file", audit, store, filepath.Join(audit, "new")},
		{"external nested output", audit, "", filepath.Join(child, "new")},
		{"symlink root", link, store, output},
		{"symlink source", audit, link, output},
		{"symlink destination", audit, store, link},
		{"symlink parent", audit, store, filepath.Join(link, "new")},
		{"linked file", audit, store, alias},
		{"missing root", missing, store, output},
		{"missing source", audit, missing, output},
		{"missing output", audit, store, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := openRecoveryAudit(t.Context(), tc.dir, tc.source, tc.dest)
			if s != nil {
				s.Close()
				t.Fatal("returned a writable store")
			}
			if err == nil {
				t.Fatal("accepted unsafe audit location")
			}
		})
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected missing path state: %v", err)
	}
	entries, err := os.ReadDir(audit)
	if err != nil || len(entries) != 1 || entries[0].Name() != "child" {
		t.Fatalf("unexpected audit entries: %v (%v)", entries, err)
	}
}

func TestRecoveryAuditRootAllowsSiblingAndPinsHandle(t *testing.T) {
	base := teststore.Root(t)
	store := filepath.Join(base, "store")
	output := filepath.Join(base, "output")
	file := filepath.Join(base, "file")
	for _, path := range []string{store, output} {
		containerMust(t, os.Mkdir(path, 0700))
	}
	containerMust(t, os.WriteFile(file, []byte("prior"), 0600))
	for _, tc := range []struct{ name, source, dest string }{
		{"directory", store, output},
		{"file", store, file},
		{"new", store, filepath.Join(base, "new")},
		{"external", "", output},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := filepath.Join(base, "audit-"+tc.name)
			containerMust(t, os.Mkdir(audit, 0700))
			s, err := openRecoveryAudit(t.Context(), audit, tc.source, tc.dest)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			held := audit + "-held"
			containerMust(t, os.Rename(audit, held))
			containerMust(t, os.Mkdir(audit, 0700))
			containerMust(t, s.WithLock(t.Context(), func() error {
				return s.Write("event.json", []byte("{}"))
			}))
			if b, err := os.ReadFile(filepath.Join(held, "event.json")); err != nil || string(b) != "{}" {
				t.Fatalf("missing record at held root: %v", err)
			}
			if entries, err := os.ReadDir(audit); err != nil || len(entries) != 0 {
				t.Fatalf("replacement received writes: %v (%v)", entries, err)
			}
		})
	}
}

func TestRecoveryAuditRootRequiresPrivateDirectory(t *testing.T) {
	base := teststore.Root(t)
	audit := filepath.Join(base, "audit")
	containerMust(t, os.Mkdir(audit, 0700))
	output := filepath.Join(base, "output")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openRecoveryAudit(ctx, audit, "", output); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled open: %v", err)
	}
	containerMust(t, os.Chmod(audit, 0755))
	if _, err := openRecoveryAudit(t.Context(), audit, "", output); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("public audit directory: %v", err)
	}
}
