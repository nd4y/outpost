package filekit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreCancellationBeforePublication(t *testing.T) {
	base, store, source, data := fixture(t, 4096)
	version := mustBackup(t, store, source, BackupOptions{Names: []string{"folder/file.bin"}}).Version
	kitDir := filepath.Join(base, "kit")
	if err := store.Export(t.Context(), version, kitDir); err != nil {
		t.Fatal(err)
	}
	reader := store.Owner
	reader.SigningKey = nil
	kit, err := OpenStore(kitDir, reader, false)
	if err != nil {
		t.Fatal(err)
	}
	defer kit.Close()

	for _, tc := range []struct {
		name     string
		store    *Store
		detached bool
	}{
		{"detached", kit, true},
		{"version", store, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(base, tc.name)
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(parent, "Восстановленные файлы")
			restore := tc.store.RestoreVersion
			if tc.detached {
				restore = tc.store.Restore
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			verified := false
			tc.store.Fault = func(point string) error {
				if point == "restore-verified" {
					verified = true
					cancel()
				}
				// The restore must observe cancellation itself before publishing.
				return nil
			}
			_, err := restore(ctx, version, dest)
			tc.store.Fault = nil
			if !verified || !errors.Is(err, context.Canceled) {
				t.Fatal("expected cancellation after verification and before publication", err)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 0 {
				t.Fatal("canceled restore left output or staging files", err)
			}
			mustRestore(t, tc.store, version, dest, data, tc.detached)
		})
	}
}
