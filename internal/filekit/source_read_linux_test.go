package filekit

import (
	"os"
	"testing"
)

func TestSourceReadObserverCountsOnlyThisBackup(t *testing.T) {
	_, store, path, data := fixture(t, 256<<10)
	var read int64
	ctx := WithSourceReadObserver(t.Context(), func(n int64) {
		if n <= read || n > int64(len(data)) {
			t.Fatalf("invalid read count %d after %d", n, read)
		}
		read = n
	})
	opt := BackupOptions{Names: []string{"entry"}}
	for range 2 {
		read = 0
		stats, err := store.Backup(ctx, path, opt)
		if err != nil || read != int64(len(data)) || stats.SourceBytes != read {
			t.Fatalf("read %d, counted %d, error %v", read, stats.SourceBytes, err)
		}
	}
	read = 0
	mustBackup(t, store, path, opt)
	if read != 0 {
		t.Fatal("observer escaped the supplied context")
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	stats, err := store.Backup(ctx, path, opt)
	if err != nil || read != 0 || stats.SourceBytes != 0 {
		t.Fatalf("empty file read %d, counted %d, error %v", read, stats.SourceBytes, err)
	}
}
