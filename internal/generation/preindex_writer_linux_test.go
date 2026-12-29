package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
)

// The historical program has no access to the current source store. Its
// stdin carries only synthetic test keys. Never include the request in logs.
func runPreIndex(t *testing.T, dir, tool, wantDigest, action string, request any) []byte {
	t.Helper()
	info, err := os.Lstat(tool)
	ok(t, err)
	if !info.Mode().IsRegular() || info.Mode()&0111 == 0 || info.Size() <= 0 || info.Size() > 64<<20 || !validID(wantDigest) {
		t.Fatal("invalid pre-index test binary")
	}
	binary, err := os.ReadFile(tool)
	ok(t, err)
	if Hash(binary) != wantDigest {
		t.Fatal("pre-index test binary changed")
	}
	in, err := json.Marshal(request)
	ok(t, err)
	defer clear(in)
	bounded, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, tool, action)
	cmd.Dir = dir
	cmd.Env = []string{"OUTPOST_PREINDEX_TEST=1"}
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 || len(out) > 1024 {
		t.Fatalf("pre-index %s failed: %v", action, err)
	}
	return out
}

func TestPreIndexWriterMigrationAndRollback(t *testing.T) {
	root := os.Getenv("OUTPOST_PREINDEX_ROOT")
	if root == "" {
		if os.Getenv("OUTPOST_PREINDEX_FIRST_SHA256") != "" || os.Getenv("OUTPOST_PREINDEX_LAST_SHA256") != "" {
			t.Fatal("pre-index root missing")
		}
		t.Skip("requires both historical writers from the native distribution job")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("absolute pre-index root required")
	}
	for _, rev := range []string{"first", "last"} {
		t.Run(rev, func(t *testing.T) {
			tool := filepath.Join(root, rev)
			digest := os.Getenv("OUTPOST_PREINDEX_" + strings.ToUpper(rev) + "_SHA256")
			for _, point := range []string{"migration-before-switch", "state-durable"} {
				t.Run(point, func(t *testing.T) {
					exerciseHistoricalIndex(t, tool, digest, point)
				})
			}
		})
	}
}

func exerciseHistoricalIndex(t *testing.T, tool, digest, point string) {
	t.Helper()
	base := filepath.Join(temp(t), "legacy")
	ok(t, os.Mkdir(base, 0700))
	owner, err := filekit.NewOwner()
	ok(t, err)
	tr, writer, _ := trust(t)
	tr.Domain = owner.Domain
	raw := runPreIndex(t, base, tool, digest, "write", map[string]any{"owner": owner, "trust": tr, "writer": writer})
	owner.SigningKey = nil
	clear(writer)
	var history struct {
		IDs      []string `json:"ids"`
		Versions []string `json:"versions"`
	}
	ok(t, json.Unmarshal(raw, &history))
	for _, pair := range [][]string{history.IDs, history.Versions} {
		if len(pair) != 2 || !validID(pair[0]) || !validID(pair[1]) || pair[0] == pair[1] {
			t.Fatal("incomplete pre-index history")
		}
	}
	entries, err := os.ReadDir(base)
	ok(t, err)
	if len(entries) != 1 || !entries[0].IsDir() || entries[0].Name() != "replica" {
		t.Fatal("source retained by historical writer")
	}
	dir := filepath.Join(base, "replica")
	index := func(name string) []byte {
		t.Helper()
		state, err := os.ReadFile(filepath.Join(dir, name))
		ok(t, err)
		return state
	}
	before := index("state.json")
	if opened, err := Open(dir, tr, false); opened != nil || !errors.Is(err, ErrMigrationRequired) {
		t.Fatal("legacy replica did not require explicit migration")
	}
	killIndexMigration(t, dir, tr, point)
	after := index("state.json")
	if !bytes.Equal(before, index("state.v1.json")) || bytes.Equal(before, after) != (point == "migration-before-switch") {
		t.Fatal("wrong durable state at the migration boundary")
	}
	ok(t, MigrateLocal(ctx, dir, tr, nil))
	migrated, err := Open(dir, tr, false)
	ok(t, err)
	defer migrated.Close()
	status, err := migrated.Status(ctx)
	ok(t, err)
	pin := Hash([]byte("retained restore"))
	if len(status.Complete) != 2 || status.LatestComplete != history.IDs[1] || status.Pins[pin] != (Pin{Generation: history.IDs[0], Kind: "restore"}) {
		t.Fatal("retained history or restore pin changed")
	}
	for i, id := range history.IDs {
		ok(t, migrated.VerifyComplete(ctx, id))
		kit := filepath.Join(base, "current-"+id)
		ok(t, migrated.ExportKit(ctx, id, history.Versions[i], kit))
		want := bytes.Repeat([]byte("retained"), 2048)
		if i == 1 {
			copy(want[8192:], []byte("modified"))
		}
		restoreKit(t, kit, history.Versions[i], owner, want)
	}
	ok(t, migrated.Close())
	ok(t, RollbackLocal(ctx, dir, tr, nil))
	if !bytes.Equal(before, index("state.json")) {
		t.Fatal("rollback changed original state")
	}
	back := runPreIndex(t, base, tool, digest, "read", map[string]any{"owner": owner, "trust": tr, "ids": history.IDs, "versions": history.Versions})
	if string(back) != "PREINDEX_RESTORED 2\n" || !bytes.Equal(before, index("state.json")) {
		t.Fatal("historical reader did not restore both versions from the unchanged index")
	}
}
