package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLIExternalRecoveryConsoleRestoresBothGenerations(t *testing.T) {
	binary, scripts := os.Getenv("OUTPOST_EXTERNAL_RECOVERY_CLI"), os.Getenv("OUTPOST_EXTERNAL_CONSOLE_SCRIPTS")
	if binary == "" || scripts == "" {
		t.Skip("set OUTPOST_EXTERNAL_RECOVERY_CLI and OUTPOST_EXTERNAL_CONSOLE_SCRIPTS for the private external console")
	}
	flow := filepath.Join(scripts, "external_recovery_flow.py")
	for _, path := range []string{binary, scripts, flow, filepath.Join(scripts, "recovery_child.py")} {
		resolved, err := filepath.EvalSymlinks(path)
		containerMust(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("expected absolute resolved console fixture paths")
		}
	}
	checkExternalRecoveryFixture(t, flow)
}

type externalConsoleFixture struct {
	mu    sync.Mutex
	gets  []string
	cases []externalConsoleCase
	pause *consoleReadPause
}

type externalConsoleCase struct {
	listing generation.RecoveryList
	version string
	mtime   time.Time
	list    map[string]int
	restore map[string]int
	stopKey string
	first   string
	next    string
}

type externalConsoleReader struct {
	root, flow, binary, bootstrap, key, trust string
}

// Construct both sets of physical GETs from the original authenticated
// descriptors and the fixture's published part maps, before removing access
// to the source. Listing must never fetch payload, even for the chosen file.
func (f *externalConsoleFixture) expect(t *testing.T, source *filekit.Store, server *teststore.Server, catalog generation.Catalog, id, version string, mtime time.Time) {
	t.Helper()
	c := externalConsoleCase{
		listing: generation.RecoveryList{Format: generation.RecoveryListFormat, Generation: id, Epoch: catalog.Epoch,
			Sequence: catalog.Sequence, SnapshotUnix: catalog.SnapshotUnix, ParentCheckpoint: catalog.Parent},
		version: version, mtime: mtime,
		list: map[string]int{"complete-" + id: 1}, restore: map[string]int{"complete-" + id: 1},
	}
	add := func(keys map[string]int, object string) string {
		t.Helper()
		key := "blob-" + object
		raw, err := os.ReadFile(server.Path(key))
		containerMust(t, err)
		var blob storage.Blob
		containerMust(t, json.Unmarshal(raw, &blob))
		if blob.Object.ID != object || len(blob.Parts) == 0 {
			t.Fatal("invalid fixture part map")
		}
		keys[key]++
		for _, part := range blob.Parts {
			keys["part-"+part.ID]++
		}
		return "part-" + blob.Parts[len(blob.Parts)-1].ID
	}
	add(c.list, id)
	add(c.restore, id)
	for _, kit := range catalog.Kits {
		envelope, d, err := source.LoadVersion(kit.Version)
		containerMust(t, err)
		c.listing.Entries = append(c.listing.Entries, filekit.RecoveryEntry{
			File: d.File, Version: kit.Version, Kind: "file", Size: d.Size, Names: d.Names,
		})
		add(c.list, kit.Root.ID)
		for _, part := range envelope.Parts {
			add(c.list, part.ID)
		}
		if kit.Version == version {
			second := ""
			if len(f.cases) == 1 {
				second = consoleSecondObject(t, d)
				c.next = "blob-" + second
			}
			add(c.restore, kit.Root.ID)
			for _, object := range kit.Objects {
				last := add(c.restore, object.ID)
				if second != "" && object.ID == d.Blocks[0].Object.ID {
					c.first = last
				}
				if object.ID == second {
					c.stopKey = last
				}
			}
		}
	}
	if len(c.listing.Entries) != 2 || len(c.restore) <= 3 {
		t.Fatal("expected a selected version and an unrelated file")
	}
	if len(f.cases) == 1 {
		for _, key := range []string{c.first, c.next, c.stopKey} {
			if key == "" || c.restore[key] != 1 || c.list[key] != 0 {
				t.Fatal("expected independent payload GETs for pause and interruption")
			}
		}
	}
	f.cases = append(f.cases, c)
}

func (f *externalConsoleFixture) record(ctx context.Context, key string) bool {
	f.mu.Lock()
	f.gets = append(f.gets, key)
	pause := f.pause
	f.mu.Unlock()
	return pause.hold(ctx, key)
}

func (f *externalConsoleFixture) checkReads(t *testing.T, c externalConsoleCase, requests int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	marker := "complete-" + c.listing.Generation
	if len(f.gets) != requests || len(f.gets) == 0 || f.gets[0] != marker {
		t.Fatal("missing or unexpected cloud request")
	}
	// The second CLI operation starts by fetching the same immutable marker.
	start := slices.Index(f.gets[1:], marker) + 1
	count := func(keys []string) map[string]int {
		frequencies := make(map[string]int)
		for _, key := range keys {
			frequencies[key]++
		}
		return frequencies
	}
	if start == 0 || !maps.Equal(count(f.gets[:start]), c.list) {
		t.Fatal("external console did not restrict listing to metadata")
	}
	if c.stopKey != "" {
		next := start + 1 + slices.Index(f.gets[start+1:], marker)
		if next == start || f.gets[next-1] != c.stopKey || !maps.Equal(count(f.gets[start:next]), c.restore) {
			t.Fatal("interrupted external read did not stop at the last part of the selected version")
		}
		start = next
	}
	if !maps.Equal(count(f.gets[start:]), c.restore) {
		t.Fatal("external console did not restrict GETs to metadata then the exact selected version")
	}
	f.gets = nil
}

func (f *externalConsoleFixture) restore(t *testing.T, ctx context.Context, server *teststore.Server, index int, reader externalConsoleReader) string {
	t.Helper()
	c := f.cases[index]
	dir, err := os.MkdirTemp(reader.root, "console-")
	containerMust(t, err)
	web, state := filepath.Join(dir, "web"), filepath.Join(dir, "state")
	containerMust(t, os.Mkdir(web, 0700))
	containerMust(t, os.Mkdir(state, 0700))
	output := filepath.Join(dir, "selected")
	cmd := exec.CommandContext(ctx, "python3", "-B", reader.flow, "--outpost", reader.binary,
		"--bootstrap", reader.bootstrap, "--key", reader.key, "--trust", reader.trust,
		"--output", output, "--directory", web, "--state", state,
		"--generation", c.listing.Generation, "--version", c.version)
	var pause *consoleReadPause
	if c.stopKey != "" {
		pause = newConsoleReadPause(t)
		pause.target, pause.first, pause.next = c.stopKey, c.first, c.next
		cmd.ExtraFiles = []*os.File{pause.reader, pause.send}
		cmd.Args = append(cmd.Args, "--interrupt")
	}
	f.mu.Lock()
	f.pause = pause
	f.mu.Unlock()
	cmd.Dir = web
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir,
		"PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1", "PYTHONUTF8=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	before := server.Snapshot()
	out, err := cmd.Output()
	if err != nil || string(out) != "EXTERNAL_CONSOLE_PASS\n" || stderr.Len() != 0 {
		var line int
		if n, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "EXTERNAL_CONSOLE_FAILURE "); ok {
			line, _ = strconv.Atoi(n)
		}
		t.Fatalf("private external console generation %d failed (%v, flow line %d, stdout %d bytes, stderr %d bytes)", index+1, err, line, len(out), stderr.Len())
	}
	if pause != nil {
		pause.check(t)
	}
	after := server.Snapshot()
	if !maps.Equal(before.Writes, after.Writes) {
		t.Fatal("external console modified the store")
	}
	f.checkReads(t, c, after.Requests-before.Requests)
	list := filepath.Join(state, "versions.json")
	info, err := os.Lstat(list)
	containerMust(t, err)
	raw, err := os.ReadFile(list)
	containerMust(t, err)
	var got generation.RecoveryList
	containerMust(t, json.Unmarshal(raw, &got))
	if info.Mode() != 0600 || !reflect.DeepEqual(got, c.listing) {
		t.Fatal("private external listing differs from the original generation")
	}
	checkExternalConsoleAudit(t, filepath.Join(state, "audit"), reader.key, server.Endpoint(), c.listing, pause != nil)
	top, err := os.ReadDir(output)
	containerMust(t, err)
	sub, err := os.ReadDir(filepath.Join(output, "private"))
	containerMust(t, err)
	if len(top) != 2 || top[0].Name() != "outside-alias" || !top[0].Type().IsRegular() ||
		top[1].Name() != "private" || !top[1].IsDir() || len(sub) != 1 || sub[0].Name() != "данные" || !sub[0].Type().IsRegular() {
		t.Fatal("external console published entries outside the chosen version")
	}
	restored, err := sub[0].Info()
	containerMust(t, err)
	if !restored.ModTime().Equal(c.mtime) {
		t.Fatal("external console changed the source modification time")
	}
	if pause != nil {
		t.Log("RESTORE_PAUSE_PROCESS_PASS", server.Options.Kind)
	}
	return output
}

func checkExternalConsoleAudit(t *testing.T, dir, key, endpoint string, listing generation.RecoveryList, interrupted bool) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	containerMust(t, err)
	expected := map[string]string{"list-external/COMPLETE": "METADATA", "restore-external/COMPLETE": "SELECTED"}
	if interrupted {
		expected["restore-external/FAILED"] = "SELECTED"
	}
	for _, entry := range entries {
		if entry.Name() == ".lock" {
			continue
		}
		op, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !storage.ID(op) || !entry.Type().IsRegular() {
			t.Fatal("unexpected external recovery audit file")
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		containerMust(t, err)
		command, result := consoleAuditStatus(t, raw)
		label := command + "/" + result
		scope, ok := expected[label]
		if !ok {
			t.Fatal("unexpected or repeated external recovery operation")
		}
		readRecoveryAuditEvent(t, dir, key, op, command, listing.Generation, scope, result,
			listing.Entries[0].Version, listing.Entries[1].Version, "private/", "outside-alias", "other/file",
			"fixture-reader", "synthetic-read-secret", endpoint)
		delete(expected, label)
	}
	if len(expected) != 0 {
		t.Fatal("missing external console list or restore audit")
	}
}
