package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// Each pass needs a lease POST, one catalog GET and a lease DELETE.
// Count the expected object GETs from this fixture's actual sealed envelopes.
func peerConsoleTraffic(t *testing.T, f cliRecoveryFixture) (list, restore int32, metadata int64) {
	t.Helper()
	holder, err := generation.Open(filepath.Join(f.dir, "holder"), f.meta.Trust, false)
	containerMust(t, err)
	defer holder.Close()
	raw, err := holder.Catalog(t.Context(), f.req.Generation)
	containerMust(t, err)
	catalog, err := generation.VerifyCatalog(raw, f.meta.Trust)
	containerMust(t, err)
	list, restore = 3, 3
	for _, k := range catalog.Kits {
		root, err := holder.ReadObject(t.Context(), f.req.Generation, k.Root)
		containerMust(t, err)
		var envelope filekit.Envelope
		containerMust(t, json.Unmarshal(root, &envelope))
		list += 1 + int32(len(envelope.Parts))
		metadata += int64(len(root))
		for _, part := range envelope.Parts {
			metadata += int64(part.Bytes)
		}
		if k.Version == f.meta.Version {
			restore += 1 + int32(len(k.Objects))
		}
	}
	if len(catalog.Kits) != 2 || restore <= 3 || metadata <= 0 {
		t.Fatal("incomplete peer recovery fixture")
	}
	return list, restore, metadata
}

func peerConsoleAudit(t *testing.T, f cliRecoveryFixture, dir string, count int) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	containerMust(t, err)
	events := map[string]string{}
	for _, entry := range entries {
		if entry.Name() == ".lock" {
			continue
		}
		op, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !storage.ID(op) || op == f.req.Operation || !entry.Type().IsRegular() {
			t.Fatal("unexpected local audit entry")
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		containerMust(t, err)
		var record struct{ Command string }
		containerMust(t, json.Unmarshal(raw, &record))
		scope := map[string]string{"list-peer": "METADATA", "restore-peer": "SELECTED"}[record.Command]
		if scope == "" || events[record.Command] != "" {
			t.Fatal("unexpected or repeated recovery operation")
		}
		event := readRecoveryAuditEvent(t, dir, f.key, op, record.Command, f.req.Generation, scope, "COMPLETE",
			"sample.txt", "other.txt", f.meta.Version, f.traffic.otherVersion, f.req.Operation, f.dir)
		events[record.Command] = storage.Hash(event)
	}
	if len(events) != count || events["list-peer"] == "" {
		t.Fatal("missing recovery audit")
	}
	return events
}

func TestCLIPeerRecoveryConsoleProcess(t *testing.T) {
	binary, scripts := os.Getenv("OUTPOST_PEER_CONSOLE_BINARY"), os.Getenv("OUTPOST_PEER_CONSOLE_SCRIPTS")
	if binary == "" && scripts == "" {
		t.Skip("set OUTPOST_PEER_CONSOLE_BINARY and OUTPOST_PEER_CONSOLE_SCRIPTS for the private console process test")
	}
	console := filepath.Join(scripts, "peer_recovery_console.py")
	flow := filepath.Join(scripts, "peer_recovery_flow.py")
	for _, path := range []string{binary, scripts, console, flow} {
		resolved, err := filepath.EvalSymlinks(path)
		containerMust(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("expected absolute resolved fixture paths")
		}
	}
	f := newCLIRecoveryFixture(t)
	list, restore, metadata := peerConsoleTraffic(t, f)
	socketDir := filepath.Join(f.dir, "socket")
	state := filepath.Join(f.dir, "console-state")
	audit := filepath.Join(state, "audit")
	enrollment := filepath.Join(f.dir, "private", "reader-enrollment.json")
	output := filepath.Join(f.dir, "restored", "chosen")
	containerMust(t, writeNew(enrollment, f.req.Enrollment))
	containerMust(t, os.Mkdir(socketDir, 0700))
	containerMust(t, os.Mkdir(state, 0700))
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + f.dir, "TMPDIR=" + f.dir, "PYTHONNOUSERSITE=1", "PYTHONUTF8=1"}

	client := func(ctx context.Context, step string) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 75*time.Second)
		defer cancel()
		cmd := exec.CommandContext(bounded, "python3", "-I", "-B", flow, step, f.meta.Version, f.traffic.otherVersion, f.req.Generation, strconv.Itoa(f.meta.Bytes))
		// Keep the socket name short even on a deeply nested test volume.
		cmd.Dir, cmd.Env = socketDir, env
		out, err := cmd.Output()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("private recovery console %s: %v, %.120s", step, err, out)
		}
	}
	serve := func(use func(context.Context)) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", console, "--directory", socketDir, "--state", state,
			"--port", "39876", "--outpost", binary, "--bootstrap", f.bootstrap,
			"--policy", filepath.Join(f.dir, "private", "reader-policy.json"), "--enrollment", enrollment,
			"--generation", f.req.Generation, "--key", f.key, "--destination", "Recovery station", "--output", output)
		cmd.Dir, cmd.Env = socketDir, env
		// Terminate only this private service and its CLI on a failed or timed-out step.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		containerMust(t, cmd.Start())
		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
			cancel()
		}()
		defer func() {
			if ctx.Err() == nil {
				if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
					t.Error("console stopped before shutdown", err)
				}
			}
			select {
			case err := <-done:
				var exit *exec.ExitError
				if err != nil && (!errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM) {
					t.Error("unexpected console exit", err)
				}
			case <-time.After(5 * time.Second):
				cancel()
				<-done
				t.Error("console shutdown timed out")
			}
		}()
		use(ctx)
	}
	checkTraffic := func(want, releases int32) {
		t.Helper()
		if requests := f.traffic.requests.Load(); requests != want || f.traffic.releases.Load() != releases ||
			f.traffic.listBytes.Load() != metadata {
			t.Fatalf("unexpected peer traffic: %d requests, %d releases, %d metadata bytes",
				requests, f.traffic.releases.Load(), f.traffic.listBytes.Load())
		}
	}
	checkOutput := func() {
		t.Helper()
		entries, err := os.ReadDir(output)
		containerMust(t, err)
		if len(entries) != 1 || entries[0].Name() != "sample.txt" || !entries[0].Type().IsRegular() {
			t.Fatal("published more than the chosen regular file")
		}
		data, err := os.ReadFile(filepath.Join(output, "sample.txt"))
		containerMust(t, err)
		if len(data) != f.meta.Bytes || storage.Hash(data) != f.meta.Digest {
			t.Fatal("restored bytes differ")
		}
		replica := filepath.Join(worker.DomainDirectory(filepath.Join(f.dir, "data", "reader"), f.meta.Trust), "replica")
		if _, err := os.Lstat(replica); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("reader materialized local replica state", err)
		}
	}
	var completed map[string]string
	f.traffic.listing.Store(true)
	serve(func(ctx context.Context) {
		client(ctx, "list")
		checkTraffic(list, 1)
		first := peerConsoleAudit(t, f, audit, 1)
		if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("metadata listing published a destination", err)
		}
		// The client process has seen both choices and exited. Only now let
		// the fixture serve payload, restricted to the selected kit.
		f.traffic.listing.Store(false)
		client(ctx, "restore")
		checkTraffic(list+restore, 2)
		checkOutput()
		completed = peerConsoleAudit(t, f, audit, 2)
		if first["list-peer"] != completed["list-peer"] {
			t.Fatal("restore changed the metadata audit")
		}
	})
	serve(func(ctx context.Context) { client(ctx, "restart") })
	checkTraffic(list+restore, 2)
	checkOutput()
	if !maps.Equal(completed, peerConsoleAudit(t, f, audit, 2)) {
		t.Fatal("restart changed the audit")
	}
}
