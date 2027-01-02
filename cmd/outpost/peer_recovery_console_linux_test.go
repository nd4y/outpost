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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

// Only the synthetic HTTP client inherits these pipes. The first restore
// is canceled on the final GET. On the explicit retry, stop the first block
// in flight and verify the next GET arrives only after the resume boundary.
type consoleReadPause struct {
	reader, writer *os.File
	control, send  *os.File
	target         string
	first, next    string
	stage          atomic.Uint32
	disconnected   chan struct{}
}

func newConsoleReadPause(t *testing.T) *consoleReadPause {
	t.Helper()
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		containerMust(t, err)
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	p := &consoleReadPause{disconnected: make(chan struct{})}
	p.reader, p.writer = pipe()
	p.control, p.send = pipe()
	return p
}

func (p *consoleReadPause) receive(want byte, wait time.Duration) bool {
	// A zero timeout tests the permission already queued at GET arrival.
	fd := int(p.control.Fd())
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	until := time.Now().Add(wait)
	for {
		n, err := unix.Poll(poll, max(0, int(time.Until(until).Milliseconds())))
		if err == unix.EINTR && time.Now().Before(until) {
			continue
		}
		if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			return false
		}
		var b [1]byte
		n, err = unix.Read(fd, b[:])
		return err == nil && n == 1 && b[0] == want
	}
}

func (p *consoleReadPause) hold(ctx context.Context, key string) bool {
	if p == nil {
		return false
	}
	switch p.stage.Load() {
	case 0:
		if key != p.target || !p.stage.CompareAndSwap(0, 1) {
			return false
		}
		if _, err := p.writer.Write([]byte{1}); err == nil {
			select {
			case <-ctx.Done():
				close(p.disconnected)
			case <-time.After(10 * time.Second):
			}
		}
		return true
	case 1:
		if key != p.first || !p.stage.CompareAndSwap(1, 2) {
			return false
		}
		_, err := p.writer.Write([]byte{'P'})
		return err != nil || !p.receive('F', 8*time.Second) || ctx.Err() != nil
	case 2:
		if !p.stage.CompareAndSwap(2, 3) || key != p.next || !p.receive('R', 0) {
			return true
		}
		// Hold this GET until the panel confirms the original operation
		// has resumed. Otherwise a fast read could finish before the check.
		if _, err := p.writer.Write([]byte{'N'}); err != nil || !p.receive('C', 8*time.Second) || ctx.Err() != nil {
			return true
		}
		p.stage.Store(4)
	}
	return false
}

func (p *consoleReadPause) check(t *testing.T) {
	t.Helper()
	select {
	case <-p.disconnected:
	case <-time.After(3 * time.Second):
		t.Fatal("second block request was not canceled")
	}
	if p.stage.Load() != 4 {
		t.Fatal("missing pause or next block requested before resume")
	}
}

// The all-zero prefix cuts at the minimum chunk boundary. Reusing the
// previous version puts the original short tail in a separate ciphertext
// object, so the first verified block cannot satisfy both reads from cache.
func consoleTwoBlockPayload(original []byte) []byte {
	return append(make([]byte, 256<<10), original...)
}

func consoleSecondObject(t *testing.T, d filekit.Descriptor) string {
	t.Helper()
	if len(d.Blocks) != 2 || d.Blocks[0].Bytes != 256<<10 || d.Blocks[0].Object.ID == d.Blocks[1].Object.ID {
		t.Fatal("expected two independently readable blocks")
	}
	return d.Blocks[1].Object.ID
}

func (p *consoleReadPause) preparePeer(t *testing.T, dir string, meta *containerFixture) {
	t.Helper()
	owner, err := filekit.ReadOwner(filepath.Join(dir, "recovery-private/owner.json"))
	containerMust(t, err)
	s, err := filekit.OpenStore(filepath.Join(dir, "source-store"), owner, false)
	containerMust(t, err)
	tree := filepath.Join(dir, "console-input")
	d, err := s.RestoreVersion(t.Context(), meta.Version, tree)
	containerMust(t, err)
	path := filepath.Join(tree, "sample.txt")
	original, err := os.ReadFile(path)
	containerMust(t, err)
	if storage.Hash(original) != meta.Digest || len(original) != meta.Bytes {
		t.Fatal("unexpected original peer fixture")
	}
	data := consoleTwoBlockPayload(original)
	containerMust(t, os.WriteFile(path, data, 0600))
	next, err := s.Backup(t.Context(), path, filekit.BackupOptions{File: d.File, Previous: meta.Version, Names: d.Names})
	containerMust(t, err)
	containerMust(t, os.Remove(path))
	containerMust(t, os.Remove(tree))
	_, updated, err := s.LoadVersion(next.Version)
	containerMust(t, err)
	p.target = consoleSecondObject(t, updated)
	p.first, p.next = updated.Blocks[0].Object.ID, p.target
	containerMust(t, s.Close())
	meta.Version, meta.Bytes, meta.Digest = next.Version, len(data), storage.Hash(data)
}

func consoleAuditStatus(t *testing.T, raw []byte) (command, result string) {
	t.Helper()
	var event struct{ Command, Result, FailureCode string }
	containerMust(t, json.Unmarshal(raw, &event))
	if !(event.Result == "COMPLETE" && event.FailureCode == "" ||
		event.Result == "FAILED" && event.FailureCode == "CANCELED" && strings.HasPrefix(event.Command, "restore-")) {
		t.Fatal("unexpected local recovery outcome")
	}
	return event.Command, event.Result
}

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
		command, result := consoleAuditStatus(t, raw)
		scope := map[string]string{"list-peer": "METADATA", "restore-peer": "SELECTED"}[command]
		label := command + "/" + result
		if scope == "" || events[label] != "" {
			t.Fatal("unexpected or repeated recovery operation")
		}
		event := readRecoveryAuditEvent(t, dir, f.key, op, command, f.req.Generation, scope, result,
			"sample.txt", "other.txt", f.meta.Version, f.traffic.otherVersion, f.req.Operation, f.dir)
		events[label] = storage.Hash(event)
	}
	if len(events) != count || events["list-peer/COMPLETE"] == "" {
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
	for _, path := range []string{binary, scripts, console, flow, filepath.Join(scripts, "recovery_child.py")} {
		resolved, err := filepath.EvalSymlinks(path)
		containerMust(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("expected absolute resolved fixture paths")
		}
	}
	pause := newConsoleReadPause(t)
	f := cliRecoveryFixtureForConsole(t, pause)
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
		if step == "restore" {
			cmd.ExtraFiles = []*os.File{pause.reader, pause.send}
		}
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
		pause.check(t)
		// The interrupted read reached the last GET and released the lease.
		// The explicit retry acquired and released an independent lease.
		checkTraffic(list+2*restore, 3)
		checkOutput()
		completed = peerConsoleAudit(t, f, audit, 3)
		if first["list-peer/COMPLETE"] != completed["list-peer/COMPLETE"] {
			t.Fatal("restore changed the metadata audit")
		}
	})
	serve(func(ctx context.Context) { client(ctx, "restart") })
	checkTraffic(list+2*restore, 3)
	checkOutput()
	if !maps.Equal(completed, peerConsoleAudit(t, f, audit, 3)) {
		t.Fatal("restart changed the audit")
	}
	t.Log("RESTORE_PAUSE_PROCESS_PASS peer")
}
