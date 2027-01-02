package sourceagent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise a direct manual capture across a console restart. Only the first
// upload is intercepted. Resumption and recovery use the real local receiver.
func TestSourceConsoleManualProcessPausesAndRestoresOneGeneration(t *testing.T) {
	if os.Getenv("OUTPOST_MANUAL_CONSOLE_FLOW") != "1" {
		t.Skip("selected CLI and admitted fixture root required")
	}
	binary, expected := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_CURRENT_SHA256")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("explicit resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != expected || len(revision) != 40 {
		t.Fatal("selected CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)
	f := newFixtureWithOptions(t, 3600, nil, nil, fixtureOptions{ConsoleInitializes: true})
	bootstrap, err := json.Marshal(f.b)
	must(t, err)
	profile := filepath.Join(f.base, "bootstrap.json")
	must(t, os.WriteFile(profile, bootstrap, 0600))
	initial, err := os.ReadFile(filepath.Join(f.tree, "private.bin"))
	must(t, err)

	cycle := func(step string) Status {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_manual_flow.py"),
			binary, revision, profile, step)
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("manual console %s: %v, %.1400s", step, err, out)
		}
		a, err := Open(ctx, f.b, false)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, a.Close())
		must(t, err)
		return head
	}

	var uploads atomic.Int64
	interrupted := make(chan string, 1)
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		before, _, object := strings.Cut(r.URL.Path, "/objects/")
		if !object || r.Method != http.MethodPut {
			return false
		}
		// Read through EOF so the HTTP server observes a client disconnect.
		// No object reaches the registry before the explicit resume.
		n, err := io.Copy(io.Discard, io.LimitReader(r.Body, generation.MaxObject+1))
		if uploads.Add(1) != 1 || err != nil || n <= 0 || n > generation.MaxObject ||
			os.WriteFile(filepath.Join(f.base, "upload-held"), []byte("held"), 0600) != nil {
			http.Error(w, "unexpected upload", http.StatusConflict)
			return true
		}
		select {
		case <-r.Context().Done():
			interrupted <- filepath.Base(before)
		case <-time.After(20 * time.Second):
			// Fail before the source's 30 second HTTP timeout can look like a pause.
			http.Error(w, "pause not observed", http.StatusRequestTimeout)
		}
		return true
	}
	f.registryMu.Unlock()

	paused := cycle("pause")
	f.registryMu.Lock()
	f.intercept = nil
	f.registryMu.Unlock()
	select {
	case operation := <-interrupted:
		if uploads.Load() != 1 || !storage.ID(operation) || operation != paused.Operation {
			t.Fatal("unexpected upload count or operation at pause")
		}
	default:
		t.Fatal("pause did not interrupt the held upload")
	}
	if paused.Phase != "ACTIVE" || paused.Sequence != 0 || paused.Generation != "" ||
		paused.Pending == nil || paused.Pending.Action != "RESUME" || paused.Job == nil ||
		paused.Job.Phase != "CAPTURING" || paused.Job.CompletedFiles != 0 {
		t.Fatal("interrupted operation was not resumable from the first file")
	}
	ctx := t.Context()
	rows, err := f.replica.Recorded(ctx)
	must(t, err)
	if len(rows) != 0 {
		t.Fatal("generation published before resume")
	}

	head := cycle("resume")
	rows, err = f.replica.Recorded(ctx)
	must(t, err)
	if head.Phase != "COMPLETE" || head.Sequence != 1 || head.Operation != paused.Operation ||
		!storage.ID(head.Generation) || len(rows) != 1 || !rows[0].Complete ||
		rows[0].Generation != head.Generation || rows[0].Sequence != head.Sequence {
		t.Fatal("resume did not publish exactly one generation for the original operation")
	}
	must(t, os.RemoveAll(f.tree))
	dst := filepath.Join(f.base, "manual-restore")
	_, err = generation.RecoverMaterialized(ctx, f.replicaPath, head.Generation, f.grant.Trust, f.owner, generation.RecoverySelection{}, dst)
	must(t, err)
	restored, err := os.ReadFile(filepath.Join(dst, "private.bin"))
	must(t, err)
	if !bytes.Equal(restored, initial) {
		t.Fatal("independent restore differs after manual pause")
	}
}
