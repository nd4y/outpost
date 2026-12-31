package sourceagent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the actual console HTTP handler, private state and selected binary.
// The receiver is real and local. The policy refresh is a fixture, not evidence
// of a running control service or of independent physical failure domains.
func TestSourceConsoleScheduleProcessRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_SCHEDULE_CONSOLE_FLOW") != "1" {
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
	cycle := func(step int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_schedule_flow.py"),
			binary, revision, profile, fmt.Sprint(step))
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("console cycle %d: %v, %.1400s", step, err, out)
		}
	}
	ctx := t.Context()
	file := filepath.Join(f.tree, "private.bin")
	initial, err := os.ReadFile(file)
	must(t, err)
	changed := append([]byte(nil), initial...)
	copy(changed[len(changed)/2:], []byte("second revision"))
	history := make([]string, 0, 2)
	var previousPass string
	for i := 1; i <= 3; i++ {
		if i == 2 {
			must(t, os.WriteFile(file, changed, 0640))
		}
		cycle(i)
		a, err := Open(ctx, f.b, false)
		must(t, err)
		status, err := a.ScheduleStatus(ctx)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, err)
		must(t, a.Close())
		want := uint64(min(i, 2))
		if status.Attempts != want || status.LastSequence != want || head.Sequence != want ||
			head.Phase != "COMPLETE" || head.Generation != status.LastGeneration || !storage.ID(status.PassID) {
			t.Fatalf("cycle %d: attempts=%d, schedule=%d, source=%d, phase=%s, result=%s",
				i, status.Attempts, status.LastSequence, head.Sequence, head.Phase, status.ErrorCode)
		}
		if i <= 2 {
			if status.PassID == previousPass || !status.Config.Enabled {
				t.Fatal("reused attempt or unexpected pause")
			}
			history = append(history, head.Generation)
			previousPass = status.PassID
		} else if status.Phase != "PAUSED" || status.Config.Enabled || status.PassID != previousPass || history[1] != head.Generation {
			t.Fatal("restart or pause changed the last accepted pass")
		}
	}
	if history[0] == history[1] {
		t.Fatal("source modification not captured")
	}
	must(t, os.RemoveAll(f.tree))
	for i, data := range [][]byte{initial, changed} {
		dst := filepath.Join(f.base, fmt.Sprintf("console-restore-%d", i+1))
		_, err = generation.RecoverMaterialized(ctx, f.replicaPath, history[i], f.grant.Trust, f.owner, generation.RecoverySelection{}, dst)
		must(t, err)
		restored, err := os.ReadFile(filepath.Join(dst, "private.bin"))
		must(t, err)
		if !bytes.Equal(restored, data) {
			t.Fatalf("independent restore %d differs", i+1)
		}
	}
}
