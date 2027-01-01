package sourceagent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// The first process initializes a real source and a paused scheduler. Its
// successor has the same private state and CLI, but no current grant.
func TestSourceConsoleExpiredRestartIsLocalOnly(t *testing.T) {
	if os.Getenv("OUTPOST_SCHEDULE_CONSOLE_FLOW") != "1" {
		t.Skip("requires selected native CLI and isolated root")
	}
	binary, scripts, root := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS"), os.Getenv("OUTPOST_TEST_ROOT")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	for _, path := range []string{binary, scripts, root} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("resolved absolute fixture path required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if len(revision) != 40 || storage.Hash(raw) != os.Getenv("OUTPOST_FLOW_CURRENT_SHA256") {
		t.Fatal("selected CLI does not match")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)
	f := newFixtureWithOptions(t, 35, nil, nil, fixtureOptions{ConsoleInitializes: true})
	var calls atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { calls.Add(1); return false }
	f.registryMu.Unlock()
	profile := filepath.Join(f.base, "bootstrap.json")
	b, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(profile, b, 0600))
	step := func(n int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_expired_flow.py"), binary, revision, profile, fmt.Sprint(n))
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		result, e := cmd.CombinedOutput()
		if e != nil || string(result) != "ok\n" {
			t.Fatalf("expired console step %d failed (%v), output bytes %d", n, e, len(result))
		}
	}
	step(1)
	until := time.Until(time.Unix(f.grant.ExpiresUnix, 0))
	if until <= 0 || until > 35*time.Second {
		t.Fatal("expected current short grant at installation")
	}
	select {
	case <-time.After(until + 100*time.Millisecond):
	case <-t.Context().Done():
		t.Fatal("cancelled before grant expired")
	}
	before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	console := filepath.Join(f.base, "console")
	previous, _ := unavailableCacheSnapshot(t, console)
	initial := calls.Load()
	step(2)
	after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	latest, _ := unavailableCacheSnapshot(t, console)
	if !maps.Equal(before, after) || !maps.Equal(previous, latest) || initial != calls.Load() {
		t.Fatal("expired view modified state or contacted the receiver")
	}
	t.Log("EXPIRED_CONSOLE_PASS: cold start, RU and EN status, writes denied, source and console unchanged, no receiver requests")
}
