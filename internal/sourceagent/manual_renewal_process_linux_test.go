package sourceagent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
)

// TestSourceConsoleManualRenewalRestoresBothGenerations goes through four fresh
// console processes. The receiver is maintained separately between the two captures.
func TestSourceConsoleManualRenewalRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_SCHEDULE_CONSOLE_FLOW") != "1" {
		t.Skip("selected CLI and isolated root required")
	}
	binary := os.Getenv("OUTPOST_FLOW_CURRENT_CLI")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("absolute resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != os.Getenv("OUTPOST_FLOW_CURRENT_SHA256") || len(revision) != 40 {
		t.Fatal("pinned CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)
	ctx := t.Context()
	f := newFixtureWithOptions(t, 35, nil, nil, fixtureOptions{ConsoleInitializes: true})
	var requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { requests.Add(1); return false }
	f.registryMu.Unlock()
	input := filepath.Join(f.base, "bootstrap.json")
	boot, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(input, boot, 0600))
	launch := func(step int) {
		t.Helper()
		scoped, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(scoped, "python3", "-I", "-B", filepath.Join(scripts, "source_renewal_flow.py"), binary, revision, input, fmt.Sprint(step))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		output, err := cmd.CombinedOutput()
		if err != nil || string(output) != "ok\n" {
			t.Fatalf("renewal console cycle %d: %v, %.1400s", step, err, output)
		}
	}
	status := func(want uint64) Status {
		t.Helper()
		agent, err := Open(ctx, f.b, false)
		must(t, err)
		result, err := agent.Status(ctx)
		must(t, err)
		must(t, agent.Close())
		if result.Phase != "COMPLETE" || result.Sequence != want || !storage.ID(result.Generation) {
			t.Fatal("unexpected signed head")
		}
		return result
	}
	file := filepath.Join(f.tree, "private.bin")
	first, err := os.ReadFile(file)
	must(t, err)
	launch(1)
	firstHead := status(1)
	before := requests.Load()
	if before == 0 {
		t.Fatal("missing initial transfer")
	}
	f.expire(t)
	successor := f.grant
	successor.Revision = 2
	successor.NotBefore = time.Now().Unix()
	successor.ExpiresUnix = successor.NotBefore + 3600
	successor.Signature = nil
	fresh, err := ingress.SignAuthority(successor, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(f.base, "successor.json"), fresh, 0600))
	options := ingress.RegistryOptions{Directory: filepath.Join(f.base, "registry"), Authority: f.authority, Owner: f.b.Local.Owner, Replica: f.replica, Certificate: f.destination, Roots: f.roots, Limits: sourceFixtureLimits}
	f.registryMu.Lock()
	err = f.registry.Close()
	if err == nil {
		_, err = ingress.RenewRegistry(ctx, options, fresh, nil, nil)
	}
	if err == nil {
		options.Authority = fresh
		var live *ingress.Registry
		live, err = ingress.OpenRegistry(ctx, options)
		if err == nil {
			f.registry = live
		}
	}
	f.registryMu.Unlock()
	must(t, err)
	launch(2)
	if requests.Load() != before {
		t.Fatal("review or confirmation opened the receiver")
	}
	installed := status(1)
	if installed.Generation != firstHead.Generation || installed.AuthorityRevision != 2 || installed.Format != renewedFormat {
		t.Fatal("renewal advanced the source or lost the current authority")
	}
	changed := bytes.Clone(first)
	changed[len(changed)/2] ^= 1
	must(t, os.WriteFile(file, changed, 0640))
	launch(3)
	second := status(2)
	if requests.Load() <= before || second.Generation == firstHead.Generation || second.AuthorityRevision != 2 {
		t.Fatal("incremental capture missing after renewal")
	}
	launch(4)
	if status(2).Generation != second.Generation {
		t.Fatal("reopen changed signed head")
	}
	actual, err := os.ReadFile(f.b.AuthorityFile)
	must(t, err)
	if !bytes.Equal(actual, f.authority) {
		t.Fatal("original binding changed")
	}
	// Restore without the source tree at the configured path.
	must(t, os.Rename(f.tree, filepath.Join(f.base, "detached-source")))
	for i, head := range []Status{firstHead, second} {
		dst := filepath.Join(f.base, fmt.Sprintf("renewal-restore-%d", i))
		receipt, err := generation.RecoverMaterialized(ctx, f.replicaPath, head.Generation, f.grant.Trust, f.owner, generation.RecoverySelection{}, dst)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(dst, "private.bin"))
		must(t, err)
		if !receipt.CheckpointMatch || receipt.Restored.Files != 1 || !bytes.Equal(got, [][]byte{first, changed}[i]) {
			t.Fatal("independent restore mismatch", i+1)
		}
	}
}
