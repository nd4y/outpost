package sourceagent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the scan boundary with 129 names but only one data file. This is
// an enrollment and recovery check, not a throughput or disk capacity test.
func TestSourceConsoleExtendedEnrollmentRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_DISPATCH_CONSOLE_FLOW") != "1" {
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

	const entries = 129
	versions := []string{"first revision", "different second revision"}
	name := func(i int) string { return fmt.Sprintf("part-%03d", i) }
	opts := fixtureOptions{
		ConsoleInitializes: true, MaxSourceBytes: 96 << 20, MaxBytes: 256 << 20, MaxObjects: 256,
		InitialSource: func(t *testing.T, tree string) {
			t.Helper()
			original := filepath.Join(tree, name(0))
			must(t, os.WriteFile(original, []byte(versions[0]), 0640))
			for i := 1; i < entries; i++ {
				must(t, os.Link(original, filepath.Join(tree, name(i))))
			}
		},
	}
	opts.Limits.Capacity, opts.Limits.Reserve = 256<<20, 54<<20
	f := newFixtureWithOptions(t, 3600, nil, nil, opts)
	input := consoleSetupInventory(t, f)
	limits := filepath.Join(input, "limits.json")
	offer, err := json.Marshal(map[string]any{
		"format": "outpost-source-enrollment-limits-1", "profile": f.grant.Profile,
		"source": f.grant.Source, "ingress": f.grant.Ingress, "maxMiB": 128, "entryLimit": 256,
	})
	must(t, err)
	must(t, os.WriteFile(limits, offer, 0600))

	// Independent expectations only. The HTTP handler must write the profile.
	f.b.Local.Directory = filepath.Join(f.b.Local.Volume.Root, "runtime")
	f.b.Profile.Selection.EntryLimit = entries
	profile := filepath.Join(f.base, "console", "enrollment", "source.json")
	ctx := t.Context()
	var profileDigest string
	var history [2]string
	for i, data := range versions {
		if i == 1 {
			// A new process must rely on the saved selection alone.
			must(t, os.Remove(limits))
			must(t, os.WriteFile(filepath.Join(f.tree, name(0)), []byte(data), 0640))
		}
		step, cancel := context.WithTimeout(ctx, 150*time.Second)
		cmd := exec.CommandContext(step, "python3", "-I", "-B", filepath.Join(scripts, "source_enrollment_limits_flow.py"),
			binary, revision, input, fmt.Sprint(i+1))
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("extended enrollment cycle %d failed: %v, %.1400s", i+1, err, out)
		}
		boot, err := Load(profile)
		must(t, err)
		installed, err := os.ReadFile(profile)
		must(t, err)
		if !reflect.DeepEqual(boot, f.b) || i > 0 && storage.Hash(installed) != profileDigest {
			t.Fatalf("unexpected or changed installed profile in cycle %d", i+1)
		}
		profileDigest = storage.Hash(installed)
		a, err := Open(ctx, boot, false)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, a.Close())
		must(t, err)
		if head.Phase != "COMPLETE" || head.Sequence != uint64(i+1) || !storage.ID(head.Generation) {
			t.Fatalf("unexpected source head after cycle %d", i+1)
		}
		history[i] = head.Generation
	}
	if history[0] == history[1] {
		t.Fatal("second capture reused the original generation")
	}

	must(t, os.RemoveAll(f.tree))
	for i, data := range versions {
		dst := filepath.Join(f.base, fmt.Sprintf("independent-%d", i+1))
		r, err := generation.RecoverMaterialized(ctx, f.replicaPath, history[i], f.grant.Trust, f.owner, generation.RecoverySelection{}, dst)
		must(t, err)
		list, err := os.ReadDir(dst)
		must(t, err)
		if !r.CheckpointMatch || r.Generation != history[i] || r.Sequence != uint64(i+1) ||
			r.Restored.Files != 1 || r.Restored.Aliases != entries-1 || len(list) != entries {
			t.Fatalf("wrong checkpoint or restored entry count for generation %d", i+1)
		}
		first, err := list[0].Info()
		must(t, err)
		for j, entry := range list {
			info, err := entry.Info()
			must(t, err)
			if entry.Name() != name(j) || !info.Mode().IsRegular() || !os.SameFile(first, info) {
				t.Fatalf("generation %d did not preserve hard link %d", i+1, j)
			}
		}
		restored, err := os.ReadFile(filepath.Join(dst, name(0)))
		must(t, err)
		if string(restored) != data {
			t.Fatalf("independent restore %d differs", i+1)
		}
	}
	t.Log("SOURCE_EXTENDED_ENROLLMENT_CONSOLE_PASS generations=2 entries=129 limitMiB=96")
}
