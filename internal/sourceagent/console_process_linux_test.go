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
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the actual console HTTP handler, private state and selected binary.
// The receiver is real and local. The policy refresh is a fixture, not evidence
// of a running control service or of independent physical failure domains.
func TestSourceConsoleScheduleProcessRestoresBothGenerations(t *testing.T) {
	runConsoleScheduleProcess(t, false, false)
}

func TestSourceConsoleExtendedWindowProcessRestoresBothGenerations(t *testing.T) {
	runConsoleScheduleProcess(t, false, true)
}

func TestSourceConsoleExclusionProcessRestoresBothGenerations(t *testing.T) {
	runConsoleScheduleProcess(t, true, false)
}

// Supply the installation inputs only. The HTTP setup handler must produce
// the bootstrap and console configuration before the first CLI invocation.
func consoleSetupInventory(t *testing.T, f *fixture) string {
	t.Helper()
	dir := filepath.Join(f.base, "installation")
	must(t, os.Mkdir(dir, 0700))
	_, _, receiverPolicy := signedAssignmentPolicy(t, f)
	for path, name := range map[*string]string{
		&f.b.Local.CertificateFile: "source.crt", &f.b.Local.PrivateKeyFile: "source.key",
		&f.b.Local.CAFile: "ca.crt", &f.b.DataKeyFile: "data-owner.json",
		&f.b.WriterKeyFile: "writer-key.json", &f.b.AuthorityFile: "authority.json",
		&receiverPolicy: "receiver-policy.json",
	} {
		dst := filepath.Join(dir, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	for name, value := range map[string]any{
		"volume.json": f.b.Local.Volume, "tree.json": f.b.Tree,
		"public.json": map[string]any{"publicKey": f.b.Local.Owner},
	} {
		raw, err := json.Marshal(value)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(dir, name), raw, 0600))
	}
	return dir
}

func runConsoleScheduleProcess(t *testing.T, exclusions, extended bool) {
	t.Helper()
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
	options := fixtureOptions{ConsoleInitializes: true}
	wantAttempt := int64(600)
	if extended {
		// Exercise a prepared large profile using the same small input as
		// the default case. This checks deadlines and restart, not throughput.
		options.MaxSourceBytes, options.MaxBytes, options.MaxObjects = 100<<30, 128<<30, 32768
		options.Limits.Capacity, options.Limits.Reserve, options.Limits.Spool = 2<<30, 256<<20, 1<<30
		wantAttempt = 7200
	}
	const similar = "restricted-copy.bin"
	const kept = "included across both snapshots"
	if exclusions {
		options.MaxSourceBytes = 1 << 20
		options.Limits.Capacity, options.Limits.Reserve = 256<<20, 54<<20
		options.InitialSource = func(t *testing.T, tree string) {
			t.Helper()
			must(t, os.WriteFile(filepath.Join(tree, "private.bin"), bytes.Repeat([]byte("source"), 65536), 0640))
			must(t, os.WriteFile(filepath.Join(tree, similar), []byte(kept), 0640))
			must(t, os.WriteFile(filepath.Join(tree, "denied.bin"), []byte("excluded file"), 0600))
			must(t, os.Mkdir(filepath.Join(tree, "restricted"), 0700))
			hidden := filepath.Join(tree, "restricted", "hidden.bin")
			must(t, os.WriteFile(hidden, []byte("excluded inode"), 0600))
			must(t, os.Link(hidden, filepath.Join(tree, "alias.bin")))
			must(t, os.WriteFile(filepath.Join(tree, "restricted", "other.bin"), []byte("excluded child"), 0600))
		}
	}
	f := newFixtureWithOptions(t, 3600, nil, nil, options)
	input := filepath.Join(f.base, "bootstrap.json")
	if exclusions {
		input = consoleSetupInventory(t, f)
		// Independent expected values only. Never write these rules into the profile.
		f.b.Local.Directory = filepath.Join(f.b.Local.Volume.Root, "runtime")
		f.b.Profile.Selection.Rules = append(f.b.Profile.Selection.Rules,
			policy.Rule{Prefix: "denied.bin", Deny: true}, policy.Rule{Prefix: "restricted", Deny: true})
	} else {
		bootstrap, err := json.Marshal(f.b)
		must(t, err)
		must(t, os.WriteFile(input, bootstrap, 0600))
	}
	cycle := func(step int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_schedule_flow.py"),
			binary, revision, input, fmt.Sprint(step))
		if exclusions {
			cmd.Args = append(cmd.Args, "--exclusions")
		} else if extended {
			cmd.Args = append(cmd.Args, "--extended")
		}
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "ok\n" {
			if exclusions {
				t.Fatalf("exclusion setup or schedule cycle %d failed: %v", step, err)
			}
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
	var previousPass, profileDigest string
	for i := 1; i <= 3; i++ {
		if i == 2 {
			must(t, os.WriteFile(file, changed, 0640))
			if exclusions {
				must(t, os.WriteFile(filepath.Join(f.tree, "alias.bin"), []byte("changed excluded inode"), 0600))
				must(t, os.WriteFile(filepath.Join(f.tree, "restricted", "new.bin"), []byte("new excluded child"), 0600))
			}
		}
		cycle(i)
		boot := f.b
		if exclusions {
			profile := filepath.Join(f.base, "console", "enrollment", "source.json")
			boot, err = Load(profile)
			must(t, err)
			installed, err := os.ReadFile(profile)
			must(t, err)
			if !reflect.DeepEqual(boot, f.b) || i > 1 && storage.Hash(installed) != profileDigest {
				t.Fatalf("unexpected or changed installed profile in cycle %d", i)
			}
			profileDigest = storage.Hash(installed)
		}
		a, err := Open(ctx, boot, false)
		must(t, err)
		status, err := a.ScheduleStatus(ctx)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, err)
		must(t, a.Close())
		want := uint64(min(i, 2))
		if status.Config.AttemptSeconds != wantAttempt || status.Attempts != want || status.LastSequence != want || head.Sequence != want ||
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
		if exclusions {
			raw, err := f.replica.Catalog(ctx, history[i])
			must(t, err)
			catalog, err := generation.VerifyCatalog(raw, f.grant.Trust)
			must(t, err)
			if storage.Hash(raw) != history[i] || catalog.Sequence != uint64(i+1) || len(catalog.Kits) != 2 ||
				i == 1 && catalog.Parent != history[0] {
				t.Fatal("unexpected exclusion catalog history or kit count")
			}
			for _, name := range []string{"private.bin", similar, "denied.bin", "restricted", "hidden.bin", "alias.bin", "other.bin", "new.bin"} {
				if bytes.Contains(raw, []byte(name)) {
					t.Fatal("source name exposed in public catalog")
				}
			}
		}
		dst := filepath.Join(f.base, fmt.Sprintf("console-restore-%d", i+1))
		receipt, err := generation.RecoverMaterialized(ctx, f.replicaPath, history[i], f.grant.Trust, f.owner, generation.RecoverySelection{}, dst)
		must(t, err)
		if exclusions {
			entries, err := os.ReadDir(dst)
			must(t, err)
			if !receipt.CheckpointMatch || receipt.Restored.Files != 2 || len(entries) != 2 ||
				entries[0].Name() != "private.bin" || entries[1].Name() != similar ||
				!entries[0].Type().IsRegular() || !entries[1].Type().IsRegular() {
				t.Fatalf("restore %d did not contain exactly the two allowed files", i+1)
			}
			unchanged, err := os.ReadFile(filepath.Join(dst, similar))
			must(t, err)
			if string(unchanged) != kept {
				t.Fatalf("restore %d changed the allowed prefix neighbour", i+1)
			}
		}
		restored, err := os.ReadFile(filepath.Join(dst, "private.bin"))
		must(t, err)
		if !bytes.Equal(restored, data) {
			t.Fatalf("independent restore %d differs", i+1)
		}
	}
}
