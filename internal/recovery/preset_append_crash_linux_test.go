package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

type presetAppendCrashInput struct {
	Previous Profile
	Next     Profile
}

func TestPresetAppendCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_PRESET_APPEND_CRASH_CHILD") != "1" {
		return
	}
	file, point := os.Getenv("OUTPOST_PRESET_APPEND_CRASH_FILE"), os.Getenv("OUTPOST_PRESET_APPEND_CRASH_POINT")
	if !filepath.IsAbs(file) || (point != "recovery-preset-before-commit" && point != "recovery-preset-committed") {
		t.Fatal("invalid preset append crash fixture")
	}
	raw, err := os.ReadFile(file)
	must(t, err)
	var input presetAppendCrashInput
	must(t, json.Unmarshal(raw, &input))
	_, err = appendPresets(t.Context(), input.Previous, input.Next, func(reached string) error {
		if point != reached {
			return nil
		}
		if _, err := os.Stdout.WriteString("preset append boundary " + reached + "\n"); err != nil {
			return err
		}
		return syscall.Kill(os.Getpid(), syscall.SIGKILL)
	})
	t.Fatalf("preset append returned before SIGKILL: %v", err)
}

func killPresetAppendProcess(t *testing.T, input presetAppendCrashInput, point string) {
	t.Helper()
	file := filepath.Join(filepath.Dir(input.Previous.Volume.Root), "preset-append-child.json")
	raw, err := json.Marshal(input)
	must(t, err)
	must(t, os.WriteFile(file, raw, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPresetAppendCrashChild$", "-test.timeout=15s")
	child.Env = []string{"OUTPOST_PRESET_APPEND_CRASH_CHILD=1", "OUTPOST_PRESET_APPEND_CRASH_FILE=" + file, "OUTPOST_PRESET_APPEND_CRASH_POINT=" + point}
	log, err := child.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) {
		t.Fatalf("child did not stop at %s: %v\n%s", point, err, log)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || !bytes.Contains(log, []byte("preset append boundary "+point+"\n")) {
		t.Fatalf("expected SIGKILL at %s: %v\n%s", point, err, log)
	}
}

type presetAppendFileSnapshot struct {
	raw  []byte
	info os.FileInfo
}

func readPresetAppendFile(t *testing.T, name string) presetAppendFileSnapshot {
	t.Helper()
	raw, err := os.ReadFile(name)
	must(t, err)
	info, err := os.Stat(name)
	must(t, err)
	return presetAppendFileSnapshot{raw: raw, info: info}
}

func (s presetAppendFileSnapshot) unchanged(after presetAppendFileSnapshot) bool {
	return bytes.Equal(s.raw, after.raw) && os.SameFile(s.info, after.info) && s.info.ModTime().Equal(after.info.ModTime())
}

func TestPresetAppendCrashRecovery(t *testing.T) {
	for _, point := range []string{"recovery-preset-before-commit", "recovery-preset-committed"} {
		t.Run(point, func(t *testing.T) {
			ctx := t.Context()
			f := newExecutorFixture(t)
			original, err := f.executor.Restore(ctx, f.request, f.source, allowed)
			must(t, err)
			must(t, f.executor.Close())
			journalDir := filepath.Join(f.profile.Directory, ".operations")
			profilePath := filepath.Join(journalDir, "profile.json")
			operationPath := filepath.Join(journalDir, "operation-"+f.request.Operation+".json")
			resultDir := filepath.Join(f.profile.Directory, "results", f.request.Operation)
			resultPath := filepath.Join(resultDir, "receipt.json")
			previousProfile := readPresetAppendFile(t, profilePath)
			previousOperation := readPresetAppendFile(t, operationPath)
			previousResult := readPresetAppendFile(t, resultPath)

			// Appending the preset and reading the completed old result should
			// both work with neither epoch's recovery key present.
			oldKey := f.profile.Presets[0].OwnerFile
			must(t, os.Remove(oldKey))
			added := Preset{ID: storage.Hash([]byte("new recovery preset")), Domain: storage.Hash([]byte("successor domain")),
				Repository: storage.Hash([]byte("successor repository")), Epoch: f.profile.Presets[0].Epoch + 1,
				OwnerFile: filepath.Join(filepath.Dir(oldKey), "unavailable-successor-key.json")}
			next := f.profile
			next.Presets = append(append([]Preset(nil), f.profile.Presets...), added)
			started := time.Now().Unix()
			killPresetAppendProcess(t, presetAppendCrashInput{Previous: f.profile, Next: next}, point)
			afterCrash := readPresetAppendFile(t, profilePath)
			committed := point == "recovery-preset-committed"
			active, inactive := f.profile, next
			if committed {
				active, inactive = next, f.profile
				if bytes.Equal(afterCrash.raw, previousProfile.raw) {
					t.Fatal("committed append did not replace the profile")
				}
			} else if !previousProfile.unchanged(afterCrash) {
				t.Fatal("interrupted append changed the profile before commit")
			}
			reopened, err := OpenExecutor(ctx, active, false)
			must(t, err)
			if reopened.PresetDomain(added.ID, added.Domain) != committed {
				t.Fatal("reopened executor loaded the wrong preset set")
			}
			must(t, reopened.Close())
			if wrong, err := OpenExecutor(ctx, inactive, false); err == nil {
				wrong.Close()
				t.Fatal("reopened the inactive profile after a crash")
			}

			receipt, err := AppendPresets(ctx, f.profile, next)
			must(t, err)
			if !storage.ID(receipt.Operation) || receipt.Node != next.Node || receipt.PreviousScope != digest(f.profile) || receipt.Scope != digest(next) ||
				receipt.Added != 1 || receipt.Preserved != 1 || receipt.AppliedUnix < started || receipt.AppliedUnix > time.Now().Unix() {
				t.Fatal("incorrect append receipt after recovery")
			}
			installed := readPresetAppendFile(t, profilePath)
			if committed && !afterCrash.unchanged(installed) {
				t.Fatal("recovery rewrote the committed profile instead of reading its receipt")
			}
			replay, err := AppendPresets(ctx, f.profile, next)
			must(t, err)
			if replay != receipt || !installed.unchanged(readPresetAppendFile(t, profilePath)) {
				t.Fatal("exact retry changed the durable append result")
			}

			reopened, err = OpenExecutor(ctx, next, false)
			must(t, err)
			defer reopened.Close()
			if !reopened.PresetDomain(added.ID, added.Domain) {
				t.Fatal("new preset unavailable after successful retry")
			}
			old, err := reopened.Outcome(ctx, f.request)
			must(t, err)
			if old == nil || digest(*old) != digest(original) || old.Binding != f.request.Binding {
				t.Fatal("old recovery result lost its original binding or verification")
			}
			body, err := os.ReadFile(filepath.Join(resultDir, "data", "private", "data"))
			must(t, err)
			if !bytes.Equal(body, f.original) || !previousOperation.unchanged(readPresetAppendFile(t, operationPath)) ||
				!previousResult.unchanged(readPresetAppendFile(t, resultPath)) {
				t.Fatal("preset append changed the original operation or recovered output")
			}
		})
	}
}
