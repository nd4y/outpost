package recovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPresetAppendOverlapReturnsOriginalReceiptAndRejectsRival(t *testing.T) {
	f := newExecutorFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	original, err := f.executor.Restore(ctx, f.request, f.source, allowed)
	must(t, err)
	next := extraPreset(f.profile, "same")
	rival := extraPreset(f.profile, "rival")
	profile := filepath.Join(f.profile.Directory, ".operations", "profile.json")
	before := readPresetAppendFile(t, profile)

	type outcome struct {
		attempt int
		receipt PresetAppendReceipt
		err     error
	}
	opened := make(chan int, 3)
	done := make(chan outcome, 3)
	var beforeCommit, committed atomic.Int32
	releases := [3]chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	for i, candidate := range [3]Profile{next, next, rival} {
		workers.Add(1)
		go func() {
			defer workers.Done()
			receipt, err := appendPresets(ctx, f.profile, candidate, func(point string) error {
				switch point {
				case "recovery-preset-opened":
					select {
					case opened <- i:
					case <-ctx.Done():
						return ctx.Err()
					}
					select {
					case <-releases[i]:
					case <-ctx.Done():
						return ctx.Err()
					}
				case "recovery-preset-before-commit":
					beforeCommit.Add(1)
				case "recovery-preset-committed":
					committed.Add(1)
				}
				return nil
			})
			done <- outcome{i, receipt, err}
		}()
	}
	var arrived [3]bool
	for range releases {
		select {
		case i := <-opened:
			if arrived[i] {
				t.Fatal("duplicate opening before any profile was installed")
			}
			arrived[i] = true
		case entry := <-done:
			t.Fatalf("append %d completed before reaching the pre-lock hook: %v", entry.attempt, entry.err)
		case <-ctx.Done():
			t.Fatal("append attempts did not all open the original profile")
		}
	}
	if !before.unchanged(readPresetAppendFile(t, profile)) {
		t.Fatal("opening the original profile rewrote it")
	}

	finish := func(i int) outcome {
		t.Helper()
		close(releases[i])
		select {
		case entry := <-done:
			if entry.attempt != i {
				t.Fatal("an unreleased append completed")
			}
			return entry
		case <-ctx.Done():
			t.Fatalf("append %d did not finish after release", i)
			return outcome{}
		}
	}
	winner := finish(0)
	must(t, winner.err)
	if winner.receipt.PreviousScope != digest(f.profile) || winner.receipt.Scope != digest(next) ||
		winner.receipt.Added != 1 || winner.receipt.Preserved != 1 {
		t.Fatal("winner did not install the requested suffix and preserve the original result")
	}
	installed := readPresetAppendFile(t, profile)
	if before.unchanged(installed) {
		t.Fatal("successful append did not replace the original profile")
	}
	replay := finish(1)
	must(t, replay.err)
	if replay.receipt != winner.receipt || !installed.unchanged(readPresetAppendFile(t, profile)) {
		t.Fatal("overlapping exact replay changed the original append receipt or profile file")
	}
	rejected := finish(2)
	if !errors.Is(rejected.err, ErrConflict) || rejected.receipt != (PresetAppendReceipt{}) ||
		!installed.unchanged(readPresetAppendFile(t, profile)) {
		t.Fatal("overlapping different successor was not rejected without changes", rejected.err)
	}
	if beforeCommit.Load() != 1 || committed.Load() != 1 {
		t.Fatal("overlapping requests attempted more than one profile replacement")
	}

	current, err := OpenExecutor(ctx, next, false)
	must(t, err)
	defer current.Close()
	old, err := current.Outcome(ctx, f.request)
	must(t, err)
	if old == nil || digest(*old) != digest(original) {
		t.Fatal("overlapping append changed the previously completed recovery result")
	}
}

func TestPresetAppendDistinguishesStatefileTemporaryFromUnknownEntries(t *testing.T) {
	const temporary = ".tmp-0123456789abcdef0123456789abcdef"
	for _, test := range []struct {
		name, entry string
		link        bool
		allowed     bool
	}{
		{"regular-statefile-temp", temporary, false, true},
		{"short-lookalike", temporary[:len(temporary)-1], false, false},
		{"nonhex-lookalike", temporary[:len(temporary)-1] + "g", false, false},
		{"uppercase-lookalike", temporary[:len(temporary)-1] + "F", false, false},
		{"not-private", temporary, false, false},
		{"exact-name-symlink", temporary, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newExecutorFixture(t)
			ctx := t.Context()
			next := extraPreset(f.profile, "after-temporary")
			journal := filepath.Join(f.profile.Directory, ".operations")
			profile := filepath.Join(journal, "profile.json")
			before := readPresetAppendFile(t, profile)
			leftover := filepath.Join(journal, test.entry)
			payload := []byte("interrupted statefile replacement")
			if test.link {
				must(t, os.Symlink("profile.json", leftover))
			} else {
				must(t, os.WriteFile(leftover, payload, 0600))
				if test.name == "not-private" {
					must(t, os.Chmod(leftover, 0644))
				}
			}
			receipt, err := AppendPresets(ctx, f.profile, next)
			if test.allowed {
				must(t, err)
				current, err := OpenExecutor(ctx, next, false)
				must(t, err)
				defer current.Close()
				if receipt.Scope != digest(next) || receipt.Added != 1 || receipt.Preserved != 0 ||
					before.unchanged(readPresetAppendFile(t, profile)) {
					t.Fatal("an interrupted temporary write prevented or changed the requested append")
				}
				raw, err := os.ReadFile(leftover)
				must(t, err)
				if !bytes.Equal(raw, payload) {
					t.Fatal("temporary content was altered")
				}
				return
			}
			if !errors.Is(err, ErrConflict) || receipt != (PresetAppendReceipt{}) ||
				!before.unchanged(readPresetAppendFile(t, profile)) {
				t.Fatal("an unrecognized journal entry was accepted or changed the active profile", err)
			}
			if test.link {
				target, err := os.Readlink(leftover)
				must(t, err)
				if target != "profile.json" {
					t.Fatal("append altered an unexpected symbolic link")
				}
			} else {
				raw, err := os.ReadFile(leftover)
				must(t, err)
				if !bytes.Equal(raw, payload) {
					t.Fatal("append altered an unrecognized journal entry")
				}
			}
		})
	}
}
