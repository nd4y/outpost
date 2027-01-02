package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

func extraPreset(p Profile, salt string) Profile {
	item := Preset{ID: storage.Hash([]byte("preset-" + salt)), Domain: storage.Hash([]byte("domain-" + salt)), Repository: storage.Hash([]byte("repository-" + salt)), Epoch: 2, OwnerFile: filepath.Join(filepath.Dir(p.Presets[0].OwnerFile), "private-"+salt+".json")}
	p.Presets = append(append([]Preset(nil), p.Presets...), item)
	return p
}

func TestAppendPresetsRejectsChangedRootsLimitsAndMappings(t *testing.T) {
	f := newExecutorFixture(t)
	ctx := t.Context()
	before, err := f.executor.journal.Read("profile.json")
	must(t, err)
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Node = p.Presets[1].ID },
		func(p *Profile) { p.Volume.Scope = p.Presets[1].ID },
		func(p *Profile) { p.Directory += "-alternate" },
		func(p *Profile) { p.Limits.Bytes++ },
		func(p *Profile) { p.Presets = p.Presets[:1] },
		func(p *Profile) { p.Presets[0].OwnerFile += "-new" },
		func(p *Profile) { p.Presets[0].Epoch++ },
		func(p *Profile) { p.Presets[0], p.Presets[1] = p.Presets[1], p.Presets[0] },
		func(p *Profile) { p.Presets[1].ID = p.Presets[0].ID },
		func(p *Profile) { p.Presets[1].OwnerFile = p.Presets[0].OwnerFile },
		func(p *Profile) { p.Presets[1].OwnerFile = "relative" },
		func(p *Profile) { p.Presets[1] = p.Presets[0]; p.Presets[1].ID = storage.Hash([]byte("other")) },
	} {
		next := extraPreset(f.profile, "a")
		change(&next)
		if receipt, err := AppendPresets(ctx, f.profile, next); err == nil || receipt != (PresetAppendReceipt{}) {
			t.Fatal("unexpected profile change")
		}
		current, err := f.executor.journal.Read("profile.json")
		must(t, err)
		if !bytes.Equal(current, before) {
			t.Fatal("profile changed on refusal")
		}
	}
	next := extraPreset(f.profile, "b")
	_, err = AppendPresets(ctx, f.profile, next)
	must(t, err)
	newer := extraPreset(next, "c")
	_, err = AppendPresets(ctx, next, newer)
	must(t, err)
	for _, p := range []Profile{f.profile, next} {
		if held, err := OpenExecutor(ctx, p, false); err == nil {
			held.Close()
			t.Fatal("downgrade accepted")
		}
	}
	if _, err = AppendPresets(ctx, f.profile, next); !errors.Is(err, ErrConflict) {
		t.Fatal("older transition replayed", err)
	}
	if _, err = AppendPresets(ctx, f.profile, newer); !errors.Is(err, ErrConflict) {
		t.Fatal("unobserved transition fabricated", err)
	}
	if _, err = AppendPresets(ctx, newer, next); !errors.Is(err, ErrConflict) {
		t.Fatal("shorter prefix accepted", err)
	}
}

func TestAppendPresetsRefusesPendingAndUnfinishedRestore(t *testing.T) {
	for _, point := range []string{"recovery-reservation-durable", "recovery-intent-durable", "recovery-before-publish"} {
		t.Run(point, func(t *testing.T) {
			f := newExecutorFixture(t)
			ctx := t.Context()
			x := f.executor
			interrupted := errors.New("stop before publication")
			fail := func(name string) error {
				if name == point {
					return interrupted
				}
				return nil
			}
			x.Fault = fail
			x.admission.Fault = fail
			if _, err := x.Restore(ctx, f.request, f.source, allowed); !errors.Is(err, interrupted) {
				t.Fatal("expected interruption", err)
			}
			next := extraPreset(f.profile, "later")
			if _, err := AppendPresets(ctx, f.profile, next); !errors.Is(err, ErrConflict) {
				t.Fatal("profile advanced with unsettled restore", err)
			}
			x.Fault = nil
			x.admission.Fault = nil
			must(t, x.Stop(ctx, f.request, f.source))
			proof, err := AppendPresets(ctx, f.profile, next)
			must(t, err)
			current, err := OpenExecutor(ctx, next, false)
			must(t, err)
			defer current.Close()
			outcome, err := current.Outcome(ctx, f.request)
			if point == "recovery-reservation-durable" {
				if err != nil || outcome != nil || proof.Preserved != 0 {
					t.Fatal("reservation became a restore")
				}
			} else if outcome != nil || !errors.Is(err, ErrStopped) || proof.Preserved != 1 {
				t.Fatal("stopped request did not survive", err)
			}
		})
	}
}

func TestAppendPresetsRetainsExactOperationDigests(t *testing.T) {
	f := newExecutorFixture(t)
	ctx := t.Context()
	_, err := f.executor.Restore(ctx, f.request, f.source, allowed)
	must(t, err)
	next := extraPreset(f.profile, "later")
	_, err = AppendPresets(ctx, f.profile, next)
	must(t, err)
	x, err := OpenExecutor(ctx, next, false)
	must(t, err)
	defer x.Close()
	name := "operation-" + f.request.Operation + ".json"
	old, err := x.journal.Read(name)
	must(t, err)
	op, err := x.load(f.request)
	must(t, err)
	op.Stage = storage.Hash([]byte("different-stage"))
	must(t, x.save(op))
	refuse := func() {
		t.Helper()
		if _, err := x.Outcome(ctx, f.request); !errors.Is(err, ErrConflict) {
			t.Fatal("unrecognized historical result", err)
		}
		if _, err := AppendPresets(ctx, next, extraPreset(next, "future")); !errors.Is(err, ErrConflict) {
			t.Fatal("lost history on later transition", err)
		}
	}
	refuse()
	must(t, os.Remove(filepath.Join(next.Directory, ".operations", name)))
	refuse()
	must(t, x.journal.Write(name, old))
	result, err := x.Outcome(ctx, f.request)
	must(t, err)
	if result == nil {
		t.Fatal("exact receipt lost")
	}
}

func TestAppendPresetsRejectsCorruptHistoryAndCancellation(t *testing.T) {
	f := newExecutorFixture(t)
	next := extraPreset(f.profile, "after")
	ctx, cancel := context.WithCancel(t.Context())
	_, err := appendPresets(ctx, f.profile, next, func(point string) error {
		if point == "recovery-preset-before-commit" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("did not stop before commit", err)
	}
	must(t, f.executor.guardProfile(t.Context()))
	_, err = AppendPresets(t.Context(), f.profile, next)
	must(t, err)
	raw, err := f.executor.journal.Read("profile.json")
	must(t, err)
	if bytes.Contains(raw, []byte(f.profile.Directory)) || bytes.Contains(raw, []byte(next.Presets[1].OwnerFile)) {
		t.Fatal("profile journal disclosed a path")
	}
	for _, edit := range []func(*profileLedger){
		func(d *profileLedger) { d.Changes[0].Receipt.PreviousScope = d.Scope },
		func(d *profileLedger) { d.Changes[0].Receipt.Added = 0 },
		func(d *profileLedger) { d.Changes[0].Receipt.Preserved++ },
		func(d *profileLedger) { d.Changes[0].Receipt.Operation = d.Scope },
		func(d *profileLedger) { d.Changes = nil },
	} {
		var d profileLedger
		must(t, json.Unmarshal(raw, &d))
		edit(&d)
		d.Digest = ""
		d.Digest = digest(d)
		changed, err := json.Marshal(d)
		must(t, err)
		must(t, f.executor.journal.Write("profile.json", changed))
		if bad, err := OpenExecutor(t.Context(), next, false); err == nil {
			bad.Close()
			t.Fatal("malformed history reopened")
		}
	}
}
