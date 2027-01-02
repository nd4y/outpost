package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestAppendPresetsRestoresNewDomainAndRetainsHistoricalReceipt(t *testing.T) {
	ctx := t.Context()
	first := newExecutorFixture(t)
	firstReceipt, err := first.executor.Restore(ctx, first.request, first.source, allowed)
	must(t, err)
	readBundle := func(request Request, want Receipt, content []byte) {
		t.Helper()
		must(t, want.Validate())
		if want.Operation != request.Operation || want.Binding != request.Binding || want.Preset != request.Preset ||
			want.Restored.Generation != request.Generation || want.Restored.Restored.Bytes != int64(len(content)) {
			t.Fatal("receipt differs from the requested recovery")
		}
		dir := filepath.Join(first.profile.Directory, "results", request.Operation)
		raw, err := os.ReadFile(filepath.Join(dir, "receipt.json"))
		must(t, err)
		expected, err := json.Marshal(want)
		must(t, err)
		if !bytes.Equal(raw, expected) {
			t.Fatal("the recorded receipt was changed")
		}
		data := filepath.Join(dir, "data", "private", "data")
		actual, err := os.ReadFile(data)
		must(t, err)
		if !bytes.Equal(actual, content) {
			t.Fatal("on-disk output differs from the requested source version")
		}
		file, err := os.Stat(data)
		must(t, err)
		alias, err := os.Stat(filepath.Join(dir, "data", "alias"))
		must(t, err)
		if !os.SameFile(file, alias) {
			t.Fatal("recovered alias lost its hard link")
		}
	}
	readBundle(first.request, firstReceipt, first.original)

	independent := func(label string, previous Profile) (executorFixture, Profile) {
		t.Helper()
		f := newExecutorFixture(t)
		preset := f.profile.Presets[0]
		preset.ID = storage.Hash([]byte(label + " recovery preset"))
		for _, existing := range previous.Presets {
			if existing.ID == preset.ID || existing.Domain == preset.Domain || existing.OwnerFile == preset.OwnerFile {
				t.Fatal("expected an independent source and preset")
			}
		}
		f.request.Preset = preset.ID
		f.request.Operation = storage.Hash([]byte(label + " recovery operation"))
		f.request.Binding = storage.Hash([]byte(label + " recovery binding"))
		next := previous
		next.Presets = append(slices.Clone(previous.Presets), preset)
		return f, next
	}
	second, next := independent("second", first.profile)
	if second.request.Generation == first.request.Generation {
		t.Fatal("expected distinct signed generations")
	}
	catalogBytes, err := second.source.Catalog(ctx, second.request.Generation)
	must(t, err)
	catalog, err := generation.VerifyCatalog(catalogBytes, second.source.Trust())
	must(t, err)
	if len(catalog.Kits) != 2 || len(second.request.Versions) != 1 {
		t.Fatal("expected a signed catalogue with two versions")
	}
	for _, kit := range catalog.Kits {
		if kit.Version != second.request.Versions[0] {
			second.request.Versions = []string{kit.Version}
			break
		}
	}
	// The newer version in the second fixture has distinct plaintext. A
	// mistaken read from the first bundle cannot satisfy the second check.
	secondContent := []byte("new retained plaintext")

	checkAppend := func(previous, next Profile, wantPreserved int) PresetAppendReceipt {
		t.Helper()
		receipt, err := AppendPresets(ctx, previous, next)
		must(t, err)
		if receipt.Added != 1 || int(receipt.Preserved) != wantPreserved ||
			receipt.PreviousScope != digest(previous) || receipt.Scope != digest(next) ||
			receipt.AppliedUnix <= 0 || int64(receipt.AppliedUnix) > time.Now().Unix() {
			t.Fatalf("unexpected append receipt: %+v", receipt)
		}
		return receipt
	}
	receipt := checkAppend(first.profile, next, 1)
	if stale, err := first.executor.Outcome(ctx, first.request); !errors.Is(err, ErrConflict) || stale != nil {
		t.Fatalf("stale open executor served a completed operation: %v", err)
	}
	fresh := first.request
	fresh.Operation = storage.Hash([]byte("operation from stale executor"))
	fresh.Binding = storage.Hash([]byte("binding from stale executor"))
	if _, err := first.executor.Restore(ctx, fresh, first.source, allowed); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale open executor accepted a fresh operation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(first.profile.Directory, "results", fresh.Operation)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stale executor left a result directory or another error: %v", err)
	}

	// Remove the synthetic recovery key and pass a wall-clock boundary before
	// replay. Issuing a new receipt would now change the application timestamp.
	must(t, os.Remove(first.profile.Presets[0].OwnerFile))
	if delay := time.Until(time.Unix(int64(receipt.AppliedUnix)+1, 0)); delay > 0 {
		time.Sleep(delay)
	}
	replay := checkAppend(first.profile, next, 1)
	if digest(replay) != digest(receipt) {
		t.Fatal("repeating the transition changed its historical receipt")
	}

	current, err := OpenExecutor(ctx, next, false)
	must(t, err)
	defer current.Close()
	checkHistorical := func(x *Executor, request Request, want Receipt, content []byte) {
		t.Helper()
		before, err := x.Outcome(ctx, request)
		must(t, err)
		if before == nil || digest(*before) != digest(want) {
			t.Fatal("historical recovery receipt was lost or rewritten")
		}
		readBundle(request, want, content)
	}
	checkHistorical(current, first.request, firstReceipt, first.original)
	substituted := first.request
	substituted.Preset = second.request.Preset
	if got, err := current.Outcome(ctx, substituted); !errors.Is(err, ErrConflict) || got != nil {
		t.Fatalf("preset substitution reopened an existing operation: %v", err)
	}
	secondReceipt, err := current.Restore(ctx, second.request, second.source, allowed)
	must(t, err)
	readBundle(second.request, secondReceipt, secondContent)

	third, final := independent("third", next)
	checkAppend(next, final, 2)
	if stale, err := current.Outcome(ctx, second.request); !errors.Is(err, ErrConflict) || stale != nil {
		t.Fatalf("the second profile remained live after a later append: %v", err)
	}
	must(t, os.Remove(next.Presets[1].OwnerFile))
	latest, err := OpenExecutor(ctx, final, false)
	must(t, err)
	defer latest.Close()
	if !latest.PresetDomain(third.request.Preset, final.Presets[2].Domain) {
		t.Fatal("the third preset is not enrolled in the active profile")
	}
	checkHistorical(latest, first.request, firstReceipt, first.original)
	checkHistorical(latest, second.request, secondReceipt, secondContent)
}
