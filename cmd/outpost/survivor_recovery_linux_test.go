package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestCLIRecoveryFromComplementaryReaders(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			checkCLIRecoveryFromComplementaryReaders(t, kind)
		})
	}
	if !t.Failed() {
		t.Log("COMPLEMENTARY_RECOVERY_PASS")
	}
}

func checkCLIRecoveryFromComplementaryReaders(t *testing.T, kind string) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	f := newExternalLossTestFixture(t, ctx, kind)
	must := func(err error) {
		t.Helper()
		containerMust(t, err)
	}
	scope := f.scope
	firstReader := scope.Readers[0]
	scope.Readers = append(slices.Clone(scope.Readers), f.second)
	scopeFile, digest := f.writeJSON(t, "restore-scope.json", scope)
	owner, err := f.owner.RecoveryMaterial()
	must(err)
	ownerFile := filepath.Join(f.root, "read-only-owner.json")
	must(filekit.WriteOwner(ownerFile, owner))
	if f.selectedRootPart == f.sharedPart {
		t.Fatal("expected a separate encrypted root and shared data part")
	}
	must(os.Remove(filepath.Join(f.evidence, "objects", f.sharedID)))
	must(os.Remove(f.selectedRootPart))

	writes, emptyWrites := f.cloud.Snapshot().Writes, f.empty.Snapshot().Writes
	requests := func() int { return f.cloud.Snapshot().Requests + f.empty.Snapshot().Requests }
	names := func() []string {
		t.Helper()
		entries, err := os.ReadDir(f.root)
		must(err)
		out := make([]string, len(entries))
		for i, entry := range entries {
			out[i] = entry.Name()
		}
		return out
	}
	runRestore := func(args []string, wantHTTP bool) (any, error) {
		t.Helper()
		local := lossEvidenceSnapshot(t, f.evidence)
		before := requests()
		gets := f.readerGET.Load()
		value, err := run(ctx, args)
		delta := requests() - before
		if (delta > 0) != wantHTTP || int64(delta) != f.readerGET.Load()-gets || f.readerWrites.Load() != 0 ||
			!maps.Equal(writes, f.cloud.Snapshot().Writes) || !maps.Equal(emptyWrites, f.empty.Snapshot().Writes) ||
			!maps.Equal(local, lossEvidenceSnapshot(t, f.evidence)) {
			t.Fatal("restore changed source evidence or made unexpected external requests")
		}
		return value, err
	}
	selection := []string{"--generation", f.id, "--trust", f.trustFile, "--key", ownerFile, "--version", f.selectedVersion}
	withOutput := func(base []string, out string) []string {
		args := append(slices.Clone(base), selection...)
		return append(args, "--output", out)
	}
	complementary := func(path, digest, out string) []string {
		return withOutput([]string{"restore-external", "--bootstrap", path, "--scope-sha256", digest}, out)
	}
	reject := func(args []string, out string, wantHTTP bool) {
		t.Helper()
		before := names()
		_, err := runRestore(args, wantHTTP)
		if err == nil {
			t.Fatal("restore accepted incomplete data or an invalid request")
		}
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed restore left a destination")
		}
		if !slices.Equal(names(), before) {
			t.Fatal("failed restore left a new file or staging directory")
		}
	}

	// A declared target may lose access while another still carries
	// the required pack. Never weaken the digest check on the profile.
	unavailable, err := readExternalReader(f.second.Profile)
	must(err)
	unavailable.CredentialFile = filepath.Join(f.root, "missing-reader-credential.json")
	unavailableFile, unavailableDigest := f.writeJSON(t, "offline-profile.json", unavailable)
	offline := f.second
	offline.Profile, offline.SHA256 = unavailableFile, unavailableDigest
	partial := scope
	partial.Readers = []externalLossFixtureReader{offline, firstReader}
	partialFile, partialDigest := f.writeJSON(t, "partial-scope.json", partial)
	fallback := filepath.Join(f.root, "fallback-result")
	_, err = runRestore(complementary(partialFile, partialDigest, fallback), true)
	must(err)
	fallbackBytes, err := os.ReadFile(filepath.Join(fallback, externalLossSelectedPath))
	must(err)
	if !bytes.Equal(fallbackBytes, []byte(externalLossSelectedBytes)) {
		t.Fatal("unavailable first reader hid the admitted copy")
	}
	partial.Readers = []externalLossFixtureReader{offline}
	offlineScope, offlineDigest := f.writeJSON(t, "offline-scope.json", partial)
	report := filepath.Join(f.root, "offline-assessment.json")
	_, err = runRestore([]string{"replica-loss-check-external", "--input", offlineScope, "--sha256", offlineDigest, "--trust", f.trustFile, "--generation", f.id, "--output", report}, false)
	if !errors.Is(err, generation.ErrIncomplete) {
		t.Fatalf("unavailable reader must be inconclusive: %v", err)
	}
	data, err := os.ReadFile(report)
	must(err)
	var assessment generation.LossAssessment
	must(json.Unmarshal(data, &assessment))
	if assessment.State != "UNKNOWN" || len(assessment.UnknownVersions) == 0 || len(assessment.Affected) != 0 {
		t.Fatal("unavailable reader reported permanent loss")
	}
	out := filepath.Join(f.root, "local-only")
	reject(complementary(scopeFile, storage.Hash([]byte("other scope")), out), out, false)
	reject(append(complementary(scopeFile, digest, out), "--scope-sha256", digest), out, false)
	reject(append(complementary(scopeFile, digest, out), "--archive-plan", scopeFile, "--archive-plan-sha256", digest), out, false)
	reject(withOutput([]string{"restore-replica", "--store", f.evidence}, out), out, false)
	out = filepath.Join(f.root, "external-only")
	reject(withOutput([]string{"restore-external", "--bootstrap", firstReader.Profile}, out), out, true)
	out = filepath.Join(f.root, "second-external-only")
	reject(withOutput([]string{"restore-external", "--bootstrap", f.second.Profile}, out), out, true)

	bad := scope
	bad.Readers = slices.Clone(scope.Readers)
	bad.Readers[1].SHA256 = storage.Hash([]byte("not the exact second profile"))
	badFile, badDigest := f.writeJSON(t, "bad-second-reader.json", bad)
	out = filepath.Join(f.root, "bad-second-reader-output")
	reject(complementary(badFile, badDigest, out), out, false)

	out = filepath.Join(f.evidence, "objects", "unsafe-output")
	reject(complementary(scopeFile, digest, out), out, false)
	existing := filepath.Join(f.root, "existing-output")
	must(os.Mkdir(existing, 0700))
	sentinel := filepath.Join(existing, "original")
	keep := []byte("existing local result")
	must(os.WriteFile(sentinel, keep, 0600))
	beforeExisting := lossEvidenceSnapshot(t, existing)
	if _, err := runRestore(complementary(scopeFile, digest, existing), false); err == nil {
		t.Fatal("restore accepted an existing destination")
	}
	if !maps.Equal(beforeExisting, lossEvidenceSnapshot(t, existing)) {
		t.Fatal("restore changed an existing destination")
	}

	out = filepath.Join(f.root, "selected-version")
	result, err := runRestore(complementary(scopeFile, digest, out), true)
	must(err)
	encoded, err := json.Marshal(result)
	must(err)
	var receipt generation.RecoveryReceipt
	must(json.Unmarshal(encoded, &receipt))
	if !receipt.CheckpointMatch || receipt.Generation != f.id || receipt.Restored.Files != 1 {
		t.Fatal("union did not recover the selected version")
	}
	got, err := os.ReadFile(filepath.Join(out, externalLossSelectedPath))
	must(err)
	if !bytes.Equal(got, []byte(externalLossSelectedBytes)) {
		t.Fatal("recovered bytes differ from the selected version")
	}
	entries, err := os.ReadDir(filepath.Join(out, "private"))
	must(err)
	if len(entries) != 1 || entries[0].Name() != filepath.Base(externalLossSelectedPath) {
		t.Fatal("restore included a name from another version")
	}

	content, err := os.ReadFile(f.sharedPart)
	must(err)
	if len(content) == 0 {
		t.Fatal("fixture part unexpectedly empty")
	}
	must(os.Remove(f.sharedPart))
	out = filepath.Join(f.root, "missing-everywhere")
	reject(complementary(scopeFile, digest, out), out, true)
	content[0] ^= 1
	must(os.WriteFile(f.sharedPart, content, 0600))
	out = filepath.Join(f.root, "damaged-everywhere")
	reject(complementary(scopeFile, digest, out), out, true)
}
