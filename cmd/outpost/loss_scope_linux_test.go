package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLIReplicaLossAcrossMaterializedHolders(t *testing.T) {
	ctx, root := t.Context(), teststore.Root(t)
	must := func(err error) {
		t.Helper()
		containerMust(t, err)
	}
	owner, err := filekit.NewOwner()
	must(err)
	source, err := filekit.OpenStore(filepath.Join(root, "source"), owner, true)
	must(err)
	input := filepath.Join(root, "input")
	must(os.WriteFile(input, []byte("private payload one"), 0600))
	first, err := source.Backup(ctx, input, filekit.BackupOptions{Names: []string{"private/original"}})
	must(err)
	renamed, err := source.Backup(ctx, input, filekit.BackupOptions{
		File: first.File, Previous: first.Version, Names: []string{"private/переименование"},
	})
	must(err)
	must(os.WriteFile(input, []byte("private payload two"), 0600))
	other, err := source.Backup(ctx, input, filekit.BackupOptions{Names: []string{"private/other"}})
	must(err)
	payload := func(version string) string {
		t.Helper()
		d, err := source.VerifyVersion(ctx, version)
		must(err)
		if len(d.Blocks) != 1 {
			t.Fatal("expected one payload block")
		}
		return d.Blocks[0].Object.ID
	}
	shared, independent := payload(first.Version), payload(other.Version)
	if first.Version == renamed.Version || first.File != renamed.File || payload(renamed.Version) != shared || shared == independent {
		t.Fatal("expected two versions sharing a payload and one independent payload")
	}
	writer, signer := containerKey(t)
	maintenance, _ := containerKey(t)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("repository")), Epoch: 1, Writer: writer, Maintenance: maintenance}
	trustFile := filepath.Join(root, "trust.json")
	containerJSON(t, trustFile, trust)
	evidence := filepath.Join(root, "private evidence")
	must(os.Mkdir(evidence, 0700))
	left, right := filepath.Join(evidence, "левый"), filepath.Join(evidence, "правый")
	seal := func(dir string) string {
		t.Helper()
		must(os.Mkdir(dir, 0700))
		replica, err := generation.Open(dir, trust, true)
		must(err)
		id, err := generation.Seal(ctx, source, []string{first.Version, renamed.Version, other.Version}, replica, generation.Catalog{
			Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1,
		}, signer)
		must(err)
		must(replica.Close())
		return id
	}
	id := seal(left)
	if seal(right) != id {
		t.Fatal("holders did not materialize the same signed generation")
	}
	must(source.Close())
	corrupt := func(object string) {
		t.Helper()
		path := filepath.Join(right, "objects", object)
		raw, err := os.ReadFile(path)
		must(err)
		if len(raw) == 0 || storage.Hash(raw) != object {
			t.Fatal("expected an intact object before corruption")
		}
		raw[0] ^= 1 // Keep the length so that verification must check content.
		must(os.WriteFile(path, raw, 0600))
	}
	must(os.Remove(filepath.Join(left, "objects", shared)))
	corrupt(independent)

	a, b := storage.Hash([]byte("left")), storage.Hash([]byte("right"))
	scope := replicaLossInput{Format: replicaLossInputFormat, Exhaustive: true, Catalog: filepath.Join(left, "catalogs", id),
		Holders: []replicaLossHolder{{Holder: a, Directory: left}, {Holder: b, Directory: right}}}
	assess := func(name, state, code string, affected, unknown []generation.RecordedDamageVersion) {
		t.Helper()
		path, report := filepath.Join(root, name+"-scope.json"), filepath.Join(root, name+"-report.json")
		raw, err := json.Marshal(scope)
		must(err)
		must(writeNew(path, raw))
		digest := storage.Hash(raw)
		args := []string{"replica-loss-assess", "--input", path, "--sha256", digest, "--trust", trustFile, "--generation", id, "--output", report}
		before := lossEvidenceSnapshot(t, evidence)
		if state == "ALL_REQUIRED_OBJECTS_FOUND" {
			unsafe := slices.Clone(args)
			unsafe[len(unsafe)-1] = filepath.Join(right, "objects", "report.json")
			if _, err := run(ctx, unsafe); !errors.Is(err, errReplicaLossOutput) {
				t.Fatal("report destination in second holder was accepted")
			}
		}
		value, outcome := run(ctx, args)
		if !maps.Equal(before, lossEvidenceSnapshot(t, evidence)) {
			t.Fatal(name, "assessment changed the evidence")
		}
		if !scope.Exhaustive {
			if _, err := os.Lstat(report); !errors.Is(err, os.ErrNotExist) || !errors.Is(outcome, errReplicaLossInput) || value != nil {
				t.Fatal("non-exhaustive scope produced a result")
			}
			return
		}
		if code == "" {
			must(outcome)
		} else if got, status := failure(outcome); got != code || status != 4 {
			t.Fatal(name, "wrong assessment outcome", got, status)
		}
		saved, err := os.ReadFile(report)
		must(err)
		encoded, err := json.Marshal(value)
		must(err)
		if !bytes.Equal(saved, encoded) {
			t.Fatal(name, "saved report and command result differ")
		}
		for _, private := range []string{root, "private", "левый", "правый", "переименование"} {
			if bytes.Contains(saved, []byte(private)) {
				t.Fatal(name, "private data in assessment")
			}
		}
		var got struct {
			generation.LossAssessment
			ScopeSHA256 string    `json:"scopeSHA256"`
			ObservedAt  time.Time `json:"observedAt"`
		}
		must(json.Unmarshal(saved, &got))
		views := []generation.LossViewAssessment{{Holder: a, State: "CHECKPOINT_ADMITTED"}, {Holder: b, State: "CHECKPOINT_ADMITTED"}}
		if state == "UNKNOWN" {
			views[1].State = "UNAVAILABLE"
		}
		if got.Format != generation.LossAssessmentFormat || got.Scope != "DECLARED_MATERIALIZED_VIEWS" || got.Generation != id ||
			got.Domain != trust.Domain || got.Repository != trust.Repository || got.Epoch != trust.Epoch ||
			got.ScopeSHA256 != digest || got.ObservedAt.IsZero() || got.State != state || !slices.Equal(got.Views, views) ||
			!slices.Equal(got.Affected, affected) || !slices.Equal(got.UnknownVersions, unknown) {
			t.Fatal(name, "incorrect scope, holders or affected versions")
		}
	}

	versions := []generation.RecordedDamageVersion{{File: first.File, Version: first.Version}, {File: renamed.File, Version: renamed.Version}}
	if versions[0].Version > versions[1].Version {
		slices.Reverse(versions)
	}
	assess("union", "ALL_REQUIRED_OBJECTS_FOUND", "", nil, nil)
	scope.Holders[1].Directory = ""
	assess("offline", "UNKNOWN", "INCOMPLETE_OR_CORRUPT", nil, versions)
	scope.Holders[1].Directory = right
	must(os.Rename(right, right+"-offline"))
	assess("unreachable", "UNKNOWN", "INCOMPLETE_OR_CORRUPT", nil, versions)
	must(os.Rename(right+"-offline", right))
	corrupt(shared)
	scope.Exhaustive = false
	assess("partial", "", "", nil, nil)
	scope.Exhaustive = true
	assess("lost", "LOSS_CONFIRMED_IN_DECLARED_SCOPE", "UNRECOVERABLE_IN_DECLARED_SCOPE", versions, nil)
}

type lossEvidenceStamp struct {
	inode   uint64
	changed syscall.Timespec
	digest  string
}

// Exclude access times. Directory changes also catch temporary writes that
// would disappear from a comparison of the final object bytes alone.
func lossEvidenceSnapshot(t *testing.T, dir string) map[string]lossEvidenceStamp {
	t.Helper()
	out := make(map[string]lossEvidenceStamp)
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		stat := info.Sys().(*syscall.Stat_t)
		stamp := lossEvidenceStamp{inode: stat.Ino, changed: stat.Ctim}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			stamp.digest = storage.Hash(raw)
		}
		out[path] = stamp
		return nil
	})
	containerMust(t, err)
	return out
}
