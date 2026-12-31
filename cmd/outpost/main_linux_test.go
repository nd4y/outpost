package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

func TestCLISignsScopedMaintenancePermit(t *testing.T) {
	base := teststore.Root(t)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	trust := generation.Trust{Domain: storage.Hash([]byte("domain")), Repository: storage.Hash([]byte("repo")), Epoch: 2, Writer: make([]byte, ed25519.PublicKeySize), Maintenance: pub}
	permit := generation.Permit{Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch, Revision: 4, Operation: storage.Hash([]byte("operation")), Window: &generation.PermitWindow{Node: storage.Hash([]byte("node")), StartUnix: 100, ExpiresUnix: 500}}
	keyFile, input, output := filepath.Join(base, "maintenance.json"), filepath.Join(base, "permit.json"), filepath.Join(base, "signed.json")
	for path, value := range map[string]any{keyFile: map[string]any{"privateKey": key}, input: permit} {
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	args := []string{"maintenance-permit-sign", "--key", keyFile, "--input", input, "--output", output}
	if _, e = run(context.Background(), args); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(output)
	if e != nil {
		t.Fatal(e)
	}
	got, e := generation.VerifyPermit(raw, trust)
	if e != nil || got.Window == nil || *got.Window != *permit.Window || got.Operation != permit.Operation {
		t.Fatal("signed maintenance scope did not round trip", got, e)
	}
	if _, e = run(context.Background(), args); !errors.Is(e, os.ErrExist) {
		t.Fatal("signed permit was overwritten", e)
	}
}

func TestCLISourceProbeAndCapabilityErrors(t *testing.T) {
	ctx := context.Background()
	base := teststore.Root(t)
	source := filepath.Join(base, "источник с пробелами")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(base, "source-binding.json")
	args := []string{"source-probe", "--store", source, "--node", storage.Hash([]byte("origin")), "--output", out}
	if _, e := run(ctx, args); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(out)
	if e != nil {
		t.Fatal(e)
	}
	var b capture.TreeBinding
	if e = json.Unmarshal(raw, &b); e != nil || b.Path != source || b.Format != capture.TreeFormat {
		t.Fatal("invalid source binding", e)
	}
	if _, e = run(ctx, args); !errors.Is(e, os.ErrExist) {
		t.Fatal("probe overwritten", e)
	}
	names, e := os.ReadDir(source)
	if e != nil || len(names) != 0 {
		t.Fatal("probe modified source", e)
	}
	if code, exit := failure(sourceagent.ErrUnsupported); code != "CAPABILITY_UNAVAILABLE" || exit != 5 {
		t.Fatal(code, exit)
	}
	if code, exit := failure(capture.ErrCopies); code != "COPY_THRESHOLD_PENDING" || exit != 5 {
		t.Fatal(code, exit)
	}
}

func TestCLIVolumeProbeAndEnrollmentBindExactEmptyTarget(t *testing.T) {
	ctx := context.Background()
	base := teststore.Root(t)
	root := filepath.Join(base, "volume")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	probe := filepath.Join(base, "probe.json")
	binding := filepath.Join(base, "binding.json")
	node := storage.Hash([]byte("node"))
	if _, e := run(ctx, []string{"volume-probe", "--store", root, "--output", probe}); e != nil {
		t.Fatal(e)
	}
	args := []string{"volume-enroll", "--store", root, "--input", probe, "--node", node, "--epoch", "1", "--output", binding}
	if _, e := run(ctx, args); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(binding)
	if e != nil {
		t.Fatal(e)
	}
	var enrolled volume.Binding
	if e = json.Unmarshal(raw, &enrolled); e != nil || enrolled.Scope != node || enrolled.Epoch != 1 {
		t.Fatal("wrong binding", e)
	}
	state, e := enrolled.Open(ctx, filepath.Join(root, "worker"), true)
	if e != nil {
		t.Fatal(e)
	}
	state.Close()
	if _, e = run(ctx, args); e == nil {
		t.Fatal("overwrote binding")
	}
	if e = os.Remove(filepath.Join(root, volume.Sentinel)); e != nil {
		t.Fatal(e)
	}
	args[len(args)-1] = filepath.Join(base, "different-binding.json")
	if _, e = run(ctx, args); !errors.Is(e, volume.ErrUnavailable) {
		t.Fatal("missing marker reinitialized", e)
	}
}

func TestCLIRecoveryRejectsAmbiguousSelectorsBeforeOpeningInputs(t *testing.T) {
	id := storage.Hash([]byte("selection"))
	other := storage.Hash([]byte("another selection"))
	reject := func(args []string) {
		t.Helper()
		_, err := run(t.Context(), args)
		if code, status := failure(err); code != "INVALID_ARGUMENT" || status != 2 {
			t.Fatalf("%s accepted ambiguous or invalid arguments %v: %v", args[0], args[1:], err)
		}
	}
	for _, command := range []string{"restore-kit", "verify-kit"} {
		base := []string{command, "--key", "/unused/key", "--store", "/unused/kit", "--version", id}
		if command == "restore-kit" {
			base = append(base, "--output", "/unused/new")
		} else {
			reject(append(base, "--output", "/unused/new"))
		}
		for i := 1; i < len(base); i += 2 {
			reject(slices.Delete(slices.Clone(base), i, i+2))
			invalid := slices.Clone(base)
			invalid[i+1] = ""
			reject(invalid)
			invalid[i+1] = "relative"
			if base[i] == "--version" {
				invalid[i+1] = "A" + id[1:]
			}
			reject(invalid)
			reject(append(base, base[i], base[i+1]))
		}
		for _, extra := range [][]string{
			{"--version=" + other}, {"--input", "/unused/selection"}, {"--generation", id},
			{"--trust", "/unused/trust"}, {"--require-isolation", "--require-isolation=false"}, {"unexpected"},
		} {
			reject(append(base, extra...))
		}
	}
	for _, command := range []string{"restore-replica", "verify-replica", "restore-external", "audit-external", "list-replica", "list-external", "export-replica-kit", "export-external-kit"} {
		base := []string{command, "--output", "/unused"}
		cases := [][]string{
			{"--input="},
			{"--version="},
			{"--generation", id, "--generation", other},
			{"--require-isolation", "--require-isolation=false"},
			{"--version", "invalid"},
			{"--input", "first", "--input", "second"},
			{"--version", id, "--version", other},
			{"--input", "first", "--version", id},
			{"--version", id, "--input", "second"},
		}
		if command == "export-replica-kit" || command == "export-external-kit" {
			source := "--store"
			if command == "export-external-kit" {
				source = "--bootstrap"
			}
			base = append(base, source, "/unused", "--generation", id, "--key", "/unused", "--trust", "/unused")
			cases = append(cases, nil, []string{"--input", "selection"}, []string{"--version", "A" + id[1:]},
				[]string{"--version", id, "--min-free-bytes", "-1"}, []string{"--version", id, "--min-free-bytes", "18446744073709551616"},
				[]string{"--version", id, "--min-free-bytes", "1", "--min-free-bytes", "0"})
		} else if command != "restore-external" {
			cases = append(cases, []string{"--version", id})
		}
		if command == "audit-external" {
			cases = append(cases, []string{"--input", "selection"})
		}
		if command == "list-replica" || command == "list-external" {
			cases = append(cases, []string{"--output", "/another"}, []string{"--archive-plan", "plan", "--archive-plan-sha256", id})
		}
		for _, selectors := range cases {
			reject(append(base, selectors...))
		}
	}
}

func readPrivateRecoveryList(t *testing.T, path, id string, count int, result any) generation.RecoveryList {
	t.Helper()
	raw, err := json.Marshal(result)
	containerMust(t, err)
	var summary map[string]json.RawMessage
	containerMust(t, json.Unmarshal(raw, &summary))
	if len(summary) != 3 || string(summary["generation"]) != `"`+id+`"` ||
		string(summary["listed"]) != fmt.Sprint(count) || string(summary["metadataOnly"]) != "true" {
		t.Fatal("expected only the generation, count and metadata-only flag in the public result")
	}
	info, err := os.Lstat(path)
	containerMust(t, err)
	if info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		t.Fatal("listing must be a private regular file owned by the caller")
	}
	raw, err = os.ReadFile(path)
	containerMust(t, err)
	var listing generation.RecoveryList
	containerMust(t, json.Unmarshal(raw, &listing))
	if listing.Format != "outpost-recovery-list-1" || listing.Generation != id || len(listing.Entries) != count {
		t.Fatal("wrong recovery list format, generation or entry count")
	}
	return listing
}

func checkExportedKit(t *testing.T, path, id string, want generation.Kit, result any) {
	t.Helper()
	raw, err := json.Marshal(result)
	containerMust(t, err)
	var summary map[string]json.RawMessage
	containerMust(t, json.Unmarshal(raw, &summary))
	if len(summary) != 3 || string(summary["generation"]) != `"`+id+`"` ||
		string(summary["version"]) != `"`+want.Version+`"` || string(summary["exported"]) != "true" {
		t.Fatal("expected only the selected generation, version and export flag")
	}
	info, err := os.Lstat(path)
	containerMust(t, err)
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("kit directory is not private")
	}
	objects, err := fs.Glob(os.DirFS(path), "objects/*/*")
	containerMust(t, err)
	if len(objects) != len(want.Objects) {
		t.Fatal("kit includes a different set of dependencies")
	}
	check := func(name string, ref generation.Object) {
		t.Helper()
		info, err := os.Lstat(name)
		containerMust(t, err)
		data, err := os.ReadFile(name)
		containerMust(t, err)
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || len(data) != ref.Bytes || storage.Hash(data) != ref.ID {
			t.Fatal("kit does not contain an independent copy of the signed object")
		}
	}
	check(filepath.Join(path, "kit.json"), want.Root)
	for _, ref := range want.Objects {
		check(filepath.Join(path, "objects", ref.ID[:2], ref.ID), ref)
	}
}

func TestCLIRestoresMaterializedReplicaWithoutIndexOrSource(t *testing.T) {
	root := teststore.Root(t)
	ctx := context.Background()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	owner, e := filekit.NewOwner()
	must(e)
	writer, key, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	maintenance, _, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("repository")), Epoch: 1, Writer: writer, Maintenance: maintenance}
	sourceDir := filepath.Join(root, "source-cache")
	s, e := filekit.OpenStore(sourceDir, owner, true)
	must(e)
	input := filepath.Join(root, "input")
	must(os.WriteFile(input, []byte("independent whole replica"), 0600))
	stats, e := s.Backup(ctx, input, filekit.BackupOptions{Names: []string{"private/данные", "outside-alias"}})
	must(e)
	replicaDir := filepath.Join(root, "replica")
	must(os.Mkdir(replicaDir, 0700))
	replica, e := generation.Open(replicaDir, trust, true)
	must(e)
	id, e := generation.Seal(ctx, s, []string{stats.Version}, replica, generation.Catalog{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1}, key)
	must(e)
	must(s.Close())
	must(replica.Close())
	must(os.RemoveAll(sourceDir))
	must(os.Remove(input))
	must(os.Remove(filepath.Join(replicaDir, "state.json")))
	owner.SigningKey = nil
	ownerFile := filepath.Join(root, "recovery-owner.json")
	must(filekit.WriteOwner(ownerFile, owner))
	trustFile := filepath.Join(root, "public-trust.json")
	raw, e := json.Marshal(trust)
	must(e)
	must(os.WriteFile(trustFile, raw, 0600))
	selectionFile := filepath.Join(root, "selection.json")
	raw, e = json.Marshal(generation.RecoverySelection{Directory: "private"})
	must(e)
	must(os.WriteFile(selectionFile, raw, 0600))
	invalid := filepath.Join(root, "invalid-selection.json")
	rejected := filepath.Join(root, "rejected")
	for _, body := range []string{
		`null`, `{}`, `{"directory":""}`, `{"versions":[]}`, `{"versions":null}`,
		`{"Directory":"private"}`, `{"directory":"private","Directory":"outside"}`,
		`{"versions":["` + stats.Version + `"],"Versions":[],"directory":"private"}`,
		`{"versions":[null]}`, `{"versions":["bad"]}`,
		`{"versions":["` + stats.Version + `","` + stats.Version + `"]}`,
		`{"directory":"private","versions":[]}`, `{"directory":"private","directory":"outside"}`,
		`{"directory":"private"} {}`, `{"directory":"private","unknown":true}`,
		`{"versions":["` + stats.Version + `"],"versions":["` + stats.Version + `"]}`,
	} {
		must(os.WriteFile(invalid, []byte(body), 0600))
		for _, command := range []string{"restore-replica", "verify-replica", "restore-external", "list-replica", "list-external"} {
			target, path := "--store", replicaDir
			if command == "restore-external" || command == "list-external" {
				target, path = "--bootstrap", filepath.Join(root, "unused-reader")
			}
			_, err := run(ctx, []string{command, "--key", ownerFile, "--trust", trustFile, target, path,
				"--generation", id, "--input", invalid, "--output", rejected})
			if !errors.Is(err, errUsage) {
				t.Fatal("invalid selection was not rejected", command, body, err)
			}
			if _, err = os.Lstat(rejected); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid selection created output", command, body, err)
			}
		}
	}
	for _, body := range []string{
		`{ "directory": "private", "versions": ["` + stats.Version + `"] }`,
		`{ "versions": ["` + stats.Version + `"], "directory": "private" }`,
	} {
		got, err := decodeRecoverySelection([]byte(body))
		if err != nil || got.Directory != "private" || len(got.Versions) != 1 || got.Versions[0] != stats.Version {
			t.Fatal("combined selection changed", got, err)
		}
	}
	private := filepath.Join(root, "owner-lists")
	must(os.Mkdir(private, 0700))
	list := func(generationID, output string, flags ...string) (any, error) {
		args := []string{"list-replica", "--key", ownerFile, "--trust", trustFile, "--store", replicaDir,
			"--generation", generationID, "--output", output}
		return run(ctx, append(args, flags...))
	}
	full := filepath.Join(private, "all.json")
	summary, e := list(id, full)
	must(e)
	listing := readPrivateRecoveryList(t, full, id, 1, summary)
	entry := listing.Entries[0]
	if listing.Epoch != trust.Epoch || listing.Sequence != 1 || listing.SnapshotUnix != 1 || listing.ParentCheckpoint != "" ||
		entry.Kind != "file" || entry.File != stats.File || entry.Version != stats.Version || entry.Size != stats.SourceBytes ||
		len(entry.Names) != 2 || !slices.Contains(entry.Names, "private/данные") || !slices.Contains(entry.Names, "outside-alias") {
		t.Fatal("offline listing lost signed version metadata or a hardlink name")
	}
	filtered := filepath.Join(private, "selected.json")
	summary, e = list(id, filtered, "--input", selectionFile)
	must(e)
	match := readPrivateRecoveryList(t, filtered, id, 1, summary).Entries[0]
	if match.File != entry.File || match.Version != entry.Version || !slices.Equal(match.Names, []string{"private/данные"}) {
		t.Fatal("directory filter lost the selected version or exposed another alias")
	}
	savedList, e := os.ReadFile(full)
	must(e)
	if _, e = list(id, full, "--input", selectionFile); e == nil {
		t.Fatal("listing replaced an existing output")
	}
	after, e := os.ReadFile(full)
	must(e)
	if !bytes.Equal(savedList, after) {
		t.Fatal("refusal changed the private list")
	}
	refuseList := func(generationID, path string) {
		t.Helper()
		if _, err := list(generationID, path); err == nil {
			t.Fatal("unexpected listing success")
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed listing published private output", err)
		}
	}
	public := filepath.Join(root, "public")
	must(os.Mkdir(public, 0700))
	must(os.Chmod(public, 0755))
	refuseList(id, filepath.Join(public, "list.json"))
	refuseList(id, filepath.Join(private, "absent", "list.json"))
	refuseList(id, filepath.Join(replicaDir, "objects", "list.json"))
	out := filepath.Join(root, "restore")
	value, e := run(ctx, []string{"restore-replica", "--key", ownerFile, "--trust", trustFile, "--store", replicaDir, "--generation", id, "--input", selectionFile, "--output", out})
	must(e)
	receipt := value.(generation.RecoveryReceipt)
	if receipt.Restored.Files != 1 || receipt.Restored.Aliases != 0 || receipt.Generation != id || !receipt.CheckpointMatch {
		t.Fatal("incorrect receipt", receipt)
	}
	body, e := os.ReadFile(filepath.Join(out, "private/данные"))
	must(e)
	if string(body) != "independent whole replica" {
		t.Fatal("wrong content")
	}
	if _, e = os.Lstat(filepath.Join(out, "outside-alias")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unselected alias restored")
	}
	raw, e = json.Marshal(value)
	must(e)
	if bytes.Contains(raw, []byte("private")) || bytes.Contains(raw, []byte("данные")) {
		t.Fatal("private names in summary")
	}
	reportFile := filepath.Join(root, "verification.json")
	verifyArgs := []string{"verify-replica", "--key", ownerFile, "--trust", trustFile, "--store", replicaDir, "--generation", id, "--output", reportFile}
	versionsFile := filepath.Join(root, "versions.json")
	raw, e = json.MarshalIndent(generation.RecoverySelection{Versions: []string{stats.Version}}, "", "  ")
	must(e)
	must(os.WriteFile(versionsFile, raw, 0600))
	selected := append([]string(nil), verifyArgs...)
	selected[len(selected)-1] = filepath.Join(root, "selected-verification.json")
	value, e = run(ctx, append(selected, "--input", versionsFile))
	must(e)
	if got := value.(generation.ContentVerification); !got.Complete || len(got.Versions) != 1 || got.Versions[0].Version != stats.Version {
		t.Fatal("incorrect selected version", got)
	}
	value, e = run(ctx, verifyArgs)
	must(e)
	verified := value.(generation.ContentVerification)
	if !verified.Complete || !verified.WholeGeneration || len(verified.Versions) != 1 || verified.Versions[0].State != "DECRYPTED" {
		t.Fatal(verified)
	}
	saved, e := os.ReadFile(reportFile)
	must(e)
	for _, private := range []string{"private", "данные", "outside-alias", "independent whole replica"} {
		if bytes.Contains(saved, []byte(private)) {
			t.Fatal("private data in verification report")
		}
	}
	if _, e = run(ctx, verifyArgs); !errors.Is(e, os.ErrExist) {
		t.Fatal("overwrote existing verification", e)
	}
	catalogRaw, e := os.ReadFile(filepath.Join(replicaDir, "catalogs", id))
	must(e)
	catalog, e := generation.VerifyCatalog(catalogRaw, trust)
	must(e)
	kit := filepath.Join(private, "kit")
	export := func(version, dest string, extra ...string) (any, error) {
		args := []string{"export-replica-kit", "--key", ownerFile, "--trust", trustFile, "--store", replicaDir,
			"--generation", id, "--version", version, "--output", dest}
		return run(ctx, append(args, extra...))
	}
	refuseExport := func(version, dest string, extra ...string) error {
		t.Helper()
		_, err := export(version, dest, extra...)
		if _, statErr := os.Lstat(dest); err == nil || !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("invalid export did not fail before publication")
		}
		return err
	}
	if code, status := failure(refuseExport(entry.Version, kit, "--min-free-bytes", "18446744073709551615")); code != "CAPACITY_BLOCKED" || status != 6 {
		t.Fatal("export did not enforce the requested free space reserve", code, status)
	}
	if !errors.Is(refuseExport(entry.Version, kit, "--input", selectionFile), errUsage) {
		t.Fatal("export accepted a second selector")
	}
	refuseExport(storage.Hash([]byte("absent version")), kit)
	refuseExport(entry.Version, filepath.Join(public, "kit"))
	refuseExport(entry.Version, filepath.Join(replicaDir, "objects", "kit"))
	value, e = export(entry.Version, kit, "--min-free-bytes", "1")
	must(e)
	checkExportedKit(t, kit, id, catalog.Kits[0], value)
	if _, err := export(entry.Version, kit); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing kit was not protected", err)
	}
	if _, err := os.Lstat(filepath.Join(replicaDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("kit export reinitialized a missing index")
	}
	// A genuine signed catalog stored under the wrong checkpoint is insufficient.
	wrongID := storage.Hash([]byte("other generation"))
	wrongPath := filepath.Join(replicaDir, "catalogs", wrongID)
	must(os.WriteFile(wrongPath, catalogRaw, 0600))
	refuseList(wrongID, filepath.Join(private, "unknown.json"))
	must(os.Remove(wrongPath))
	must(os.Remove(filepath.Join(replicaDir, "objects", catalog.Kits[0].Root.ID)))
	refuseList(id, filepath.Join(private, "incomplete.json"))
	must(os.Rename(replicaDir, replicaDir+"-offline"))
	detached := filepath.Join(private, "restored")
	// The last selector matches the real kit. Silently accepting it would
	// verify or publish the wrong version for the original request.
	for _, command := range []string{"verify-kit", "restore-kit"} {
		args := []string{command, "--key", ownerFile, "--store", kit, "--version", storage.Hash([]byte("absent version")), "--version=" + entry.Version}
		if command == "restore-kit" {
			args = append(args, "--output", detached)
		}
		if _, err := run(ctx, args); !errors.Is(err, errUsage) {
			t.Fatal(command, "did not reject conflicting versions", err)
		}
		if _, err := os.Lstat(detached); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("conflicting selectors published a result", err)
		}
	}
	value, e = run(ctx, []string{"verify-kit", "--key", ownerFile, "--store", kit, "--version=" + entry.Version, "--require-isolation=false"})
	must(e)
	if value.(map[string]any)["version"] != entry.Version {
		t.Fatal("verified a different detached version")
	}
	_, e = run(ctx, []string{"restore-kit", "--key", ownerFile, "--store", kit, "--version", entry.Version, "--output", detached})
	must(e)
	restored, e := os.ReadFile(filepath.Join(detached, "private/данные"))
	must(e)
	a, e := os.Stat(filepath.Join(detached, "private/данные"))
	must(e)
	b, e := os.Stat(filepath.Join(detached, "outside-alias"))
	must(e)
	if !bytes.Equal(restored, body) || !os.SameFile(a, b) {
		t.Fatal("detached kit lost the original file or one of its names")
	}
	must(os.Rename(replicaDir+"-offline", replicaDir))
	verifyArgs[len(verifyArgs)-1] = filepath.Join(root, "failed-verification.json")
	value, e = run(ctx, verifyArgs)
	if !errors.Is(e, generation.ErrIncomplete) {
		t.Fatal("missing kit verified", e)
	}
	if _, status := failure(e); status != 4 {
		t.Fatal("partial verification returned success", status)
	}
	failed, e := os.ReadFile(verifyArgs[len(verifyArgs)-1])
	must(e)
	if e = json.Unmarshal(failed, &verified); e != nil || verified.Complete || verified.Versions[0].State != "UNREADABLE" {
		t.Fatal("missing failure report", e)
	}

	scopePath := filepath.Join(root, "loss-scope.json")
	lossReport := filepath.Join(root, "loss-report.json")
	scope, e := json.Marshal(replicaLossInput{
		Format: replicaLossInputFormat, Exhaustive: true,
		Catalog: filepath.Join(replicaDir, "catalogs", id),
		Holders: []replicaLossHolder{{Holder: storage.Hash([]byte("fixture holder")), Directory: replicaDir}},
	})
	must(e)
	must(os.WriteFile(scopePath, scope, 0600))
	scopeHash := storage.Hash(scope)
	lossArgs := []string{"replica-loss-assess", "--input", scopePath, "--sha256", scopeHash, "--trust", trustFile, "--generation", id, "--output", lossReport}
	insideArgs := append([]string(nil), lossArgs...)
	insideOutput := filepath.Join(replicaDir, "objects", "unsafe-report.json")
	insideArgs[len(insideArgs)-1] = insideOutput
	if _, e = run(ctx, insideArgs); !errors.Is(e, errReplicaLossOutput) {
		t.Fatal("report destination inside evidence was accepted", e)
	}
	if _, e = os.Lstat(insideOutput); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("assessment wrote into evidence", e)
	}
	unsupported := append(append([]string(nil), lossArgs...), "--version", stats.Version)
	if _, e = run(ctx, unsupported); !errors.Is(e, errUsage) {
		t.Fatal("unhandled partial scope flag was accepted", e)
	}
	_, e = run(ctx, lossArgs)
	if code, status := failure(e); code != "UNRECOVERABLE_IN_DECLARED_SCOPE" || status != 4 {
		t.Fatal("unexpected loss outcome", code, status, e)
	}
	data, e := os.ReadFile(lossReport)
	must(e)
	var assessed struct {
		generation.LossAssessment
		ScopeSHA256 string `json:"scopeSHA256"`
	}
	must(json.Unmarshal(data, &assessed))
	if assessed.ScopeSHA256 != scopeHash || assessed.Generation != id || len(assessed.Affected) != 1 ||
		assessed.Affected[0].Version != stats.Version || bytes.Contains(data, []byte(replicaDir)) {
		t.Fatal("incorrect scoped loss report")
	}
	_, e = run(ctx, lossArgs)
	if !errors.Is(e, errReplicaLossOutput) {
		t.Fatal("existing loss report was not protected", e)
	}
}

func TestCLIVerifiesFrozenIndependentV1Kit(t *testing.T) {
	root := teststore.Root(t)
	base, e := filepath.Abs("../../internal/filekit/testdata/v1")
	if e != nil {
		t.Fatal(e)
	}
	raw := teststore.PublicV1Owner()
	key := filepath.Join(root, "recovery.json")
	if e = os.WriteFile(key, raw, 0600); e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile(filepath.Join(base, "manifest.fixture"))
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct{ Version string }
	if e = json.Unmarshal(raw, &fixture); e != nil {
		t.Fatal(e)
	}
	kit := filepath.Join(root, "kit")
	if e = os.CopyFS(kit, os.DirFS(filepath.Join(base, "kit"))); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(kit, "root.fixture"), filepath.Join(kit, "kit.json")); e != nil {
		t.Fatal(e)
	}
	value, e := run(context.Background(), []string{"verify-kit", "--key", key, "--store", kit, "--version", fixture.Version})
	if e != nil {
		t.Fatal(e)
	}
	result := value.(map[string]any)
	if result["version"] != fixture.Version || result["fileKitFormat"] != filekit.Format || result["aliases"] != 2 {
		t.Fatal("wrong reference result", result)
	}
	encoded, _ := json.Marshal(value)
	if bytes.Contains(encoded, []byte("старый файл")) {
		t.Fatal("plaintext path in shared result")
	}
}

func TestCLIConfigSigningAndNoOverwriteWithUnicodePaths(t *testing.T) {
	root := teststore.Root(t)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	private := filepath.Join(root, "ключ владельца.json")
	raw, _ := json.Marshal(map[string]any{"privateKey": key})
	if e = os.WriteFile(private, raw, 0600); e != nil {
		t.Fatal(e)
	}
	node := storage.Hash([]byte("node"))
	config := control.Config{Format: control.Format, Node: node, Revision: 1, NotBefore: 1, ExpiresUnix: 4102444800, Limits: control.Limits{Parallel: 1, AttemptMillis: 1000, PollSeconds: 1, CapacityBytes: 1 << 30, ReserveBytes: 1 << 28, SpoolBytes: 1 << 26, TelemetryBytes: 1 << 20}}
	// Unknown recipients and absent registry entries cannot be signed even by an owner.
	input := filepath.Join(root, "input.json")
	raw, _ = json.Marshal(config)
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	output := filepath.Join(root, "signed.json")
	args := []string{"config-sign", "--key", private, "--input", input, "--output", output}
	if _, e = run(context.Background(), args); e == nil {
		t.Fatal("signed unknown node")
	}
	if _, e = os.Stat(output); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("failed signing published an output")
	}
	config.Nodes = []policy.Node{{ID: node, Class: "trusted"}}
	raw, _ = json.Marshal(config)
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = run(context.Background(), args); e != nil {
		t.Fatal(e)
	}
	signed, e := os.ReadFile(output)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = control.Verify(signed, pub, node); e != nil {
		t.Fatal(e)
	}
	// A second signing command must not replace an already distributed result.
	config.Revision++
	raw, _ = json.Marshal(config)
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = run(context.Background(), args); !errors.Is(e, os.ErrExist) {
		t.Fatal("overwrote signed output")
	}
	got, e := os.ReadFile(output)
	if e != nil || string(got) != string(signed) {
		t.Fatal("existing signed output changed")
	}
}
func TestCLIStableErrorsDoNotExposeSensitivePaths(t *testing.T) {
	for _, test := range []struct {
		err  error
		code string
		exit int
	}{{errUsage, "INVALID_ARGUMENT", 2}, {generation.ErrUpgradeRequired, "UPGRADE_REQUIRED", 5}, {errors.Join(generation.ErrIncomplete, generation.ErrUpgradeRequired), "UPGRADE_REQUIRED", 5}, {worker.ErrDenied, "DENIED", 3}, {control.ErrRollback, "CONFLICT", 5}, {worker.ErrCapacity, "CAPACITY_BLOCKED", 6}, {context.Canceled, "CANCELED", 130}, {&os.PathError{Op: "open", Path: "private/source/name", Err: os.ErrNotExist}, "UNAVAILABLE", 7}} {
		code, exit := failure(test.err)
		if code != test.code || exit != test.exit {
			t.Fatalf("wrong public error %s %d", code, exit)
		}
	}
	for _, args := range [][]string{{"unknown"}, {"worker-run", "--unexpected", "secret"}, {"worker-status", "extra"}} {
		if _, e := run(context.Background(), args); !errors.Is(e, errUsage) {
			t.Fatal("invalid command accepted")
		}
	}
}

func TestCLIPrimaryIngressReadbackFlagIsScopedToSourceStatus(t *testing.T) {
	for _, command := range []string{"source-run", "source-next", "worker-status"} {
		if _, err := run(t.Context(), []string{command, "--primary-ingress-readback"}); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected flag acceptance for %s: %v", command, err)
		}
	}
}

// The short path exercises run. Supplying the pinned flow reader exercises
// a fresh process on each attempt. Network isolation belongs to the runner.
func TestCLIWholeReplicaAndDetachedKitAfterPayloadLoss(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		containerMust(t, err)
	}
	source, offline, detached := teststore.Root(t), teststore.Root(t), teststore.Root(t)
	tree := filepath.Join(source, "tree")
	const first, second = "folder/данные с пробелом", "folder/other"
	body := []byte("first independent payload")
	other := []byte("another independent payload")
	must(os.MkdirAll(filepath.Join(tree, "folder"), 0700))
	original := filepath.Join(tree, first)
	must(os.WriteFile(original, body, 0600))
	must(os.WriteFile(filepath.Join(tree, second), other, 0600))
	must(os.Link(original, filepath.Join(tree, "alias")))
	must(os.Symlink(second, filepath.Join(tree, "link")))
	// A named-user ACL sets the effective group mask to read-only.
	acl := make([]byte, 44)
	binary.LittleEndian.PutUint32(acl, 2)
	for i, entry := range [][3]uint32{{1, 6, ^uint32(0)}, {2, 4, uint32(os.Getuid() + 1)}, {4, 4, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		p := acl[4+i*8:]
		binary.LittleEndian.PutUint16(p, uint16(entry[0]))
		binary.LittleEndian.PutUint16(p[2:], uint16(entry[1]))
		binary.LittleEndian.PutUint32(p[4:], entry[2])
	}
	attrs := map[string][]byte{"system.posix_acl_access": acl, "user.outpost-test": []byte("retained attribute")}
	for name, value := range attrs {
		must(syscall.Setxattr(original, name, value, 0))
	}
	stamp := time.Unix(1700000000, 123456789)
	must(os.Chtimes(original, stamp, stamp))
	must(os.Chtimes(filepath.Join(tree, second), stamp, stamp))
	must(os.Chmod(filepath.Join(tree, "folder"), 0750))
	must(os.Chtimes(filepath.Join(tree, "folder"), stamp, stamp))

	owner, err := filekit.NewOwner()
	must(err)
	writer, signer := containerKey(t)
	maintenance, _ := containerKey(t)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("offline")), Epoch: 1, Writer: writer, Maintenance: maintenance}
	cache, err := filekit.OpenStore(filepath.Join(source, "cache"), owner, true)
	must(err)
	root, err := os.OpenRoot(tree)
	must(err)
	var versions []string
	// Catalogs sort by opaque file ID. Lose the last file's payload after
	// earlier entries have already been written into the temporary tree.
	for i, name := range []string{"folder", first, "link", second} {
		names := []string{name}
		if name == first {
			names = append(names, "alias")
		}
		stats, err := cache.BackupEntry(ctx, root, name, filekit.BackupOptions{Names: names, File: fmt.Sprintf("%064x", i+1)})
		must(err)
		versions = append(versions, stats.Version)
	}
	must(root.Close())
	last, err := cache.VerifyVersion(ctx, versions[3])
	must(err)
	if len(last.Blocks) != 1 {
		t.Fatal("expected a single payload block")
	}
	kit := filepath.Join(detached, "kit")
	must(cache.Export(ctx, versions[1], kit))
	store := filepath.Join(source, "replica")
	must(os.Mkdir(store, 0700))
	replica, err := generation.Open(store, trust, true)
	must(err)
	id, err := generation.Seal(ctx, cache, versions, replica, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1,
	}, signer)
	must(err)
	must(replica.Close())
	must(cache.Close())
	owner.SigningKey = nil
	key, trustFile := filepath.Join(offline, "owner.json"), filepath.Join(offline, "trust.json")
	must(filekit.WriteOwner(key, owner))
	containerJSON(t, trustFile, trust)
	mirror := filepath.Join(offline, "immutable")
	must(os.Mkdir(mirror, 0700))
	for _, category := range []string{"catalogs", "objects"} {
		must(os.Rename(filepath.Join(store, category), filepath.Join(mirror, category)))
	}
	must(os.RemoveAll(source))

	target := filepath.Join(offline, "outputs")
	must(os.Mkdir(target, 0700))
	out := filepath.Join(target, "whole")
	args := []string{"restore-replica", "--key", key, "--trust", trustFile, "--store", mirror, "--generation", id, "--output", out}
	object := filepath.Join(mirror, "objects", last.Blocks[0].Object.ID)
	raw, err := os.ReadFile(object)
	must(err)
	must(os.Remove(object))
	offlineReader(t, offline, nil, args...)
	entries, err := os.ReadDir(target)
	must(err)
	if len(entries) != 0 {
		t.Fatal("missing payload left published or staged output")
	}
	must(os.WriteFile(object, raw, 0600))
	var receipt generation.RecoveryReceipt
	offlineReader(t, offline, &receipt, args...)
	want := filekit.RecoverySummary{Files: 2, Directories: 1, Aliases: 1, Symlinks: 1, Bytes: int64(len(body) + len(other))}
	if receipt.Generation != id || !receipt.CheckpointMatch || receipt.Restored != want {
		t.Fatal("incomplete generation receipt", receipt)
	}
	if _, err := os.Lstat(filepath.Join(mirror, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("offline recovery unexpectedly required an index", err)
	}
	checkMetadata := func(path string, mode os.FileMode) os.FileInfo {
		t.Helper()
		info, err := os.Lstat(path)
		must(err)
		stat := info.Sys().(*syscall.Stat_t)
		if info.Mode() != mode || !info.ModTime().Equal(stamp) || stat.Uid != uint32(os.Getuid()) || stat.Gid != uint32(os.Getgid()) {
			t.Fatal("restored ownership, permissions or timestamp changed")
		}
		return info
	}
	checkFirst := func(dir string) {
		t.Helper()
		file := filepath.Join(dir, first)
		info := checkMetadata(file, 0640)
		alias, err := os.Lstat(filepath.Join(dir, "alias"))
		must(err)
		got, err := os.ReadFile(file)
		must(err)
		if !bytes.Equal(got, body) || !os.SameFile(info, alias) {
			t.Fatal("file content or hardlink identity changed")
		}
		for name, value := range attrs {
			got := make([]byte, len(value))
			n, err := syscall.Getxattr(file, name, got)
			must(err)
			if !bytes.Equal(got[:n], value) {
				t.Fatal("file attribute changed", name)
			}
		}
	}
	checkFirst(out)
	checkMetadata(filepath.Join(out, "folder"), os.ModeDir|0750)
	checkMetadata(filepath.Join(out, second), 0600)
	link, err := os.Readlink(filepath.Join(out, "link"))
	must(err)
	got, err := os.ReadFile(filepath.Join(out, second))
	must(err)
	if link != second || !bytes.Equal(got, other) {
		t.Fatal("symlink or second payload changed")
	}

	// Leave only the previously exported kit and the read-only owner key.
	detachedKey := filepath.Join(detached, "owner.json")
	must(os.Rename(key, detachedKey))
	must(os.RemoveAll(offline))
	selected := filepath.Join(detached, "restored")
	var kitReceipt struct{ Version string }
	offlineReader(t, detached, &kitReceipt, "restore-kit", "--key", detachedKey, "--store", kit, "--version", versions[1], "--output", selected)
	if kitReceipt.Version != versions[1] {
		t.Fatal("wrong detached version")
	}
	checkFirst(selected)
	if _, err := os.Lstat(filepath.Join(selected, second)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("detached recovery included another payload", err)
	}
	if digest := os.Getenv("OUTPOST_FLOW_CURRENT_SHA256"); digest != "" {
		t.Logf("offline reader revision=%s sha256=%s restored whole generation and detached kit after rejecting missing payload", os.Getenv("OUTPOST_FLOW_REVISION"), digest)
	} else {
		t.Log("in-process recovery only, no independent reader selected")
	}
}

func offlineReader(t *testing.T, dir string, result any, args ...string) string {
	t.Helper()
	reader := os.Getenv("OUTPOST_FLOW_CURRENT_CLI")
	hash, revision := os.Getenv("OUTPOST_FLOW_CURRENT_SHA256"), os.Getenv("OUTPOST_FLOW_REVISION")
	if reader == "" && hash == "" && revision == "" {
		value, err := run(t.Context(), args)
		if result == nil {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("expected missing payload", err)
			}
			return ""
		}
		containerMust(t, err)
		raw, err := json.Marshal(value)
		containerMust(t, err)
		containerMust(t, json.Unmarshal(raw, result))
		return ""
	}
	rev, err := hex.DecodeString(revision)
	resolved, pathErr := filepath.EvalSymlinks(reader)
	if pathErr != nil || resolved != reader || !filepath.IsAbs(reader) || !storage.ID(hash) || err != nil || len(rev) != 20 {
		t.Fatal("incomplete offline reader identity")
	}
	image, err := os.ReadFile(reader)
	containerMust(t, err)
	if storage.Hash(image) != hash {
		t.Fatal("incorrect executable digest")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, reader, args...)
	cmd.Dir, cmd.Env = dir, []string{"HOME=" + dir, "TMPDIR=" + dir}
	raw, err := cmd.Output()
	if result == nil {
		var exit *exec.ExitError
		var denied struct {
			Format string
			Error  struct {
				Code     string
				ExitCode int
			}
		}
		if !errors.As(err, &exit) || len(raw) != 0 || json.Unmarshal(exit.Stderr, &denied) != nil ||
			denied.Format != "outpost-cli-1" || denied.Error.ExitCode != exit.ExitCode() ||
			!(denied.Error.Code == "INCOMPLETE_OR_CORRUPT" && exit.ExitCode() == 4 ||
				denied.Error.Code == "UNAVAILABLE" && exit.ExitCode() == 7) {
			t.Fatal("offline reader did not return a recovery failure", err)
		}
		return denied.Error.Code
	}
	containerMust(t, err)
	var envelope struct {
		Format, Revision string
		Result           json.RawMessage
	}
	containerMust(t, json.Unmarshal(raw, &envelope))
	if envelope.Format != "outpost-cli-1" || envelope.Revision != revision {
		t.Fatal("wrong reader revision or command format")
	}
	containerMust(t, json.Unmarshal(envelope.Result, result))
	return ""
}
