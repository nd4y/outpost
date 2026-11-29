package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
	must(os.Remove(filepath.Join(replicaDir, "objects", catalog.Kits[0].Root.ID)))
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
	}{{errUsage, "INVALID_ARGUMENT", 2}, {worker.ErrDenied, "DENIED", 3}, {control.ErrRollback, "CONFLICT", 5}, {worker.ErrCapacity, "CAPACITY_BLOCKED", 6}, {context.Canceled, "CANCELED", 130}, {&os.PathError{Op: "open", Path: "private/source/name", Err: os.ErrNotExist}, "UNAVAILABLE", 7}} {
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
