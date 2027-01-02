package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

func TestCLIReplicaConflictStatusReadsEnrolledDomain(t *testing.T) {
	ctx := t.Context()
	formats, err := run(ctx, []string{"version"})
	containerMust(t, err)
	version := formats.(map[string]any)
	readers, err := json.Marshal(version["replicaStateRead"])
	containerMust(t, err)
	if version["replicaState"] != generation.StateFormat || string(readers) != `["outpost-replica-state-2","outpost-replica-state-3","outpost-replica-state-4","outpost-replica-state-5","outpost-replica-state-6"]` {
		t.Fatal("CLI does not separate initial and readable replica formats")
	}
	dir, bootstrap, b, meta, writer := enrolledReplicaFixture(t)

	args := []string{"worker-replica-conflict-status", "--bootstrap", bootstrap, "--domain", meta.Trust.Domain}
	help, err := run(ctx, []string{"help"})
	containerMust(t, err)
	encoded, err := json.Marshal(help)
	containerMust(t, err)
	if !bytes.Contains(encoded, []byte(args[0]+" --bootstrap FILE --domain DOMAIN_ID")) {
		t.Fatal("missing local conflict status usage")
	}
	if _, err = run(ctx, append(args, "--generation", storage.Hash([]byte("unrelated")))); !errors.Is(err, errUsage) {
		t.Fatal("accepted a generation selector for domain status", err)
	}
	if _, err = run(ctx, args); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing index presented as conflict-free", err)
	}
	check := func(expected string) {
		t.Helper()
		value, err := run(ctx, args)
		containerMust(t, err)
		raw, err := json.Marshal(value)
		containerMust(t, err)
		if string(raw) != expected {
			t.Fatal("unexpected local conflict status or disclosure of extra fields")
		}
	}
	path := filepath.Join(worker.DomainDirectory(b.Directory, meta.Trust), "replica")
	containerMust(t, os.MkdirAll(path, 0700))
	r, err := generation.Open(path, meta.Trust, true)
	containerMust(t, err)
	defer r.Close()
	check(`{"format":"outpost-replica-conflict-status-1","state":"NO_CONFLICT_RECORDED"}`)
	owner, err := filekit.ReadOwner(filepath.Join(dir, "recovery-private/owner.json"))
	containerMust(t, err)
	source, err := filekit.OpenStore(filepath.Join(dir, "source-store"), owner, false)
	containerMust(t, err)
	defer source.Close()
	catalog := generation.Catalog{Format: generation.Format, Domain: meta.Trust.Domain, Repository: meta.Trust.Repository, Epoch: meta.Trust.Epoch, Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat}
	id, err := generation.Seal(ctx, source, []string{meta.Version}, r, catalog, writer)
	containerMust(t, err)
	raw, err := r.Catalog(ctx, id)
	containerMust(t, err)
	catalog, err = generation.VerifyCatalog(raw, meta.Trust)
	containerMust(t, err)
	catalog.Policy++
	alternate, err := generation.SignCatalog(catalog, writer)
	containerMust(t, err)
	if _, err = r.Begin(ctx, alternate); !errors.Is(err, generation.ErrConflict) {
		t.Fatal("accepted two catalogs for one sequence", err)
	}
	check(`{"format":"outpost-replica-conflict-status-1","state":"CONFLICT","sequence":1}`)
}

func enrolledReplicaFixture(t *testing.T) (string, string, worker.Bootstrap, containerFixture, ed25519.PrivateKey) {
	t.Helper()
	ctx := t.Context()
	dir := filepath.Join(teststore.Root(t), "conflict-reader")
	writeContainerFixture(t, dir)
	read := func(name string, dst any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		containerMust(t, err)
		containerMust(t, json.Unmarshal(raw, dst))
	}
	var b worker.Bootstrap
	var meta containerFixture
	var writer ed25519.PrivateKey
	read("private/bootstrap-template.json", &b)
	read("metadata.json", &meta)
	read("recovery-private/writer.json", &writer)
	root := filepath.Join(dir, "data")
	probe, err := volume.Probe(ctx, root)
	containerMust(t, err)
	b.Volume, err = volume.Enroll(ctx, root, probe, b.Node, 1)
	containerMust(t, err)
	b.Directory = filepath.Join(root, "worker")
	b.CertificateFile = filepath.Join(dir, "private/node.crt")
	b.PrivateKeyFile = filepath.Join(dir, "private/node.key")
	b.CAFile = filepath.Join(dir, "private/ca.crt")
	bootstrap := filepath.Join(dir, "private/worker.json")
	containerJSON(t, bootstrap, b)
	_, err = run(ctx, []string{"worker-init", "--bootstrap", bootstrap})
	containerMust(t, err)
	_, err = run(ctx, []string{"config-apply", "--bootstrap", bootstrap, "--input", filepath.Join(dir, "private/policy.json")})
	containerMust(t, err)
	return dir, bootstrap, b, meta, writer
}

func TestCLIReplicaMediaStatusRestrictsScopeAndOutput(t *testing.T) {
	ctx := t.Context()
	_, bootstrap, b, meta, _ := enrolledReplicaFixture(t)
	const command = "worker-replica-media-status"
	args := []string{command, "--bootstrap", bootstrap, "--domain", meta.Trust.Domain}
	help, err := run(ctx, []string{"help"})
	containerMust(t, err)
	usage, err := json.Marshal(help)
	containerMust(t, err)
	if !bytes.Contains(usage, []byte(command+" --bootstrap FILE --domain DOMAIN_ID")) {
		t.Fatal("missing media status usage")
	}
	for _, bad := range [][]string{args[:3], {command, "--domain", meta.Trust.Domain}, {command, "--bootstrap", bootstrap, "--domain", "bad"}, append(args, "--generation", storage.Hash([]byte("forbidden"))), append(args, "--input", bootstrap)} {
		if _, err = run(ctx, bad); !errors.Is(err, errUsage) {
			t.Fatal("invalid selector accepted", err)
		}
	}
	if _, err = run(ctx, args); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("absent replica reported a media state", err)
	}
	path := filepath.Join(worker.DomainDirectory(b.Directory, meta.Trust), "replica")
	containerMust(t, os.MkdirAll(path, 0700))
	r, err := generation.Open(path, meta.Trust, true)
	containerMust(t, err)
	r.Close()
	value, err := run(ctx, args)
	containerMust(t, err)
	raw, err := json.Marshal(value)
	containerMust(t, err)
	if string(raw) != `{"format":"outpost-replica-media-status-1","state":"NO_RECORDED_EVIDENCE","active":0,"completed":0,"mismatches":0,"missing":0,"lastDetectedUnix":0,"lastMismatchDetectedUnix":0,"signedIndex":false}` {
		t.Fatal("unexpected media state or additional fields")
	}
}
