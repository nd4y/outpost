package main

import (
	"crypto/ed25519"
	"errors"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const publicationStatusCommand = "worker-replica-publication-status"

func TestCLIReplicaPublicationReadsEnrolledHolderReceipt(t *testing.T) {
	ctx := t.Context()
	dir, bootstrap, b, meta, writer := enrolledReplicaFixture(t)
	pair, _, err := b.TLS()
	containerMust(t, err)
	path := filepath.Join(worker.DomainDirectory(b.Directory, meta.Trust), "replica")
	containerMust(t, os.MkdirAll(path, 0700))
	r, err := generation.OpenWorkerAt(nil, path, meta.Trust, true, pair.PrivateKey.(ed25519.PrivateKey))
	containerMust(t, err)
	containerMust(t, r.EnableIndexCopy(ctx))
	owner, err := filekit.ReadOwner(filepath.Join(dir, "recovery-private/owner.json"))
	containerMust(t, err)
	source, err := filekit.OpenStore(filepath.Join(dir, "source-store"), owner, false)
	containerMust(t, err)
	defer source.Close()
	catalog := generation.Catalog{Format: generation.Format, Domain: meta.Trust.Domain, Repository: meta.Trust.Repository, Epoch: meta.Trust.Epoch, Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat}
	actor := storage.Hash([]byte("other peer"))
	intent := generation.PublicationIntent{Actor: actor, Peer: actor, Target: b.Node, Operation: storage.Hash([]byte("operation")), Reason: "PEER_PUSH"}
	id, err := generation.Seal(generation.WithPublication(ctx, intent), source, []string{meta.Version}, r, catalog, writer)
	containerMust(t, err)
	s, err := r.Status(ctx)
	containerMust(t, err)
	containerMust(t, r.Close())
	args := []string{publicationStatusCommand, "--bootstrap", bootstrap, "--domain", meta.Trust.Domain, "--index-revision", strconv.FormatUint(s.Revision, 10)}
	result, err := run(ctx, args)
	containerMust(t, err)
	rec, ok := result.(generation.PublicationRecord)
	if !ok || rec.PublicationIntent != intent || rec.Revision != s.Revision || rec.Generation != id || rec.Result != "PUBLISHED" || len(rec.Signature) != ed25519.SignatureSize {
		t.Fatal("did not return the signed receipt for this revision")
	}
	args[len(args)-1] = strconv.FormatUint(s.Revision+1, 10)
	if _, err = run(ctx, args); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("extrapolated a missing publication", err)
	}
}

func TestCLIReplicaPublicationStatusStrictFlagsAndHelp(t *testing.T) {
	ctx := t.Context()
	help, err := run(ctx, []string{"help"})
	containerMust(t, err)
	commands := help.(map[string]any)["commands"].([]string)
	if !slices.Contains(commands, publicationStatusCommand+" --bootstrap FILE --domain DOMAIN_ID --index-revision UINT64") {
		t.Fatal("missing publication status usage")
	}

	missing := filepath.Join(t.TempDir(), "missing.json")
	domain := storage.Hash([]byte("test publication domain"))
	base := []string{publicationStatusCommand, "--bootstrap", missing, "--domain", domain}
	exact := append(slices.Clone(base), "--index-revision", "1")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing revision", base},
		{"missing bootstrap", []string{publicationStatusCommand, "--domain", domain, "--index-revision", "1"}},
		{"missing domain", []string{publicationStatusCommand, "--bootstrap", missing, "--index-revision", "1"}},
		{"bad bootstrap", []string{publicationStatusCommand, "--bootstrap", "relative.json", "--domain", domain, "--index-revision", "1"}},
		{"bad domain", []string{publicationStatusCommand, "--bootstrap", missing, "--domain", "bad", "--index-revision", "1"}},
		{"empty revision", append(slices.Clone(base), "--index-revision=")},
		{"zero revision", append(slices.Clone(base), "--index-revision", "0")},
		{"negative revision", append(slices.Clone(base), "--index-revision", "-1")},
		{"hex revision", append(slices.Clone(base), "--index-revision", "0x1")},
		{"overflow revision", append(slices.Clone(base), "--index-revision", "18446744073709551616")},
		{"duplicate revision", append(slices.Clone(exact), "--index-revision", "2")},
		{"duplicate domain", append(slices.Clone(exact), "--domain", domain)},
		{"duplicate bootstrap", append(slices.Clone(exact), "--bootstrap", missing)},
		{"unrelated flag", append(slices.Clone(exact), "--generation", domain)},
		{"positional argument", append(slices.Clone(exact), domain)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := run(ctx, tc.args)
			if !errors.Is(err, errUsage) {
				t.Fatalf("expected a usage error, got %v", err)
			}
			if code, status := failure(err); code != "INVALID_ARGUMENT" || status != 2 {
				t.Fatalf("unexpected CLI error %s/%d", code, status)
			}
		})
	}
	for _, text := range []string{"1", "18446744073709551615"} {
		value, err := run(ctx, append(slices.Clone(base), "--index-revision", text))
		if value != nil || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("valid revision should reach the missing bootstrap, got %v", err)
		}
		if code, status := failure(err); code != "UNAVAILABLE" || status != 7 {
			t.Fatalf("unexpected CLI error %s/%d", code, status)
		}
	}
}

func TestCLIReplicaPublicationStatusRequiresLocalHolder(t *testing.T) {
	ctx := t.Context()
	dir, bootstrap, b, meta, _ := enrolledReplicaFixture(t)
	read := func(path, domain string) (any, error) {
		return run(ctx, []string{publicationStatusCommand, "--bootstrap", path, "--domain", domain, "--index-revision", "1"})
	}
	if _, err := read(bootstrap, meta.Trust.Domain); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing replica should report unavailable, got %v", err)
	}
	replica := filepath.Join(worker.DomainDirectory(b.Directory, meta.Trust), "replica")
	if _, err := os.Stat(replica); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status read created replica state or found an unexpected error: %v", err)
	}

	deny := func(path, domain string) {
		t.Helper()
		_, err := read(path, domain)
		if !errors.Is(err, worker.ErrDenied) {
			t.Fatalf("expected holder-scope denial, got %v", err)
		}
		if code, status := failure(err); code != "DENIED" || status != 3 {
			t.Fatalf("unexpected CLI error %s/%d", code, status)
		}
	}
	deny(bootstrap, storage.Hash([]byte("different publication domain")))

	// A second enrollment uses the same synthetic transport identity with a
	// separately signed policy that permits transit, while another node holds
	// this exact domain.
	raw, err := os.ReadFile(filepath.Join(dir, "private", "policy.json"))
	containerMust(t, err)
	cfg, err := control.Verify(raw, b.Owner, b.Node)
	containerMust(t, err)
	holder := storage.Hash([]byte("test publication holder"))
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: holder, Class: "trusted"})
	cfg.Domains[0].Placement.Holders = []string{holder}
	cfg.Domains[0].Placement.Transit = []string{b.Node}
	owner, signer := containerKey(t)
	raw, err = control.Sign(cfg, signer)
	containerMust(t, err)
	b.Owner = owner
	b.Directory = filepath.Join(b.Volume.Root, "transit")
	transit, policyPath := filepath.Join(dir, "private", "transit.json"), filepath.Join(dir, "private", "transit-policy.json")
	containerJSON(t, transit, b)
	containerMust(t, writeNew(policyPath, raw))
	_, err = run(ctx, []string{"worker-init", "--bootstrap", transit})
	containerMust(t, err)
	_, err = run(ctx, []string{"config-apply", "--bootstrap", transit, "--input", policyPath})
	containerMust(t, err)
	deny(transit, meta.Trust.Domain)
}
