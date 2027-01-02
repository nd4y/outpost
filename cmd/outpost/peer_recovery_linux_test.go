package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

func TestCLIPeerRecoveryRejectsAmbiguousFlags(t *testing.T) {
	dir := teststore.Root(t)
	id := storage.Hash([]byte("generation"))
	common := []string{"--bootstrap", filepath.Join(dir, "bootstrap"), "--input", filepath.Join(dir, "request"), "--generation", id}
	restore := append([]string{"restore-peer"}, common...)
	restore = append(restore, "--version", storage.Hash([]byte("version")), "--key", filepath.Join(dir, "key"), "--output", filepath.Join(dir, "out"))
	restore = append(restore, recoveryAuditArgs(dir, storage.Hash([]byte("local audit")))...)
	list := slices.Delete(slices.Clone(restore), 1+len(common), 3+len(common))
	list[0] = "list-peer"
	release := append([]string{"release-peer-restore"}, common...)
	reject := func(args []string) {
		t.Helper()
		if _, err := run(t.Context(), args); !errors.Is(err, errUsage) {
			t.Fatal("invalid arguments were not rejected before opening files", args[0], err)
		}
	}
	for _, args := range [][]string{restore, list, release} {
		for i := 1; i < len(args); i += 2 {
			reject(slices.Delete(slices.Clone(args), i, i+2))
			reject(append(slices.Clone(args), args[i], args[i+1]))
		}
		reject(append(slices.Clone(args), "--require-isolation=false", "--require-isolation=false"))
		reject(append(slices.Clone(args), "--store", dir))
	}
	reject(append(slices.Clone(list), "--version", id))
	for _, flag := range []string{"--output", "--key", "--version", "--audit-dir", "--operation", "--reason"} {
		reject(append(slices.Clone(release), flag, id))
	}
}

type cliRecoveryTraffic struct {
	requests, releases atomic.Int32
	listing            atomic.Bool
	listBytes          atomic.Int64
	otherVersion       string
}

// Reuse the packaged reader certificate, file kit and trust. The fixture
// keeps its owner signing key out of the reader bootstrap and the holder.
func cliRecoveryHolder(t *testing.T, dir string, meta containerFixture, b *worker.Bootstrap, operation string, pause *consoleReadPause) (string, string, string, *cliRecoveryTraffic) {
	t.Helper()
	ctx := t.Context()
	path := func(name string) string { return filepath.Join(dir, name) }
	_, roots, err := b.TLS()
	containerMust(t, err)
	pub, secret := containerKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Isolated recovery holder"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, secret)
	containerMust(t, err)
	leaf, err := x509.ParseCertificate(der)
	containerMust(t, err)
	holder := peer.Identity(leaf)
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: secret, Leaf: leaf}
	b.CAFile = path("private/holder.crt")
	containerMust(t, writeNew(b.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))

	owner, err := filekit.ReadOwner(path("recovery-private/owner.json"))
	containerMust(t, err)
	material, err := owner.RecoveryMaterial()
	containerMust(t, err)
	containerMust(t, filekit.WriteOwner(path("recovery-private/reader.json"), material))
	source, err := filekit.OpenStore(path("source-store"), owner, false)
	containerMust(t, err)
	containerMust(t, writeNew(path("second.input"), []byte("unselected payload")))
	other, err := source.Backup(ctx, path("second.input"), filekit.BackupOptions{Names: []string{"other.txt"}})
	containerMust(t, err)
	containerMust(t, os.Remove(path("second.input")))
	var writer ed25519.PrivateKey
	raw, err := os.ReadFile(path("recovery-private/writer.json"))
	containerMust(t, err)
	containerMust(t, json.Unmarshal(raw, &writer))
	for _, name := range []string{"holder", "journal"} {
		containerMust(t, os.Mkdir(path(name), 0700))
	}
	trust := meta.Trust
	replica, err := generation.Open(path("holder"), trust, true)
	containerMust(t, err)
	t.Cleanup(func() { replica.Close() })
	id, err := generation.Seal(ctx, source, []string{meta.Version, other.Version}, replica, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Sequence: 1, SnapshotUnix: now.Unix(), Policy: 1,
	}, writer)
	containerMust(t, err)
	containerMust(t, source.Close())
	// Derive the metadata allowlist directly from the sealed envelopes. A
	// listing can fetch both descriptors, a restore only the selected kit.
	raw, err = replica.Catalog(ctx, id)
	containerMust(t, err)
	catalog, err := generation.VerifyCatalog(raw, trust)
	containerMust(t, err)
	metadata, selected := make(map[string]int), make(map[string]int)
	for _, kit := range catalog.Kits {
		root, err := replica.ReadObject(ctx, id, kit.Root)
		containerMust(t, err)
		var envelope filekit.Envelope
		containerMust(t, json.Unmarshal(root, &envelope))
		metadata[kit.Root.ID] = kit.Root.Bytes
		for _, part := range envelope.Parts {
			metadata[part.ID] = part.Bytes
		}
		if len(kit.Objects) <= len(envelope.Parts) {
			t.Fatal("expected payload in each recovery kit")
		}
		if kit.Version == meta.Version {
			selected[kit.Root.ID] = kit.Root.Bytes
			for _, ref := range kit.Objects {
				selected[ref.ID] = ref.Bytes
			}
		}
	}
	journal, err := peer.OpenJournal(path("journal"), holder, trust, true)
	containerMust(t, err)
	t.Cleanup(func() { journal.Close() })
	server, err := peer.NewServer(replica, journal, peer.Policy{
		Self: holder, Class: "trusted", Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		AllowedClasses: []string{"trusted"}, Peers: map[string]peer.Grant{b.Node: {
			Class: "trusted", Pull: true, ExpiresUnix: now.Add(time.Hour).Unix(),
		}},
	}, pair, roots, peer.Limits{Concurrency: 1, Timeout: 30 * time.Second, Attempts: 1})
	containerMust(t, err)
	traffic := &cliRecoveryTraffic{otherVersion: other.Version}
	prefix := "/v1/" + trust.Domain + "/generations/" + id + "/"
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traffic.requests.Add(1)
		if r.Header.Get("Outpost-Operation") != operation || r.Header.Get("Outpost-Mode") != "pull" ||
			r.Header.Get("Outpost-Required-Revision") != "1" || !strings.HasPrefix(r.URL.Path, prefix) {
			t.Error("request did not use the installed PULL operation")
		}
		if r.Method == http.MethodDelete && r.URL.Path == prefix+"lease" {
			traffic.releases.Add(1)
		}
		if r.Method == http.MethodGet && r.URL.Path != prefix+"catalog" {
			ref := strings.TrimPrefix(r.URL.Path, prefix+"objects/")
			if traffic.listing.Load() {
				if metadata[ref] == 0 {
					t.Error("list attempted to read payload or an unknown object")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				traffic.listBytes.Add(int64(metadata[ref]))
			} else if selected[ref] == 0 {
				t.Error("restore attempted to read outside the selected kit")
				w.WriteHeader(http.StatusForbidden)
				return
			} else if pause.hold(r.Context(), ref) {
				return
			}
		}
		server.Handler.ServeHTTP(w, r)
	}))
	endpoint.TLS = server.TLSConfig
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	return holder, endpoint.URL, id, traffic
}

type cliRecoveryFixture struct {
	dir, bootstrap, input, key, audit string
	meta                              containerFixture
	req                               worker.PeerRecoveryRequest
	traffic                           *cliRecoveryTraffic
	now                               int64
}

func newCLIRecoveryFixture(t *testing.T) cliRecoveryFixture {
	t.Helper()
	return cliRecoveryFixtureForConsole(t, nil)
}

func cliRecoveryFixtureForConsole(t *testing.T, pause *consoleReadPause) cliRecoveryFixture {
	t.Helper()
	ctx := t.Context()
	dir := filepath.Join(teststore.Root(t), "peer-recovery")
	writeContainerFixture(t, dir)
	path := func(name string) string { return filepath.Join(dir, name) }
	var meta containerFixture
	raw, err := os.ReadFile(path("metadata.json"))
	containerMust(t, err)
	containerMust(t, json.Unmarshal(raw, &meta))
	if pause != nil {
		pause.preparePeer(t, dir, &meta)
	}
	trust := meta.Trust
	owner, signing := containerKey(t)
	probe, err := volume.Probe(ctx, path("data"))
	containerMust(t, err)
	binding, err := volume.Enroll(ctx, path("data"), probe, meta.Node, 1)
	containerMust(t, err)
	b := worker.Bootstrap{Format: worker.BootstrapFormat, Directory: path("data/reader"), Volume: binding,
		Node: meta.Node, Owner: owner, CertificateFile: path("private/node.crt"),
		PrivateKeyFile: path("private/node.key"), CAFile: path("private/ca.crt"), Credentials: map[string]string{}}
	pull := storage.Hash([]byte("signed recovery pull"))
	holder, endpoint, id, traffic := cliRecoveryHolder(t, dir, meta, &b, pull, pause)
	bootstrap := path("private/reader-bootstrap.json")
	containerJSON(t, bootstrap, b)
	_, err = run(ctx, []string{"worker-init", "--bootstrap", bootstrap})
	containerMust(t, err)
	planner, _ := containerKey(t)
	now := time.Now().Unix()
	cfg := control.Config{
		Format: control.Format, Node: meta.Node, Revision: 1, NotBefore: now - 60, ExpiresUnix: now + 1800,
		Nodes: []policy.Node{{ID: holder, Class: "trusted", Endpoint: endpoint}, {ID: meta.Node, Class: "trusted"}},
		Domains: []control.Domain{{Trust: trust, Planner: planner, Placement: policy.Placement{
			Domain: trust.Domain, AllowedClasses: []string{"trusted"}, Holders: []string{holder, meta.Node},
			Edges: []policy.Edge{{From: holder, To: meta.Node, Mode: "pull"}},
		}}},
		Jobs: []control.Job{{Operation: pull, Domain: trust.Domain, Generation: id, Kind: "pull", Peer: holder, Executor: meta.Node, PeerRevision: 1}},
		Limits: control.Limits{Parallel: 1, PollSeconds: 1, AttemptMillis: 30000, CapacityBytes: 128 << 20,
			ReserveBytes: 16 << 20, SpoolBytes: 16 << 20, TelemetryBytes: 1 << 20},
	}
	signed, err := control.Sign(cfg, signing)
	containerMust(t, err)
	config := path("private/reader-policy.json")
	containerMust(t, writeNew(config, signed))
	_, err = run(ctx, []string{"config-apply", "--bootstrap", bootstrap, "--input", config})
	containerMust(t, err)
	cert, _, err := b.TLS()
	containerMust(t, err)
	tenant := storage.Hash([]byte("reader tenant"))
	enrollment, err := management.SignEnrollment(management.Enrollment{
		Format: management.EnrollmentFormat, Revision: 1, Tenant: tenant, Class: "trusted", Node: meta.Node,
		PublicKey: cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey), NotBefore: cfg.NotBefore, ExpiresUnix: cfg.ExpiresUnix,
		Domains: []management.DomainAdmission{{Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch}},
	}, signing)
	containerMust(t, err)
	req := worker.PeerRecoveryRequest{Format: worker.PeerRecoveryFormat, Tenant: tenant, Domain: trust.Domain,
		Peer: holder, Operation: pull, Generation: id, PolicySHA256: storage.Hash(signed), Enrollment: enrollment}
	input, key, audit := path("private/selection.json"), path("recovery-private/reader.json"), path("audit")
	containerJSON(t, input, req)
	containerMust(t, os.Mkdir(audit, 0700))
	return cliRecoveryFixture{dir, bootstrap, input, key, audit, meta, req, traffic, now}
}

func TestCLIPeerRecoverySelectedVersionAndAudit(t *testing.T) {
	ctx := t.Context()
	f := newCLIRecoveryFixture(t)
	path := func(name string) string { return filepath.Join(f.dir, name) }
	bootstrap, input, key, audit := f.bootstrap, f.input, f.key, f.audit
	meta, req, now, requests := f.meta, f.req, f.now, &f.traffic.requests
	id, pull, trust := req.Generation, req.Operation, meta.Trust
	args := func(request, ownerFile, out, op string) []string {
		return append([]string{"restore-peer", "--bootstrap", bootstrap, "--input", request, "--generation", id,
			"--version", meta.Version, "--key", ownerFile, "--output", out}, recoveryAuditArgs(audit, op)...)
	}
	event := func(op, state string) []byte {
		return readRecoveryAuditEvent(t, audit, key, op, "restore-peer", id, "SELECTED", state, "sample.txt", "other.txt", meta.Version, pull)
	}
	refuse := func(request, ownerFile, out, op string) {
		t.Helper()
		before := requests.Load()
		if _, err := run(ctx, args(request, ownerFile, out, op)); err == nil || requests.Load() != before {
			t.Fatal("refusal contacted the holder or succeeded")
		}
	}
	out := path("restored/new")
	refuse(input, key, out, pull)
	if _, err := os.Stat(filepath.Join(audit, pull+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("used the signed transfer as a local audit ID")
	}
	badKey := storage.Hash([]byte("signing authority forbidden"))
	refuse(input, path("recovery-private/owner.json"), out, badKey)
	event(badKey, "FAILED")
	changed := req
	changed.Tenant = storage.Hash([]byte("different tenant"))
	badInput := path("private/wrong-scope.json")
	containerJSON(t, badInput, changed)
	badScope := storage.Hash([]byte("wrong scope"))
	refuse(badInput, key, out, badScope)
	event(badScope, "FAILED")
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed admission published a destination")
	}
	op := storage.Hash([]byte("local restore audit"))
	value, err := run(ctx, args(input, key, out, op))
	containerMust(t, err)
	raw, err := json.Marshal(value)
	containerMust(t, err)
	var result struct {
		Format, Generation, Version, PolicySHA256 string
		VerifiedUnix, ObjectBytesReceived         int64
		CleanupPending                            *bool
		Recovery                                  generation.RecoveryReceipt
	}
	containerMust(t, json.Unmarshal(raw, &result))
	if result.Format != "outpost-peer-restore/v1" || result.Generation != id || result.Version != meta.Version ||
		result.PolicySHA256 != req.PolicySHA256 || result.VerifiedUnix < now || result.VerifiedUnix > time.Now().Unix() ||
		result.ObjectBytesReceived <= 0 || result.CleanupPending == nil || *result.CleanupPending || requests.Load() < 4 ||
		!result.Recovery.CheckpointMatch || result.Recovery.Generation != id || result.Recovery.Sequence != 1 ||
		result.Recovery.Epoch != trust.Epoch || result.Recovery.Restored.Files != 1 || result.Recovery.Restored.Bytes != int64(meta.Bytes) {
		t.Fatal("missing or inconsistent selected peer recovery evidence")
	}
	first := event(op, "COMPLETE")
	refuse(input, key, path("restored/replayed"), op)
	refuse(input, key, out, storage.Hash([]byte("overwrite")))
	if !bytes.Equal(first, event(op, "COMPLETE")) {
		t.Fatal("replay changed the original audit")
	}
	entries, err := os.ReadDir(out)
	containerMust(t, err)
	got, err := os.ReadFile(filepath.Join(out, "sample.txt"))
	containerMust(t, err)
	if len(entries) != 1 || storage.Hash(got) != meta.Digest {
		t.Fatal("wrong file selection or restored bytes")
	}
	before := requests.Load()
	release, err := run(ctx, []string{"release-peer-restore", "--bootstrap", bootstrap, "--input", input, "--generation", id})
	containerMust(t, err)
	want := map[string]string{"format": "outpost-peer-release/v1", "generation": id, "operationId": pull, "state": "RELEASED"}
	raw, err = json.Marshal(release)
	containerMust(t, err)
	expected, err := json.Marshal(want)
	containerMust(t, err)
	if !bytes.Equal(raw, expected) || requests.Load() != before {
		t.Fatal("released lease was reacquired or cleanup receipt differs")
	}
}

func TestCLIPeerRecoveryPrivateList(t *testing.T) {
	ctx := t.Context()
	f := newCLIRecoveryFixture(t)
	f.traffic.listing.Store(true)
	id := f.req.Generation
	dir := filepath.Join(f.dir, "private-list")
	containerMust(t, os.Mkdir(dir, 0700))
	out := filepath.Join(dir, "choices.json")
	common := []string{"--bootstrap", f.bootstrap, "--input", f.input, "--generation", id}
	listArgs := func(key, file, op string) []string {
		args := append([]string{"list-peer"}, common...)
		args = append(args, "--key", key, "--output", file)
		return append(args, recoveryAuditArgs(f.audit, op)...)
	}
	private := []string{"sample.txt", "other.txt", f.meta.Version, f.traffic.otherVersion, f.req.Operation, out}
	listEvent := func(op, state string) []byte {
		return readRecoveryAuditEvent(t, f.audit, f.key, op, "list-peer", id, "METADATA", state, private...)
	}
	refuse := func(args []string) {
		t.Helper()
		before := f.traffic.requests.Load()
		if _, err := run(ctx, args); err == nil || f.traffic.requests.Load() != before {
			t.Fatal("invalid listing succeeded or contacted the holder")
		}
	}
	op := storage.Hash([]byte("private metadata audit"))
	refuse(append(listArgs(f.key, out, op), "--version", f.meta.Version))
	refuse(listArgs(f.key, out, f.req.Operation))
	badKey := storage.Hash([]byte("listing with signing authority"))
	refuse(listArgs(filepath.Join(f.dir, "recovery-private/owner.json"), out, badKey))
	listEvent(badKey, "FAILED")
	wide := storage.Hash([]byte("listing in a shared directory"))
	containerMust(t, os.Chmod(dir, 0750))
	refuse(listArgs(f.key, out, wide))
	containerMust(t, os.Chmod(dir, 0700))
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("failed admission left private data behind")
	}

	value, err := run(ctx, listArgs(f.key, out, op))
	containerMust(t, err)
	raw, err := json.Marshal(value)
	containerMust(t, err)
	for _, secret := range private {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("listing exposed private data in the CLI summary")
		}
	}
	var fields map[string]json.RawMessage
	containerMust(t, json.Unmarshal(raw, &fields))
	got, err := json.Marshal(fields)
	containerMust(t, err)
	received := f.traffic.listBytes.Load()
	want, err := json.Marshal(map[string]any{
		"format": "outpost-peer-list/v1", "generation": id, "policySHA256": f.req.PolicySHA256,
		"listed": 2, "metadataOnly": true, "objectBytesReceived": received, "cleanupPending": false,
	})
	containerMust(t, err)
	if !bytes.Equal(got, want) || received <= 0 || f.traffic.releases.Load() != 1 {
		t.Fatal("listing summary differs from the observed metadata read")
	}
	info, err := os.Lstat(out)
	containerMust(t, err)
	if info.Mode() != 0600 {
		t.Fatal("expected a private regular file")
	}
	data, err := os.ReadFile(out)
	containerMust(t, err)
	var list generation.RecoveryList
	if !bytes.HasSuffix(data, []byte("\n")) || storage.Decode(data[:len(data)-1], &list, 4<<20) != nil ||
		list.Format != generation.RecoveryListFormat || list.Generation != id || list.Epoch != f.meta.Trust.Epoch ||
		list.Sequence != 1 || list.ParentCheckpoint != "" || list.SnapshotUnix <= 0 || len(list.Entries) != 2 ||
		list.Entries[0].File >= list.Entries[1].File {
		t.Fatal("private listing is incomplete, noncanonical or for another checkpoint")
	}
	var version string
	for _, entry := range list.Entries {
		if len(entry.Names) != 1 || entry.Kind != "file" || !storage.ID(entry.File) {
			t.Fatal("invalid listed file")
		}
		switch entry.Names[0] {
		case "sample.txt":
			if version != "" || entry.Version != f.meta.Version || entry.Size != int64(f.meta.Bytes) {
				t.Fatal("incorrect selected version")
			}
			version = entry.Version
		case "other.txt":
			if entry.Version != f.traffic.otherVersion || entry.Size != int64(len("unselected payload")) {
				t.Fatal("incorrect other version")
			}
		default:
			t.Fatal("unexpected file in listing")
		}
	}
	if version == "" {
		t.Fatal("selected version missing")
	}
	first := listEvent(op, "COMPLETE")
	refuse(listArgs(f.key, filepath.Join(dir, "replay.json"), op))
	refuse(listArgs(f.key, out, storage.Hash([]byte("replace listing"))))
	again, err := os.ReadFile(out)
	containerMust(t, err)
	if !bytes.Equal(data, again) || !bytes.Equal(first, listEvent(op, "COMPLETE")) {
		t.Fatal("replay changed the listing or metadata audit")
	}

	// Reuse the signed PULL after releasing the listing lease. The local
	// audit and the holder's read scope are distinct for this second pass.
	f.traffic.listing.Store(false)
	dest := filepath.Join(f.dir, "restored", "from-list")
	restore := append([]string{"restore-peer"}, common...)
	restore = append(restore, "--key", f.key, "--version", version, "--output", dest)
	refuse(append(slices.Clone(restore), recoveryAuditArgs(f.audit, op)...))
	restoreOp := storage.Hash([]byte("restore from private list"))
	_, err = run(ctx, append(restore, recoveryAuditArgs(f.audit, restoreOp)...))
	containerMust(t, err)
	readRecoveryAuditEvent(t, f.audit, f.key, restoreOp, "restore-peer", id, "SELECTED", "COMPLETE", private...)
	entries, err := os.ReadDir(dest)
	containerMust(t, err)
	restored, err := os.ReadFile(filepath.Join(dest, "sample.txt"))
	containerMust(t, err)
	if len(entries) != 1 || storage.Hash(restored) != f.meta.Digest || f.traffic.releases.Load() != 2 ||
		!bytes.Equal(first, listEvent(op, "COMPLETE")) {
		t.Fatal("restore did not preserve the selected bytes, release or independent listing audit")
	}
}
