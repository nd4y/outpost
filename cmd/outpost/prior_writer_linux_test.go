package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/source"
	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

type priorWriterCLI struct{ path, revision string }

func (c priorWriterCLI) run(t *testing.T, result any, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	c.runWithin(t, ctx, result, args...)
}

func (c priorWriterCLI) runWithin(t *testing.T, ctx context.Context, result any, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, c.path, args...)
	cmd.Dir = t.TempDir()
	path := filepath.Join(cmd.Dir, "response")
	log, err := newCLIFlowLog(path)
	containerMust(t, err)
	cmd.Stdout = log
	err = cmd.Run()
	containerMust(t, log.Close())
	if err != nil || ctx.Err() != nil || log.Truncated() {
		t.Fatalf("selected CLI %s failed or exceeded its bounds (output withheld): %v", args[0], err)
	}
	var reply struct {
		Format, Revision string
		Result           json.RawMessage
	}
	raw, err := os.ReadFile(path)
	containerMust(t, err)
	containerMust(t, json.Unmarshal(raw, &reply))
	if reply.Format != "outpost-cli-1" || reply.Revision != c.revision || len(reply.Result) == 0 || bytes.Equal(reply.Result, []byte("null")) {
		t.Fatalf("unexpected CLI envelope for %s", args[0])
	}
	if result != nil {
		containerMust(t, json.Unmarshal(reply.Result, result))
	}
}

func priorAndSelectedCLIs(t *testing.T) (priorWriterCLI, priorWriterCLI) {
	t.Helper()
	old := priorWriterCLI{os.Getenv("OUTPOST_PRIOR_WRITER_CLI"), os.Getenv("OUTPOST_PRIOR_WRITER_REVISION")}
	reader := priorWriterCLI{os.Getenv("OUTPOST_SELECTED_REPLICA_CLI"), os.Getenv("OUTPOST_SELECTED_REPLICA_REVISION")}
	if old == (priorWriterCLI{}) && reader == (priorWriterCLI{}) {
		t.Skip("previous writer and independently selected reader required")
	}
	digest, dev := strings.CutPrefix(old.revision, "dev-")
	revision, err := hex.DecodeString(reader.revision)
	if !dev || !storage.ID(digest) || digest == strings.Repeat("0", 64) || err != nil || len(revision) != 20 || hex.EncodeToString(revision) != reader.revision || reader.revision == strings.Repeat("0", 40) {
		t.Fatal("expected previous build digest and selected release commit")
	}
	for _, cli := range []priorWriterCLI{old, reader} {
		stat, err := os.Lstat(cli.path)
		if !filepath.IsAbs(cli.path) || err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0111 == 0 {
			t.Fatal("expected absolute regular executable for each candidate")
		}
		var version struct{ Revision, CLI, Generation string }
		cli.run(t, &version, "version")
		if version.Revision != cli.revision || version.CLI != "outpost-cli-1" || version.Generation != generation.Format {
			t.Fatal("unexpected selected binary version or generation format")
		}
	}
	return old, reader
}

// CI independently selects the previous source archive and the downloaded
// reader. Only the two previous CLI processes create and commit the replica.
func TestPriorWriterCompleteReplicaRestoresWithSelectedCLI(t *testing.T) {
	old, reader := priorAndSelectedCLIs(t)
	root := t.TempDir()
	private := filepath.Join(root, "writer")
	containerMust(t, os.Mkdir(private, 0700))
	payload := bytes.Repeat([]byte("synthetic isolated container recovery\n"), 512)
	store, trust, checkpoint := createPriorWriterReplica(t, old, private, payload, filepath.Join(root, "recovery.json"))
	materialized := filepath.Join(root, "materialized")
	copyPriorWriterReplica(t, store, materialized, trust, checkpoint)
	containerMust(t, os.RemoveAll(private))
	if _, err := os.Lstat(private); !os.IsNotExist(err) {
		t.Fatal("source, writer keys or worker state still available")
	}

	trustPath := filepath.Join(root, "trust.json")
	containerJSON(t, trustPath, trust)
	output := filepath.Join(root, "restored")
	var receipt generation.RecoveryReceipt
	reader.run(t, &receipt, "restore-replica", "--store", materialized, "--generation", checkpoint.Generation,
		"--key", filepath.Join(root, "recovery.json"), "--trust", trustPath, "--output", output)
	if !receipt.CheckpointMatch || receipt.Generation != checkpoint.Generation || receipt.Epoch != trust.Epoch || receipt.Sequence != 1 || receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(payload)) {
		t.Fatal("reader did not confirm the prior complete generation")
	}
	files, err := os.ReadDir(output)
	containerMust(t, err)
	if len(files) != 1 || files[0].Name() != "sample.txt" || !files[0].Type().IsRegular() {
		t.Fatal("unexpected recovery output")
	}
	got, err := os.ReadFile(filepath.Join(output, "sample.txt"))
	containerMust(t, err)
	if len(got) != 19456 || storage.Hash(got) != storage.Hash(payload) || !bytes.Equal(got, payload) {
		t.Fatal("restored sample differs from the original")
	}
	fmt.Printf("OUTPOST_PRIOR_WRITER_REPLICA_PASS previous=%s current=%s sequence=1 kits=1 bytes=%d checkpoint=true sourceAbsent=true sha256Matched=true\n", old.revision, reader.revision, len(got))
}

func createPriorWriterReplica(t *testing.T, old priorWriterCLI, dir string, payload []byte, recoveryPath string) (string, generation.Trust, capture.Checkpoint) {
	t.Helper()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, value any) string {
		t.Helper()
		containerJSON(t, path(name), value)
		return path(name)
	}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path(name))
		containerMust(t, err)
		return raw
	}
	now := time.Now()
	ownerPub, ownerKey := containerKey(t)
	signer := write("owner-signing.json", map[string]any{"privateKey": ownerKey})
	caPub, caKey := containerKey(t)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	containerMust(t, err)
	containerMust(t, writeNew(path("ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})))
	local := func(name string, serial int64) worker.Bootstrap {
		t.Helper()
		pub, key := containerKey(t)
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, caKey)
		containerMust(t, err)
		leaf, err := x509.ParseCertificate(der)
		containerMust(t, err)
		pkcs, err := x509.MarshalPKCS8PrivateKey(key)
		containerMust(t, err)
		vol := path(name + "-volume")
		b := worker.Bootstrap{Format: worker.BootstrapFormat, Directory: filepath.Join(vol, "runtime"), Node: peer.Identity(leaf), Owner: ownerPub,
			CertificateFile: path(name + ".pem"), PrivateKeyFile: path(name + "-key.pem"), CAFile: path("ca.pem")}
		containerMust(t, writeNew(b.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
		containerMust(t, writeNew(b.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs})))
		containerMust(t, os.Mkdir(vol, 0700))
		probe := path(name + "-probe.json")
		old.run(t, nil, "volume-probe", "--store", vol, "--output", probe)
		old.run(t, nil, "volume-enroll", "--store", vol, "--node", b.Node, "--input", probe, "--epoch", "1", "--output", path(name+"-binding.json"))
		containerMust(t, json.Unmarshal(read(name+"-binding.json"), &b.Volume))
		return b
	}
	src, dst := local("source", 2), local("receiver", 3)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	containerMust(t, err)
	dst.Listen = listener.Addr().String()
	containerMust(t, listener.Close())
	endpoint := "https://" + dst.Listen
	data, err := filekit.NewOwner()
	containerMust(t, err)
	containerMust(t, filekit.WriteOwner(path("data.json"), data))
	data.SigningKey = nil
	containerMust(t, filekit.WriteOwner(recoveryPath, data))
	writer, writerKey := containerKey(t)
	maint, _ := containerKey(t)
	planner, _ := containerKey(t)
	trust := generation.Trust{Domain: data.Domain, Repository: storage.Hash([]byte("prior-writer")), Epoch: 1, Writer: writer, Maintenance: maint}
	grant := ingress.Authority{Format: ingress.AuthorityFormat, Tenant: storage.Hash([]byte("prior-tenant")), Profile: storage.Hash([]byte("prior-profile")),
		Source: src.Node, Ingress: dst.Node, Revision: 1, NotBefore: now.Unix() - 10, ExpiresUnix: ca.NotAfter.Unix(), Trust: trust, MaxBytes: 32 << 20, MaxObjects: 128}
	old.run(t, nil, "source-authority-sign", "--key", signer, "--input", write("grant.json", grant), "--output", path("authority.json"))
	placement := policy.Placement{Domain: trust.Domain, AllowedClasses: []string{"trusted"}, Holders: []string{dst.Node}, Transit: []string{src.Node},
		Edges: []policy.Edge{{From: src.Node, To: dst.Node, Mode: "push"}}}
	config := control.Config{Format: control.Format, Node: dst.Node, Revision: 1, NotBefore: grant.NotBefore, ExpiresUnix: grant.ExpiresUnix,
		Nodes:   []policy.Node{{ID: src.Node, Class: "trusted"}, {ID: dst.Node, Class: "trusted", Endpoint: endpoint}},
		Domains: []control.Domain{{Trust: trust, Planner: planner, Placement: placement}}, Ingress: []json.RawMessage{read("authority.json")},
		Limits: control.Limits{Parallel: 1, AttemptMillis: 30000, PollSeconds: 1, CapacityBytes: 128 << 20, ReserveBytes: 8 << 20, SpoolBytes: 16 << 20, TelemetryBytes: 1 << 20}}
	old.run(t, nil, "config-sign", "--key", signer, "--input", write("policy.json", config), "--output", path("signed.json"))
	dstPath := write("receiver.json", dst)
	old.run(t, nil, "worker-init", "--bootstrap", dstPath)
	old.run(t, nil, "config-apply", "--bootstrap", dstPath, "--input", path("signed.json"))

	tree := path("tree")
	containerMust(t, os.Mkdir(tree, 0700))
	containerMust(t, writeNew(filepath.Join(tree, "sample.txt"), payload))
	origin := storage.Hash([]byte("prior-origin"))
	old.run(t, nil, "source-probe", "--store", tree, "--node", origin, "--output", path("view.json"))
	b := sourceagent.Bootstrap{Format: sourceagent.Format, Local: src, Endpoint: endpoint,
		Profile: capture.Profile{ID: grant.Profile, Origin: origin, Consistency: "best-effort", MaxSourceBytes: 16 << 20, MinimumCopies: 1, CopyTargets: []string{dst.Node},
			Selection: source.Selection{Rules: []policy.Rule{{Prefix: ".", Domain: trust.Domain}}, Domains: map[string]bool{trust.Domain: true}, EntryLimit: 128}},
		DataKeyFile: path("data.json"), WriterKeyFile: write("writer.json", map[string]any{"privateKey": writerKey}), AuthorityFile: path("authority.json"),
		Limits: diskbudget.Limits{Capacity: 64 << 20, Reserve: 8 << 20, Spool: 16 << 20, Telemetry: 1 << 20}}
	containerMust(t, json.Unmarshal(read("view.json"), &b.Tree))
	srcPath := write("source.json", b)
	old.run(t, nil, "source-init", "--bootstrap", srcPath)
	process := startCLIFlowProcess(t, old.path, dir, "worker-run", "--bootstrap", dstPath)
	// ACTIVE is durable just before the old worker publishes its handler.
	// An authenticated HEAD without a grant cannot open a capture. The
	// previous registry denies it only after the pending 503 has cleared.
	pair, roots, err := src.TLS()
	containerMust(t, err)
	probe := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots,
	}}
	defer probe.CloseIdleConnections()
	url := endpoint + "/v1/tenants/" + grant.Tenant + "/domains/" + trust.Domain + "/captures/ready"
	deadline := time.Now().Add(30 * time.Second)
	for {
		if !process.Running() || time.Now().After(deadline) {
			t.Fatal("prior receiver did not activate its signed policy")
		}
		var status worker.Status
		old.run(t, &status, "worker-status", "--bootstrap", dstPath)
		if status.Node == dst.Node && status.Phase == "ACTIVE" && status.Revision == config.Revision {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
			containerMust(t, err)
			resp, err := probe.RoundTrip(req)
			cancel()
			if err == nil {
				containerMust(t, resp.Body.Close())
				if resp.StatusCode == http.StatusForbidden {
					break
				}
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("unexpected prior receiver readiness status %d", resp.StatusCode)
				}
			}
		}
		select {
		case <-process.done:
			t.Fatal("prior receiver stopped before capture")
		case <-time.After(100 * time.Millisecond):
		}
	}
	var next, complete sourceagent.Status
	old.run(t, &next, "source-next", "--bootstrap", srcPath)
	old.run(t, &complete, "source-run", "--bootstrap", srcPath)
	old.run(t, nil, "source-checkpoint", "--bootstrap", srcPath, "--output", path("checkpoint.json"))
	process.Stop(t)
	if t.Failed() || process.Running() {
		t.Fatal("prior receiver did not stop cleanly")
	}
	c, err := capture.VerifyCheckpoint(read("checkpoint.json"), trust)
	containerMust(t, err)
	if next.Phase != "ACTIVE" || next.Sequence != 0 || next.Operation != c.Operation || complete.Phase != "COMPLETE" ||
		complete.Sequence != 1 || complete.Generation != c.Generation || complete.Operation != c.Operation || c.Sequence != 1 ||
		c.Profile != grant.Profile || c.Receipt.Ingress != dst.Node || c.Receipt.Tenant != grant.Tenant || c.Receipt.Domain != trust.Domain ||
		len(c.Copies) != 1 || c.Copies[0].Target != dst.Node || c.Copies[0].Generation != c.Generation || c.Copies[0].Verification != "ciphertext-readback" {
		t.Fatal("prior writer did not certify the expected complete replica")
	}
	return filepath.Join(worker.DomainDirectory(dst.Directory, trust), "replica"), trust, c
}

// Read the old index without opening a new replica. Only the authenticated
// catalog and its exact object closure are made available for recovery.
func copyPriorWriterReplica(t *testing.T, store, dest string, trust generation.Trust, c capture.Checkpoint) {
	t.Helper()
	var index struct {
		Format, HighestID, LatestComplete string
		HighestSequence                   uint64
		Generations                       map[string]struct {
			Sequence          uint64
			Bytes             int
			Complete, Damaged bool
		}
	}
	state, err := os.ReadFile(filepath.Join(store, "state.json"))
	containerMust(t, err)
	containerMust(t, json.Unmarshal(state, &index))
	entry := index.Generations[c.Generation]
	if index.Format != generation.StateFormat || index.HighestID != c.Generation || index.HighestSequence != 1 ||
		index.LatestComplete != c.Generation || len(index.Generations) != 1 || !entry.Complete || entry.Damaged ||
		entry.Sequence != 1 || entry.Bytes < 1 || entry.Bytes > generation.MaxCatalog {
		t.Fatal("prior receiver index is not complete at the signed checkpoint")
	}
	containerMust(t, os.Mkdir(dest, 0700))
	for _, folder := range []string{"catalogs", "objects"} {
		containerMust(t, os.Mkdir(filepath.Join(dest, folder), 0700))
	}
	copyVerified := func(folder, digest string, size int) []byte {
		t.Helper()
		name := filepath.Join(store, folder, digest)
		info, err := os.Lstat(name)
		containerMust(t, err)
		if !info.Mode().IsRegular() || info.Size() != int64(size) {
			t.Fatal("invalid prior replica file or length")
		}
		raw, err := os.ReadFile(name)
		containerMust(t, err)
		if len(raw) != size || storage.Hash(raw) != digest {
			t.Fatal("prior replica content mismatch")
		}
		containerMust(t, writeNew(filepath.Join(dest, folder, digest), raw))
		return raw
	}
	raw := copyVerified("catalogs", c.Generation, entry.Bytes)
	catalog, err := generation.VerifyCatalog(raw, trust)
	containerMust(t, err)
	if catalog.Sequence != 1 || catalog.Parent != "" || catalog.Policy != 1 || len(catalog.Kits) != 1 {
		t.Fatal("unexpected signed prior catalog")
	}
	kit := catalog.Kits[0]
	copyVerified("objects", kit.Root.ID, kit.Root.Bytes)
	for _, object := range kit.Objects {
		copyVerified("objects", object.ID, object.Bytes)
	}
}
