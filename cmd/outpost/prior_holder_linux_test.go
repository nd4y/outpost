package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// Keep A and its source on the predecessor. Only the offline, outbound-only B
// changes binary. It must resume from the cached rule and existing volume.
func TestPriorOfflineHolderCatchesUpWithSelectedCLI(t *testing.T) {
	old, selected := priorAndSelectedCLIs(t)
	root := t.TempDir()
	private := filepath.Join(root, "workers")
	containerMust(t, os.Mkdir(private, 0700))
	path := func(name string) string { return filepath.Join(private, name) }
	recovery := filepath.Join(root, "recovery.json")
	original := bytes.Repeat([]byte("synthetic isolated container recovery\n"), 512)
	changed := append(bytes.Clone(original), '2')
	_, trust, first := createPriorWriterReplica(t, old, private, original, recovery)
	a, err := worker.LoadBootstrap(path("receiver.json"))
	containerMust(t, err)
	b, rule := enrollPriorFollower(t, old, private, a, trust)
	bPath := path("follower.json")
	store := filepath.Join(worker.DomainDirectory(b.Directory, trust), "replica")
	start := func(cli priorWriterCLI, bootstrap string) *cliFlowProcess {
		return startCLIFlowProcess(t, cli.path, private, "worker-run", "--bootstrap", bootstrap)
	}
	aProcess := start(old, path("primary.json"))
	bProcess := start(old, bPath)
	firstJob := rule.Job(trust, first.Generation)
	before := waitPriorFollower(t, old, bProcess, bPath, rule, trust, false, firstJob)
	bProcess.Stop(t)
	if t.Failed() || bProcess.Running() {
		t.Fatal("previous holder did not stop cleanly")
	}

	// Publish only while B is stopped. The previous holder's signed, complete
	// first generation must still be its entire history before the upgrade.
	containerMust(t, os.WriteFile(path("tree/sample.txt"), changed, 0600))
	var next, complete sourceagent.Status
	old.run(t, &next, "source-next", "--bootstrap", path("source.json"))
	old.run(t, &complete, "source-run", "--bootstrap", path("source.json"))
	old.run(t, nil, "source-checkpoint", "--bootstrap", path("source.json"), "--output", path("second.json"))
	raw, err := os.ReadFile(path("second.json"))
	containerMust(t, err)
	second, err := capture.VerifyCheckpoint(raw, trust)
	containerMust(t, err)
	if next.Phase != "ACTIVE" || next.Operation != second.Operation || second.Operation == first.Operation ||
		complete.Phase != "COMPLETE" || complete.Sequence != 2 || complete.Generation != second.Generation || complete.Operation != second.Operation ||
		second.Sequence != 2 || second.Generation == first.Generation || second.Profile != first.Profile || second.Receipt.Ingress != a.Node ||
		len(second.Copies) != 1 || second.Copies[0].Target != a.Node || second.Copies[0].Generation != second.Generation || second.Copies[0].Verification != "ciphertext-readback" {
		t.Fatal("previous source did not publish exactly the second generation to A")
	}
	copyPriorWriterReplica(t, store, path("before-upgrade"), trust, first)
	for _, name := range []string{"tree", "source-volume", "source.json", "data.json", "writer.json", "owner-signing.json", "source-key.pem"} {
		containerMust(t, os.RemoveAll(path(name)))
	}

	// No worker-init, enrollment, config-apply, retry or control plane on B.
	secondJob := rule.Job(trust, second.Generation)
	bProcess = start(selected, bPath)
	after := waitPriorFollower(t, selected, bProcess, bPath, rule, trust, false, firstJob, secondJob)
	checkPriorReceipts(t, before, after)
	bProcess.Stop(t)
	var stopped worker.DiscoveryStatus
	selected.run(t, &stopped, "worker-discovery-status", "--bootstrap", bPath)
	last := stopped.Routes[rule.ID(trust)]
	if stopped.Revision != rule.PeerRevision || last.Phase != "DISCOVERED" || last.ErrorCode != "" || last.Generations != 2 || last.CheckedUnix <= 0 {
		t.Fatal("stopped holder did not retain both discoveries before A went offline")
	}
	aProcess.Stop(t)
	if t.Failed() || aProcess.Running() || bProcess.Running() {
		t.Fatal("holders did not stop after catch-up")
	}
	bProcess = start(selected, bPath)
	reopened := waitPriorFollower(t, selected, bProcess, bPath, rule, trust, true, firstJob, secondJob)
	checkPriorReceipts(t, after, reopened)
	bProcess.Stop(t)
	if t.Failed() || bProcess.Running() {
		t.Fatal("offline holder did not stop cleanly")
	}

	// Only the two immutable directories from B survive, without either
	// worker's index, the prior checkpoint copy, or any signing keys.
	replica := filepath.Join(root, "replica")
	containerMust(t, os.Mkdir(replica, 0700))
	for _, folder := range []string{"catalogs", "objects"} {
		containerMust(t, os.CopyFS(filepath.Join(replica, folder), os.DirFS(filepath.Join(store, folder))))
	}
	containerMust(t, os.RemoveAll(private))
	if _, err := os.Lstat(private); !os.IsNotExist(err) {
		t.Fatal("private source or holder state still present")
	}
	trustPath := filepath.Join(root, "trust.json")
	containerJSON(t, trustPath, trust)
	for i, point := range []capture.Checkpoint{first, second} {
		payload, parent := original, ""
		if i == 1 {
			payload, parent = changed, first.Generation
		}
		raw, err := os.ReadFile(filepath.Join(replica, "catalogs", point.Generation))
		containerMust(t, err)
		catalog, err := generation.VerifyCatalog(raw, trust)
		containerMust(t, err)
		if storage.Hash(raw) != point.Generation || catalog.Sequence != point.Sequence || catalog.Parent != parent || len(catalog.Kits) != 1 {
			t.Fatal("unexpected retained catalog or parent")
		}
		for j, cli := range []priorWriterCLI{old, selected} {
			output := filepath.Join(root, fmt.Sprintf("restore-%d-%d", i, j))
			var receipt generation.RecoveryReceipt
			cli.run(t, &receipt, "restore-replica", "--store", replica, "--generation", point.Generation, "--key", recovery, "--trust", trustPath, "--output", output)
			if !receipt.CheckpointMatch || receipt.Generation != point.Generation || receipt.Epoch != trust.Epoch || receipt.Sequence != point.Sequence || receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(payload)) {
				t.Fatal("reader did not confirm the requested checkpoint")
			}
			data, err := os.ReadFile(filepath.Join(output, "sample.txt"))
			containerMust(t, err)
			if storage.Hash(data) != storage.Hash(payload) || !bytes.Equal(data, payload) {
				t.Fatal("independent reader restored different bytes")
			}
		}
	}
	fmt.Printf("OUTPOST_PRIOR_HOLDER_PASS previous=%s current=%s sequences=2 receipts=2 readers=2 restores=4 offline=true reinitialized=false sha256Matched=true\n", old.revision, selected.revision)
}

// The writer fixture retains no CA signing key. Give B a distinct synthetic
// client identity and trust its issuer only on A. Keep A's original identity.
func enrollPriorFollower(t *testing.T, old priorWriterCLI, dir string, a worker.Bootstrap, trust generation.Trust) (worker.Bootstrap, control.Replication) {
	t.Helper()
	path := func(name string) string { return filepath.Join(dir, name) }
	caPub, caKey := containerKey(t)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic follower CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	issuer, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	containerMust(t, err)
	pub, key := containerKey(t)
	cred := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cred, ca, pub, caKey)
	containerMust(t, err)
	leaf, err := x509.ParseCertificate(der)
	containerMust(t, err)
	pkcs, err := x509.MarshalPKCS8PrivateKey(key)
	containerMust(t, err)
	vol := path("follower-volume")
	b := worker.Bootstrap{Format: worker.BootstrapFormat, Directory: filepath.Join(vol, "runtime"), Node: peer.Identity(leaf), Owner: a.Owner,
		CertificateFile: path("follower.pem"), PrivateKeyFile: path("follower-key.pem"), CAFile: a.CAFile}
	containerMust(t, writeNew(b.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	containerMust(t, writeNew(b.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs})))
	roots, err := os.ReadFile(a.CAFile)
	containerMust(t, err)
	a.CAFile = path("primary-ca.pem")
	containerMust(t, writeNew(a.CAFile, append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer})...)))
	containerJSON(t, path("primary.json"), a)
	containerMust(t, os.Mkdir(vol, 0700))
	old.run(t, nil, "volume-probe", "--store", vol, "--output", path("follower-probe.json"))
	old.run(t, nil, "volume-enroll", "--store", vol, "--node", b.Node, "--input", path("follower-probe.json"), "--epoch", "1", "--output", path("follower-binding.json"))
	raw, err := os.ReadFile(path("follower-binding.json"))
	containerMust(t, err)
	containerMust(t, json.Unmarshal(raw, &b.Volume))
	containerJSON(t, path("follower.json"), b)
	old.run(t, nil, "worker-init", "--bootstrap", path("follower.json"))

	raw, err = os.ReadFile(path("policy.json"))
	containerMust(t, err)
	var cfg control.Config
	containerMust(t, json.Unmarshal(raw, &cfg))
	if cfg.Node != a.Node || cfg.Revision != 1 || len(cfg.Domains) != 1 || cfg.Domains[0].Trust.Domain != trust.Domain {
		t.Fatal("prior writer policy did not identify A and the signed domain")
	}
	cfg.Revision++
	rule := control.Replication{Domain: trust.Domain, From: a.Node, To: b.Node, Mode: "pull", Epoch: 1, PeerRevision: cfg.Revision}
	cfg.Replication = []control.Replication{rule}
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: b.Node, Class: "trusted"})
	placement := &cfg.Domains[0].Placement
	placement.Holders = append(placement.Holders, b.Node)
	placement.Edges = append(placement.Edges, policy.Edge{From: a.Node, To: b.Node, Mode: rule.Mode})
	for _, name := range []string{"primary", "follower"} {
		if name == "follower" {
			cfg.Node, cfg.Ingress = b.Node, nil
		}
		input, signed := path(name+"-policy.json"), path(name+"-signed.json")
		containerJSON(t, input, cfg)
		old.run(t, nil, "config-sign", "--key", path("owner-signing.json"), "--input", input, "--output", signed)
		old.run(t, nil, "config-apply", "--bootstrap", path(name+".json"), "--input", signed)
	}
	return b, rule
}

func waitPriorFollower(t *testing.T, cli priorWriterCLI, process *cliFlowProcess, bootstrap string, rule control.Replication, trust generation.Trust, offline bool, jobs ...control.Job) worker.Status {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	for process.Running() && ctx.Err() == nil {
		var status worker.Status
		cli.runWithin(t, ctx, &status, "worker-status", "--bootstrap", bootstrap)
		if status.Node != rule.To || len(status.Rejected) != 0 || len(status.Jobs) > len(jobs) {
			t.Fatal("unexpected follower identity or job set")
		}
		ready := status.Phase == "ACTIVE" && status.Revision == rule.PeerRevision
		for _, expected := range jobs {
			job := status.Jobs[expected.Operation]
			if job.Phase == "BLOCKED" || job.Phase == "WITHDRAWN" {
				t.Fatal("required pull cannot proceed")
			}
			if job.Phase != "COMPLETE" {
				ready = false
				continue
			}
			var result peer.Result
			containerMust(t, json.Unmarshal(job.Receipt, &result))
			r := result.Receipt
			raw, err := json.Marshal(expected)
			containerMust(t, err)
			if job.Attempts == 0 || job.Binding != storage.Hash(raw) || job.ErrorCode != "" || job.NextMillis != 0 ||
				r.Operation != expected.Operation || r.Generation != expected.Generation || r.CatalogDigest != expected.Generation ||
				r.Target != rule.To || r.Format != peer.WindowReceiptFormat || r.Verification != "local-window-read" || r.ObservedUnix <= 0 {
				t.Fatal("follower pull receipt does not match the authorized generation")
			}
		}
		if ready {
			// A persisted ACTIVE alone cannot prove a new worker actually ran.
			var discovery worker.DiscoveryStatus
			cli.runWithin(t, ctx, &discovery, "worker-discovery-status", "--bootstrap", bootstrap)
			d := discovery.Routes[rule.ID(trust)]
			observed := d.Phase == "DISCOVERED" && d.ErrorCode == "" && d.Generations == len(jobs)
			if offline {
				observed = d.Phase == "RETRY_WAIT" && d.ErrorCode == "RETRY_REQUIRED" && d.Generations == 0
			}
			if discovery.Revision == status.Revision && d.CheckedUnix > 0 && observed && process.Running() && ctx.Err() == nil {
				return status
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("follower observation timed out")
		case <-process.done:
			t.Fatal("follower exited before observation")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("follower did not reach the required discovery and receipt state")
	return worker.Status{}
}

func checkPriorReceipts(t *testing.T, before, after worker.Status) {
	t.Helper()
	for operation, previous := range before.Jobs {
		current := after.Jobs[operation]
		if previous.Attempts != current.Attempts || previous.UpdatedUnix != current.UpdatedUnix || !bytes.Equal(previous.Receipt, current.Receipt) {
			t.Fatal("reopening the holder changed a completed pull or its receipt")
		}
	}
}
