package sourceagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise a locally owned schedule. Only the receiver policy GET is served by
// this fixture. The data plane, authority transition and schedule are real.
func TestSourceConsoleScheduleRenewalRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_SCHEDULE_RENEWAL_FLOW") != "1" {
		t.Skip("explicit local schedule renewal flow required")
	}
	binary, expected := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_CURRENT_SHA256")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("absolute resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != expected || len(revision) != 40 {
		t.Fatal("pinned CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 390*time.Second)
	defer cancel()
	var service tls.Certificate
	f := newFixtureWithOptions(t, 145, &service, nil, fixtureOptions{ConsoleInitializes: true})
	for path, name := range map[*string]string{&f.b.Local.CertificateFile: "source.crt", &f.b.Local.PrivateKeyFile: "source.key", &f.b.Local.CAFile: "ca.crt"} {
		dst := filepath.Join(f.base, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	input := filepath.Join(f.base, "bootstrap.json")
	boot, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(input, boot, 0600))
	cfg, initialPolicy, mounted := signedAssignmentPolicy(t, f)
	var policy atomic.Value
	policy.Store(initialPolicy)
	var gets, requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { requests.Add(1); return false }
	f.registryMu.Unlock()
	configuration := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.RequestURI != "/v1/config/"+f.grant.Ingress ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || peer.Identity(r.TLS.PeerCertificates[0]) != f.grant.Source {
			t.Error("unexpected request to receiver policy endpoint")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		gets.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(policy.Load().([]byte))
	}))
	leaf, err := x509.ParseCertificate(service.Certificate[0])
	must(t, err)
	configuration.TLS, err = peer.AuthenticatedServerTLS(service, f.roots, peer.Identity(leaf))
	must(t, err)
	configuration.StartTLS()
	t.Cleanup(configuration.Close)

	type row struct {
		Sequence   uint64
		Generation string
		When       string
	}
	var history []row
	launch := func(step string, count int) {
		t.Helper()
		before := gets.Load()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_schedule_renewal_flow.py"),
			binary, revision, input, configuration.URL, step)
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base, "OUTPOST_SCHEDULE_RENEWAL_FLOW=1"}
		output, err := cmd.Output()
		var rows []row
		if err != nil || len(output) > 1024 || json.Unmarshal(output, &rows) != nil || len(rows) != count || gets.Load() <= before {
			t.Fatalf("local renewal process %s failed or missed the authenticated policy read: %v", step, err)
		}
		for i, r := range rows {
			if r.Sequence != uint64(i+1) || !storage.ID(r.Generation) || r.When == "" || i < len(history) && r != history[i] {
				t.Fatalf("local renewal process %s changed retained history", step)
			}
		}
		history = rows
	}
	// The panel stores a separate checkpoint copy. Verify it against the
	// authenticated source head, including after a lost renewal reply.
	type snapshot struct {
		schedule              ScheduleStatus
		operation, checkpoint string
	}
	readback := func(renewed bool) snapshot {
		t.Helper()
		a, err := Open(ctx, f.b, false)
		must(t, err)
		defer func() { must(t, a.Close()) }()
		s, err := a.ScheduleStatus(ctx)
		must(t, err)
		h, err := a.Status(ctx)
		must(t, err)
		n := uint64(len(history))
		last := history[n-1]
		when, err := time.Parse(time.RFC3339, last.When)
		must(t, err)
		if renewed && (h.Format != renewedFormat || h.AuthorityRevision != 2) ||
			!renewed && (h.Format != Format || h.AuthorityRevision != 0) {
			t.Fatal("source has unexpected authority")
		}
		if h.Phase != "COMPLETE" || h.Sequence != n || h.Generation != last.Generation || h.Receiver != f.grant.Ingress ||
			!storage.ID(h.Operation) || h.Pending != nil || h.WriterFence != nil || h.Milestones == nil ||
			!when.Equal(time.Unix(h.Milestones.FirstReplicaVerifiedUnix, 0)) {
			t.Fatal("history is not the verified receiver checkpoint")
		}
		if s.Config.managed() || s.Config.Enabled || s.Config.Revision != 2*n+1 || s.Config.IntervalSeconds != 900 ||
			s.Config.AttemptSeconds != 600 || s.Phase != "PAUSED" || s.Operation != "" || !storage.ID(s.PassID) ||
			s.Attempts != n || s.LastSequence != n || s.LastGeneration != h.Generation || s.RetryUnix != 0 || s.ErrorCode != "" {
			t.Fatal("local schedule did not preserve the paused history")
		}
		raw, err := a.Checkpoint(ctx)
		must(t, err)
		cp, err := os.ReadFile(filepath.Join(f.base, "console", "documents", fmt.Sprintf("%d.json", n)))
		must(t, err)
		if !bytes.Equal(raw, cp) {
			t.Fatal("panel and source checkpoint differ")
		}
		return snapshot{s, h.Operation, storage.Hash(raw)}
	}

	file := filepath.Join(f.tree, "private.bin")
	first, err := os.ReadFile(file)
	must(t, err)
	launch("first", 1)
	paused := readback(false)
	before := requests.Load()
	if before == 0 {
		t.Fatal("no data transfer on first pass")
	}
	f.expire(t)

	// The owner separately refreshes the receiver and its signed policy.
	// Keep every permission, role, offline limit and target unchanged.
	next := f.grant
	next.Revision++
	next.NotBefore = time.Now().Unix()
	next.ExpiresUnix = next.NotBefore + 3600
	next.Signature = nil
	fresh, err := ingress.SignAuthority(next, f.ownerSigner)
	must(t, err)
	cfg.Revision++
	cfg.NotBefore, cfg.ExpiresUnix = next.NotBefore, next.ExpiresUnix
	cfg.Ingress = []json.RawMessage{fresh}
	nextPolicy, err := control.Sign(cfg, f.ownerSigner)
	must(t, err)
	grantFile := filepath.Join(f.base, "successor.json")
	policyFile := filepath.Join(f.base, "receiver-next.json")
	must(t, os.WriteFile(grantFile, fresh, 0600))
	must(t, os.WriteFile(policyFile, nextPolicy, 0600))
	opts := ingress.RegistryOptions{Directory: filepath.Join(f.base, "registry"), Authority: f.authority,
		Owner: f.b.Local.Owner, Replica: f.replica, Certificate: f.destination, Roots: f.roots, Limits: sourceFixtureLimits}
	func() {
		f.registryMu.Lock()
		defer f.registryMu.Unlock()
		must(t, f.registry.Close())
		renewal, err := ingress.RenewRegistry(ctx, opts, fresh, nil, nil)
		must(t, err)
		if renewal.Revision != next.Revision || renewal.Authority != storage.Hash(fresh) ||
			renewal.PreviousAuthority != storage.Hash(f.authority) {
			t.Fatal("receiver did not install the proposed authorization")
		}
		opts.Authority = fresh
		active, err := ingress.OpenRegistry(ctx, opts)
		must(t, err)
		f.registry = active
	}()
	// The receiver already accepts the new grant, but its policy endpoint
	// still returns the previous signed document. A local confirmation alone
	// must not advance either the source authority or the schedule.
	durable := func() [2]string {
		t.Helper()
		var digests [2]string
		for i, name := range []string{sourceStateFile, "schedule.json"} {
			raw, err := os.ReadFile(filepath.Join(f.b.Local.Directory, "state", name))
			must(t, err)
			digests[i] = storage.Hash(raw)
		}
		return digests
	}
	original := durable()
	launch("mismatch", 1)
	if durable() != original || requests.Load() != before {
		t.Fatal("mismatched online policy changed the source or started a transfer")
	}
	policy.Store(nextPolicy)
	launch("lost", 1)
	if readback(true) != paused || durable()[1] != original[1] || requests.Load() != before {
		t.Fatal("renewal changed the signed pause or started data transfer")
	}
	committed := durable()
	launch("reopen", 1)
	if readback(true) != paused || durable() != committed || requests.Load() != before {
		t.Fatal("lost reply recovery changed the paused source")
	}

	second := bytes.Clone(first)
	second[len(second)/2] ^= 1
	must(t, os.WriteFile(file, second, 0640))
	launch("resume", 2)
	final := readback(true)
	if final.operation == paused.operation || final.schedule.PassID == paused.schedule.PassID ||
		history[1].Generation == history[0].Generation || requests.Load() <= before {
		t.Fatal("explicitly resumed schedule did not publish the second generation")
	}
	after := requests.Load()
	launch("verify", 2)
	if readback(true) != final || requests.Load() != after {
		t.Fatal("reopening the final pause repeated a pass")
	}
	for path, want := range map[string][]byte{
		input: boot, mounted: initialPolicy, f.b.AuthorityFile: f.authority, grantFile: fresh, policyFile: nextPolicy,
	} {
		got, err := os.ReadFile(path)
		must(t, err)
		if !bytes.Equal(got, want) {
			t.Fatal("renewal changed a read-only input")
		}
	}
	cp, err := os.ReadFile(filepath.Join(f.base, "console", "documents", "1.json"))
	must(t, err)
	if storage.Hash(cp) != paused.checkpoint {
		t.Fatal("renewal lost the first retained checkpoint")
	}

	configuration.Close()
	f.server.Close()
	must(t, os.Remove(file))
	must(t, os.Remove(f.tree))
	reader := f.owner
	reader.SigningKey = nil
	status, err := f.replica.Status(ctx)
	must(t, err)
	if len(status.Complete) != 2 || len(status.Receiving) != 0 || status.Conflict != nil || status.LatestComplete != history[1].Generation {
		t.Fatal("unexpected final receiver history")
	}
	for i, entry := range history {
		dir := filepath.Join(f.base, fmt.Sprintf("schedule-renewal-restore-%d", entry.Sequence))
		receipt, err := generation.RecoverMaterialized(ctx, f.replicaPath, entry.Generation, f.grant.Trust, reader, generation.RecoverySelection{}, dir)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(dir, "private.bin"))
		must(t, err)
		if !receipt.CheckpointMatch || receipt.Generation != entry.Generation || receipt.Sequence != entry.Sequence ||
			receipt.Restored.Files != 1 || !bytes.Equal(got, [][]byte{first, second}[i]) {
			t.Fatalf("receiver restore of version %d did not match", entry.Sequence)
		}
	}
	t.Log("SOURCE_SCHEDULE_RENEWAL_PASS attempts=2 paused=true lostReply=true restores=2")
}
