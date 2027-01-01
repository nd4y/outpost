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
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

func TestSourceConsoleExpiredProposalAfterOutage(t *testing.T) {
	if os.Getenv("OUTPOST_SCHEDULE_OUTAGE_FLOW") != "1" {
		t.Skip("explicit interrupted schedule renewal flow required")
	}
	binary, revision := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_REVISION")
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
	if storage.Hash(raw) != os.Getenv("OUTPOST_FLOW_CURRENT_SHA256") || len(revision) != 40 {
		t.Fatal("pinned CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 195*time.Second)
	defer cancel()
	launch := func(base, endpoint, previous, step string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "python3", "-I", "-B", filepath.Join(scripts, "source_schedule_outage_flow.py"),
			binary, revision, filepath.Join(base, "bootstrap.json"), endpoint, previous, step)
		cmd.Dir = base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + base, "OUTPOST_SCHEDULE_OUTAGE_FLOW=1"}
		output, err := cmd.Output()
		if err != nil || string(output) != "SOURCE_SCHEDULE_OUTAGE_STEP_PASS\n" {
			t.Fatalf("outage process %s at %s failed: %v", previous, step, err)
		}
	}
	// Overlap only the real expiration windows. Never run two captures or
	// consoles at once, and never move the host clock or a signed timestamp.
	unchanged := interruptScheduleRenewal(t, ctx, "unchanged", launch)
	installed := interruptScheduleRenewal(t, ctx, "installed", launch)
	unchanged()
	installed()
}

func interruptScheduleRenewal(t *testing.T, ctx context.Context, previous string, launch func(string, string, string, string)) func() {
	t.Helper()
	var service tls.Certificate
	f := newFixtureWithOptions(t, 75, &service, nil, fixtureOptions{
		ConsoleInitializes: true,
		InitialSource: func(t *testing.T, tree string) {
			must(t, os.WriteFile(filepath.Join(tree, "private.bin"), []byte("one retained generation"), 0640))
		},
	})
	for path, name := range map[*string]string{&f.b.Local.CertificateFile: "source.crt", &f.b.Local.PrivateKeyFile: "source.key", &f.b.Local.CAFile: "ca.crt"} {
		dst := filepath.Join(f.base, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	boot, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(f.base, "bootstrap.json"), boot, 0600))
	cfg, initial, _ := signedAssignmentPolicy(t, f)
	var policy atomic.Value
	policy.Store(initial)
	var gets, requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { requests.Add(1); return false }
	f.registryMu.Unlock()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	server.TLS, err = peer.AuthenticatedServerTLS(service, f.roots, peer.Identity(leaf))
	must(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	run := func(step string) {
		t.Helper()
		before := gets.Load()
		launch(f.base, server.URL, previous, step)
		if gets.Load() <= before {
			t.Fatalf("%s at %s missed the authenticated policy read", previous, step)
		}
	}

	// The receiver always advances. The source may have stopped on either
	// side of its own commit, so its next predecessor is not inferred here.
	opts := ingress.RegistryOptions{Directory: filepath.Join(f.base, "registry"), Authority: f.authority,
		Owner: f.b.Local.Owner, Replica: f.replica, Certificate: f.destination, Roots: f.roots, Limits: sourceFixtureLimits}
	advance := func(revision uint64, expires int64) {
		t.Helper()
		g := f.grant
		g.Revision, g.NotBefore, g.ExpiresUnix = revision, time.Now().Unix(), expires
		grant, err := ingress.SignAuthority(g, f.ownerSigner)
		must(t, err)
		cfg.Revision, cfg.NotBefore, cfg.ExpiresUnix = revision, g.NotBefore, expires
		cfg.Ingress = []json.RawMessage{grant}
		signed, err := control.Sign(cfg, f.ownerSigner)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(f.base, fmt.Sprintf("authority-%d.json", revision)), grant, 0600))
		must(t, os.WriteFile(filepath.Join(f.base, fmt.Sprintf("policy-%d.json", revision)), signed, 0600))
		f.registryMu.Lock()
		defer f.registryMu.Unlock()
		must(t, f.registry.Close())
		result, err := ingress.RenewRegistry(ctx, opts, grant, nil, nil)
		must(t, err)
		if result.Authority != storage.Hash(grant) || result.PreviousAuthority != storage.Hash(opts.Authority) {
			t.Fatal("unexpected receiver transition")
		}
		opts.Authority = grant
		active, err := ingress.OpenRegistry(ctx, opts)
		must(t, err)
		f.registry = active
		policy.Store(signed)
	}

	run("first")
	before := requests.Load()
	if before == 0 {
		t.Fatal("missing initial transfer")
	}
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		must(t, err)
		return raw
	}
	schedule := filepath.Join(f.b.Local.Directory, "state", "schedule.json")
	export := filepath.Join(f.base, "console", "documents", "1.json")
	frozen, checkpoint := read(schedule), read(export)
	verify := func(authority []byte) {
		t.Helper()
		must(t, withDirectSource(ctx, f.b, unix.LOCK_SH, func(a *Agent) error {
			head, err := a.directHead(true)
			must(t, err)
			s, err := a.loadSchedule()
			must(t, err)
			if !bytes.Equal(a.authority, authority) || head.Phase != "COMPLETE" || head.Sequence != 1 ||
				!bytes.Equal(head.Checkpoint, checkpoint) || !bytes.Equal(a.intentAuthority(head), f.authority) ||
				s.Phase != "PAUSED" || s.Config.Enabled || s.Attempts != 1 || s.LastSequence != 1 ||
				s.LastGeneration != head.Generation || s.Operation != "" || !storage.ID(s.PassID) {
				t.Fatalf("%s lost the original authenticated receipt or paused schedule", previous)
			}
			return nil
		}))
		if !bytes.Equal(read(schedule), frozen) || !bytes.Equal(read(export), checkpoint) || requests.Load() != before {
			t.Fatalf("%s changed the schedule, exported checkpoint or data plane", previous)
		}
	}
	verify(f.authority)
	expires := max(f.grant.ExpiresUnix+2, time.Now().Unix()+30)
	advance(2, expires)
	run("interrupt")
	held := f.authority
	if previous == "installed" {
		held = opts.Authority
	}
	verify(held)

	return func() {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Until(time.Unix(expires, 0)) + 30*time.Millisecond):
		}
		if _, err := ingress.VerifyAuthority(opts.Authority, f.b.Local.Owner, time.Now()); err == nil {
			t.Fatal("interrupted candidate still active")
		}
		verify(held)
		advance(3, time.Now().Unix()+3600)
		run("replace")
		verify(opts.Authority)
		path := filepath.Join(f.b.Local.Directory, "state", sourceStateFile)
		committed := read(path)
		run("reopen")
		verify(opts.Authority)
		if !bytes.Equal(read(path), committed) {
			t.Fatal("reopening the third authority rewrote the source")
		}
		t.Logf("SOURCE_SCHEDULE_OUTAGE_PASS previous=%s revision=3 paused=true attempts=1 staleConsentRejected=true", previous)
	}
}
