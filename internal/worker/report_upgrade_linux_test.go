package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

type reportUpgradeCLI struct {
	path, revision, digest string
}

func (c reportUpgradeCLI) run(t *testing.T, result any, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, c.path, args...).Output()
	must(t, err)
	var envelope struct {
		Format, Revision string
		Result           json.RawMessage
	}
	must(t, json.Unmarshal(out, &envelope))
	if envelope.Format != "outpost-cli-1" || c.revision != "" && envelope.Revision != c.revision {
		t.Fatal("unexpected CLI envelope or revision", args[0])
	}
	if result != nil {
		must(t, json.Unmarshal(envelope.Result, result))
	}
	return envelope.Revision
}

func reportUpgradeBinary(t *testing.T, path string, current bool) reportUpgradeCLI {
	t.Helper()
	info, err := os.Lstat(path)
	must(t, err)
	if !filepath.IsAbs(path) || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		t.Fatal("expected a bounded regular executable with an absolute path")
	}
	raw, err := os.ReadFile(path)
	must(t, err)
	c := reportUpgradeCLI{path: path, digest: storage.Hash(raw)}
	var version struct {
		Revision             string
		ManagementReportRead []string
	}
	c.revision = c.run(t, &version, "version")
	sha, err := hex.DecodeString(c.revision)
	if err != nil || len(sha) != 20 || bytes.Equal(sha, make([]byte, 20)) || hex.EncodeToString(sha) != c.revision || version.Revision != c.revision {
		t.Fatal("both CLI binaries need full source revisions")
	}
	// The prior distribution predates managementReportRead. Its real upper
	// boundary is checked below by producing v6 and refusing the pending v7.
	want := []string{management.ReportFormat, management.CommandReportFormat, management.RecoveryReportFormat,
		management.CatalogReportFormat, management.ExternalReportFormat, management.ExternalAuditReportFormat}
	if current {
		want = append(want, management.PeerDiscoveryReportFormat)
	}
	if (current || version.ManagementReportRead != nil) && !slices.Equal(version.ManagementReportRead, want) {
		t.Fatal("unexpected management report reader formats", version.ManagementReportRead)
	}
	t.Logf("report upgrade current=%t revision=%s sha256=%s", current, c.revision, c.digest)
	return c
}

// Use an actual scheduled readback so the previous CLI itself produces v6.
// The worker is stopped before either reporter process is started.
func reportUpgradeAudit(t *testing.T, f *fixture) Bootstrap {
	t.Helper()
	w := f.nodes[0]
	b := boundBootstrapFixture(t, f)
	must(t, os.Rename(w.dir, b.Directory))
	w.dir = b.Directory
	w.guard = func(ctx context.Context) error { return b.Volume.CheckHandle(ctx, w.dir, w.root) }

	pub, planner := key(t)
	f.domain.Planner = pub
	f.domain.ExternalAuditIntervalSeconds = 60
	f.cfg.Nodes[1].Endpoint = "https://127.0.0.1:1"
	f.cfg.Limits.AttemptMillis = 30000
	trust := f.domain.Trust
	target := teststore.New(t, teststore.Options{
		Kind: "webdav", Namespace: storage.Hash([]byte(trust.Domain + "/" + trust.Repository)),
		Logins: map[string]teststore.Login{w.node: {Secret: "isolated-report-fixture"}},
	})
	p := storage.Profile{Kind: "webdav", Endpoint: target.Endpoint(), Namespace: target.Options.Namespace,
		MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 2,
		TimeoutMillis: 10000, CredentialScope: "namespace", NoDelete: true}
	f.cfg.Targets = []control.Target{{ID: p.ID(), Profile: p}}
	f.domain.Placement.AllowedClasses = append(f.domain.Placement.AllowedClasses, "external")
	f.domain.Placement.Targets = []string{p.ID()}
	f.domain.Placement.CloudEdges = []policy.CloudEdge{{Node: w.node, Target: p.ID()}}
	w.resolve = func(ctx context.Context, profile storage.Profile) (*storage.Backend, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return storage.New(profile, storage.Credentials{Access: w.node, Secret: target.Options.Logins[w.node].Secret,
			ExpiresUnix: time.Now().Add(5 * time.Minute).Unix()}, target.Roots)
	}
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, trust), "replica"), trust, false)
	must(t, err)
	defer replica.Close()
	op := storage.Hash([]byte("report-upgrade-upload"))
	plan, err := upload.Build(t.Context(), replica, f.generation, upload.Plan{
		Format: upload.Format, Operation: op, Profile: p, AllowExternal: true, AllowedClasses: []string{"trusted"},
		Workers:     []upload.Worker{{ID: w.node, Class: "trusted", PublicKey: w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)}},
		StartMillis: time.Now().UnixMilli(), ExpiresUnix: time.Now().Add(5 * time.Minute).Unix(), SlotMillis: 10000,
	}, planner)
	must(t, err)
	f.config(t, 0, []control.Job{{Operation: op, Executor: w.node, Kind: "upload", Domain: trust.Domain,
		Generation: f.generation, Target: p.ID(), Plan: plan}})
	stop := start(t, w)
	waitFor(t, time.Minute, func() bool {
		audit, err := w.ScheduledExternalAuditStatus(t.Context(), op)
		return err == nil && audit.State == "VERIFIED_CIPHERTEXT" && audit.Receipt != nil &&
			audit.Receipt.Generation == f.generation && audit.Receipt.Target == p.ID()
	})
	stop()
	return b
}

// Stop only after the outcome is durable. Both the retry and the next
// interval are an hour away. Each new attempt needs a fresh dispatch revision.
func (c reportUpgradeCLI) dispatch(t *testing.T, args []string, dir string, schedule management.DispatchConfig, phase string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.path, append([]string{"worker-report-loop"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			t.Fatalf("report loop quit before %s: %v %.256s", phase, err, stderr.Bytes())
		case <-tick.C:
			data, err := os.ReadFile(filepath.Join(dir, "dispatch.json"))
			must(t, err)
			var state management.DispatchStatus
			must(t, json.Unmarshal(data, &state))
			if state.Config != schedule || state.Phase != phase || state.LastAttemptUnix == 0 {
				continue
			}
			must(t, cmd.Process.Signal(os.Interrupt))
			var exit *exec.ExitError
			if !errors.As(<-done, &exit) || exit.ExitCode() != 130 {
				t.Fatalf("report loop did not stop on interrupt: %.256s", stderr.Bytes())
			}
			return
		}
	}
}

func TestWorkerReportUpgradeActualCLI(t *testing.T) {
	oldPath, hasOld := os.LookupEnv("OUTPOST_PREVIOUS_CLI")
	newPath, hasNew := os.LookupEnv("OUTPOST_CURRENT_CLI")
	if !hasOld && !hasNew {
		t.Skip("requires separately built OUTPOST_PREVIOUS_CLI and OUTPOST_CURRENT_CLI")
	}
	if oldPath == "" || newPath == "" {
		t.Fatal("both OUTPOST_PREVIOUS_CLI and OUTPOST_CURRENT_CLI are required")
	}
	old := reportUpgradeBinary(t, oldPath, false)
	current := reportUpgradeBinary(t, newPath, true)
	if old.revision == current.revision || old.digest == current.digest {
		t.Fatal("expected distinct previous and current CLI builds")
	}
	ctx := t.Context()
	f := newFixture(t)
	bootstrap := reportUpgradeAudit(t, f)
	w := f.nodes[0]
	domain := f.domain.Trust.Domain
	grant := workerEnrollment(t, f, 0)
	enrollment, err := management.VerifyEnrollment(grant, w.owner)
	must(t, err)
	cert, identity := f.ca.node(t)
	registry, err := management.Open(management.Options{Directory: filepath.Join(f.base, "registry"),
		Owner: w.owner, Signer: cert.PrivateKey.(ed25519.PrivateKey), Initialize: true})
	must(t, err)
	defer registry.Close()
	owner := management.Principal{Actor: storage.Hash([]byte("owner")), Roles: []string{"owner"},
		Scopes: []management.Scope{{Tenant: enrollment.Tenant, Domain: domain}}}
	_, err = registry.ApplyEnrollment(ctx, owner, storage.Hash([]byte("enroll")), "INITIAL_ENROLLMENT", grant, 0)
	must(t, err)
	handler, err := management.Handler(registry, management.HTTPOptions{Principals: []management.Principal{owner},
		Origin: "https://management.invalid", Concurrency: 2, Timeout: 5 * time.Second, ReportMaxAge: time.Minute})
	must(t, err)

	// Discard only the first successful HTTP response of each pair. The
	// production handler authenticates the node and commits the exact request.
	var calls atomic.Int32
	receipts := make(chan management.Receipt, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		var receipt management.Receipt
		if n > 4 || rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &receipt) != nil {
			t.Errorf("unexpected registry response %d on request %d", rec.Code, n)
			http.Error(out, "unexpected report", http.StatusBadRequest)
			return
		}
		receipts <- receipt
		if n%2 == 1 {
			panic(http.ErrAbortHandler)
		}
		out.Header().Set("Content-Type", rec.Header().Get("Content-Type"))
		_, _ = out.Write(rec.Body.Bytes())
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.ca.pool}
	server.StartTLS()
	defer server.Close()

	put := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		must(t, err)
		path := filepath.Join(f.base, name)
		must(t, os.WriteFile(path, raw, 0600))
		return path
	}
	grantPath := filepath.Join(f.base, "enrollment.json")
	must(t, os.WriteFile(grantPath, grant, 0600))
	profile := ReportProfile{Format: ReportProfileFormat, Identity: identity, Endpoint: server.URL, Domain: domain,
		EnrollmentFile: grantPath, Schedule: management.DispatchConfig{Format: management.DispatchFormat,
			Revision: 1, Enabled: true, IntervalSeconds: 3600, RetrySeconds: 3600, AttemptSeconds: 30}}
	args := []string{"--bootstrap", put("bootstrap.json", bootstrap), "--input", put("profile.json", profile)}
	dir := filepath.Join(w.dir, "telemetry", "management", storage.Hash([]byte(identity+"/"+domain)))
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		must(t, err)
		return raw
	}
	status := func(cli reportUpgradeCLI) management.ReportQueueStatus {
		t.Helper()
		var result struct{ Queue management.ReportQueueStatus }
		cli.run(t, &result, append([]string{"worker-report-status"}, args...)...)
		q := result.Queue
		if q.Node != w.node || q.Target != identity || q.Domain != domain || !q.EnrollmentActive || q.EnrollmentRevision != 1 {
			t.Fatal("wrong reporter scope")
		}
		return q
	}
	attempt := func(cli reportUpgradeCLI, init bool, phase string) management.Receipt {
		t.Helper()
		action := "worker-report-init"
		if !init {
			action = "worker-report-set"
			profile.Schedule.Revision++
			put("profile.json", profile)
		}
		cli.run(t, nil, append([]string{action}, args...)...)
		cli.dispatch(t, args, dir, profile.Schedule, phase)
		select {
		case receipt := <-receipts:
			return receipt
		default:
			t.Fatal("no durable registry acknowledgment to lose or replay")
			return management.Receipt{}
		}
	}
	var prior *management.Receipt
	for i, cli := range []reportUpgradeCLI{old, current} {
		sequence := uint64(i + 1)
		lost := attempt(cli, i == 0, "RETRY_WAIT")
		original := read("reporter.json")
		dispatch := read("dispatch.json")
		var disk struct{ Pending []byte }
		must(t, json.Unmarshal(original, &disk))
		report, err := management.VerifyReport(disk.Pending, enrollment, time.Now())
		must(t, err)
		digest := storage.Hash(disk.Pending)
		if report.Sequence != sequence || report.Domain != domain || report.ConfigurationRevision != sequence ||
			lost.State != "COMPLETE" || lost.RequestDigest != digest || lost.ResultDigest != digest ||
			lost.ObservedUnix != report.ObservedUnix || len(report.ExternalCopies) != 1 ||
			report.ExternalCopies[0].Audit == nil || report.ExternalCopies[0].Audit.State != "VERIFIED_CIPHERTEXT" {
			t.Fatal("pending bytes differ from committed observation", sequence)
		}
		view, err := registry.Report(ctx, owner, enrollment.Tenant, w.node, domain, time.Minute)
		must(t, err)
		if view.Sequence != sequence || view.DocumentDigest != digest {
			t.Fatal("lost response preceded the durable report", sequence)
		}
		if i == 0 {
			if report.Format != management.ExternalAuditReportFormat || report.PeerDiscoveryState != "" ||
				status(old).PendingDigest != digest {
				t.Fatal("previous CLI did not retain the audited v6 report")
			}
			// A new signed rule is installed while the old bytes are still
			// pending. Rebuilding the report at retry time would now emit v7.
			push, _ := f.rules()
			cfg := f.replicationConfig(t, 0, 2, push)
			domainJobView(t, w, cfg).cancel()
		} else {
			push, _ := f.rules()
			if report.Format != management.PeerDiscoveryReportFormat || report.PeerDiscoveryState != "OBSERVED" ||
				len(report.PeerDiscovery) != 1 || report.PeerDiscovery[0].RuleID != push.ID(f.domain.Trust) ||
				report.PeerDiscovery[0].Phase != "PENDING" {
				t.Fatal("current CLI did not produce the bound v7 observation")
			}
			for _, action := range []string{"worker-report-status", "worker-report-loop"} {
				refusal, cancel := context.WithTimeout(ctx, 30*time.Second)
				cmd := exec.CommandContext(refusal, old.path, append([]string{action}, args...)...)
				out, err := cmd.Output()
				cancel()
				var exit *exec.ExitError
				var failure struct {
					Format string
					Error  struct {
						Code     string
						ExitCode int
					}
				}
				if !errors.As(err, &exit) || exit.ExitCode() != 4 || len(out) != 0 ||
					json.Unmarshal(exit.Stderr, &failure) != nil || failure.Format != "outpost-cli-1" ||
					failure.Error.Code != "INCOMPLETE_OR_CORRUPT" || failure.Error.ExitCode != 4 ||
					!bytes.Equal(read("reporter.json"), original) || !bytes.Equal(read("dispatch.json"), dispatch) {
					t.Fatal("prior CLI did not safely refuse the unknown pending report", action, err)
				}
			}
		}
		q := status(current)
		if q.Sequence != sequence || q.PendingDigest != digest || q.ObservedUnix != report.ObservedUnix ||
			(prior == nil) != (q.Acknowledged == nil) || prior != nil && *q.Acknowledged != *prior ||
			!bytes.Equal(read("reporter.json"), original) || !bytes.Equal(read("dispatch.json"), dispatch) {
			t.Fatal("cold open changed the pending queue, schedule or previous receipt", sequence)
		}
		replayed := attempt(current, false, "READY")
		q = status(current)
		if replayed != lost || q.Acknowledged == nil || *q.Acknowledged != lost || q.Sequence != sequence ||
			q.PendingDigest != "" || q.ObservedUnix != report.ObservedUnix || calls.Load() != int32(2*sequence) {
			t.Fatal("replay changed signed content, observation time, sequence or receipt", sequence)
		}
		prior = &replayed
		t.Logf("report upgrade replay format=%s sequence=%d digest=%s", report.Format, sequence, digest)
	}
}
