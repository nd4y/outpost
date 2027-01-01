package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

type dispatchCall struct {
	route    string
	status   int
	document []byte
}

type dispatchResponse struct {
	http.ResponseWriter
	record func(int)
}

func (w dispatchResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w dispatchResponse) WriteHeader(code int) {
	w.record(code)
	w.ResponseWriter.WriteHeader(code)
}

// This direct profile has no replica peer. Its unused fourth test certificate
// authenticates the owner, separate from the source, receiver and newly issued
// service certificate. The offline policy signer never becomes a TLS client.
func dispatchManagement(t *testing.T, f *fixture, service tls.Certificate, policy []byte, calls chan<- dispatchCall) (*management.Registry, *httptest.Server, *http.Client, management.Principal, string) {
	t.Helper()
	ctx := t.Context()
	leaf := func(c tls.Certificate) *x509.Certificate {
		cert, err := x509.ParseCertificate(c.Certificate[0])
		must(t, err)
		return cert
	}
	g := f.grant
	ownerCert := f.replicaCertificate
	owner := management.Principal{
		Actor: peer.Identity(leaf(ownerCert)), Roles: []string{"owner"},
		Scopes: []management.Scope{{Tenant: g.Tenant, Domain: g.Trust.Domain}},
	}
	serviceID := peer.Identity(leaf(service))
	r, err := management.Open(management.Options{
		Directory: filepath.Join(f.base, "management"), Initialize: true, JournalCopy: true,
		Owner: f.b.Local.Owner, Signer: service.PrivateKey.(ed25519.PrivateKey),
	})
	must(t, err)
	t.Cleanup(func() { r.Close() })
	src, err := tls.LoadX509KeyPair(f.b.Local.CertificateFile, f.b.Local.PrivateKeyFile)
	must(t, err)
	for _, cert := range []tls.Certificate{f.destination, src} {
		c := leaf(cert)
		enroll := management.Enrollment{
			Format: management.EnrollmentFormat, Tenant: g.Tenant, Node: peer.Identity(c),
			PublicKey: c.PublicKey.(ed25519.PublicKey), Class: "trusted", Revision: 1,
			NotBefore: g.NotBefore, ExpiresUnix: g.ExpiresUnix,
			Domains: []management.DomainAdmission{{Domain: g.Trust.Domain, Repository: g.Trust.Repository, Epoch: g.Trust.Epoch}},
		}
		raw, err := management.SignEnrollment(enroll, f.ownerSigner)
		must(t, err)
		_, err = r.ApplyEnrollment(ctx, owner, storage.Hash([]byte("enroll-"+enroll.Node)), "INITIAL_ENROLLMENT", raw, 0)
		must(t, err)
	}
	input := management.SignedMutation{Operation: storage.Hash([]byte("dispatch-policy")), Reason: "POLICY_CHANGE", Document: policy}
	preview, err := r.PreviewConfiguration(ctx, owner, g.Tenant, g.Ingress, input)
	must(t, err)
	input.PreviewDigest = preview.CandidateDigest
	_, err = r.ApplyConfiguration(ctx, owner, g.Tenant, g.Ingress, input)
	must(t, err)
	handler, err := management.Handler(r, management.HTTPOptions{
		Principals: []management.Principal{owner}, Relays: map[string][]string{g.Source: {g.Ingress}},
		Origin: "https://management.invalid", Concurrency: 2, Timeout: 5 * time.Second, ReportMaxAge: time.Minute,
	})
	must(t, err)
	prefix := "/api/v1/tenants/" + g.Tenant + "/nodes/" + g.Ingress + "/domains/" + g.Trust.Domain + "/source-schedule"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) || peer.Identity(r.TLS.PeerCertificates[0]) != g.Source {
			handler.ServeHTTP(w, r)
			return
		}
		// Record only the source schedule traffic, before the response can
		// reach the client. The real handler still owns framing and deadlines.
		call := dispatchCall{route: r.Method + " " + strings.TrimPrefix(r.URL.Path, prefix)}
		var raw bytes.Buffer
		captureDocument := call.route == "PUT /observation" || call.route == "PUT /refusal"
		if captureDocument {
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(r.Body, &raw), r.Body}
		}
		handler.ServeHTTP(dispatchResponse{w, func(status int) {
			call.status = status
			if captureDocument {
				var upload struct{ Document []byte }
				if json.Unmarshal(raw.Bytes(), &upload) != nil || len(upload.Document) == 0 {
					t.Error("invalid source schedule document upload")
				}
				call.document = upload.Document
			}
			select {
			case calls <- call:
			default:
				t.Error("unexpected extra source requests")
			}
		}}, r)
	}))
	server.TLS, err = peer.AuthenticatedServerTLS(service, f.roots, serviceID)
	must(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	client, _, err := peer.AuthenticatedHTTP(server.URL, ownerCert, f.roots, owner.Actor, serviceID,
		peer.Limits{Concurrency: 1, Attempts: 1, Timeout: 8 * time.Second})
	must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	return r, server, client, owner, serviceID
}

// Exercise owner HTTP admission, real source mTLS, console consent, selected
// CLI and signed receipt readback. Installation is not a successful backup.
func TestSourceAssignmentDispatchConsoleProcess(t *testing.T) {
	checkSourceAssignmentConsoleProcess(t, false)
}

func TestSourceAssignmentRefusalConsoleProcess(t *testing.T) {
	checkSourceAssignmentConsoleProcess(t, true)
}

func checkSourceAssignmentConsoleProcess(t *testing.T, refusal bool) {
	t.Helper()
	if os.Getenv("OUTPOST_DISPATCH_CONSOLE_FLOW") != "1" {
		t.Skip("selected CLI and admitted fixture root required")
	}
	binary, expected := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_CURRENT_SHA256")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("explicit resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != expected || len(revision) != 40 {
		t.Fatal("selected CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)

	var service tls.Certificate
	f := newFixtureWithOptions(t, 3600, &service, nil, fixtureOptions{ConsoleInitializes: true})
	for path, name := range map[*string]string{&f.b.Local.CertificateFile: "source.crt", &f.b.Local.PrivateKeyFile: "source.key", &f.b.Local.CAFile: "ca.crt"} {
		dst := filepath.Join(f.base, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	profile := filepath.Join(f.base, "bootstrap.json")
	bootstrap, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(profile, bootstrap, 0600))
	receiverPolicy, policy, mounted := signedAssignmentPolicy(t, f)
	original := bytes.Clone(policy)
	calls := make(chan dispatchCall, 12)
	registry, server, client, owner, serviceID := dispatchManagement(t, f, service, policy, calls)
	g := f.grant
	ctx := t.Context()
	path := server.URL + "/api/v1/tenants/" + g.Tenant + "/nodes/" + g.Ingress + "/domains/" + g.Trust.Domain + "/source-schedule"
	exchange := func(control *management.SourceScheduleControl) management.SourceScheduleStatus {
		t.Helper()
		var body io.Reader
		method := http.MethodGet
		if control != nil {
			data, err := json.Marshal(control)
			must(t, err)
			method, body = http.MethodPost, bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, path, body)
		must(t, err)
		if control != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Outpost-Request", "1")
		}
		reply, err := client.Do(req)
		must(t, err)
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			t.Fatalf("owner %s returned HTTP %d", method, reply.StatusCode)
		}
		var status management.SourceScheduleStatus
		must(t, json.NewDecoder(io.LimitReader(reply.Body, 8192)).Decode(&status))
		if status.Service != serviceID || status.ConfigurationDigest != storage.Hash(policy) || status.Source != g.Source ||
			status.Profile != g.Profile || status.Tenant != g.Tenant || status.Node != g.Ingress || status.Domain != g.Trust.Domain {
			t.Fatal("unexpected owner readback scope")
		}
		return status
	}
	checkReadback := func(step int, installed management.SourceScheduleStatus, document []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, path+"/observation", nil)
		must(t, err)
		reply, err := client.Do(req)
		must(t, err)
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			t.Fatalf("step %d: owner observation returned HTTP %d", step, reply.StatusCode)
		}
		var view management.SourceObservationView
		must(t, json.NewDecoder(io.LimitReader(reply.Body, 16<<10)).Decode(&view))
		if view.Format != "outpost-source-observation-view-1" || view.Tenant != installed.Tenant ||
			view.Node != installed.Node || view.Domain != installed.Domain || view.Source != installed.Source ||
			view.Profile != installed.Profile || view.ConfigurationDigest != installed.ConfigurationDigest ||
			view.Revision != installed.Revision || view.OrderDigest != installed.OrderDigest {
			t.Fatalf("step %d: observation view changed assignment scope", step)
		}
		if document == nil {
			if view.State != "NONE" || view.Observation != nil {
				t.Fatalf("step %d: unexpected observation for this installation", step)
			}
			return
		}
		got, err := json.Marshal(view.Observation)
		must(t, err)
		if view.State != "CURRENT" || !bytes.Equal(got, document) {
			t.Fatalf("step %d: owner did not receive the exact signed observation", step)
		}
	}
	cycle := func(step int) {
		t.Helper()
		timeout, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(timeout, "python3", "-I", "-B", filepath.Join(scripts, "source_dispatch_flow.py"),
			binary, revision, profile, server.URL, serviceID, fmt.Sprint(step))
		if refusal {
			cmd.Args = append(cmd.Args, "refusal")
		}
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("dispatch cycle %d: %v, %.1400s", step, err, out)
		}
	}
	checkAudit := func(wantOrders, wantReceipts, wantRefusals int) {
		t.Helper()
		events, _, err := registry.Audit(ctx, owner, g.Tenant, 0, 50)
		must(t, err)
		var orders, receipts, refusals int
		for _, event := range events {
			switch event.Action {
			case "SOURCE_SCHEDULE":
				if event.Actor != owner.Actor {
					t.Fatal("order not attributed to the owner")
				}
				orders++
			case "SOURCE_SCHEDULE_RECEIPT":
				if event.Actor != g.Source {
					t.Fatal("receipt not attributed to the source")
				}
				receipts++
			case "SOURCE_SCHEDULE_REFUSAL":
				if event.Actor != g.Source {
					t.Fatal("refusal not attributed to the source")
				}
				refusals++
			}
		}
		if orders != wantOrders || receipts != wantReceipts || refusals != wantRefusals {
			t.Fatalf("expected %d orders, %d installations, %d refusals, got %d, %d, %d", wantOrders, wantReceipts, wantRefusals, orders, receipts, refusals)
		}
	}
	remote := exchange(nil)
	if remote.Phase != "NONE" || remote.Revision != 0 {
		t.Fatal("unexpected initial assignment")
	}
	var ready, held ScheduleStatus
	var installed management.SourceScheduleStatus
	steps := 10
	if refusal {
		steps = 3
	}
	for step := 1; step <= steps; step++ {
		if step == 7 {
			// Renew only the signed revision at the same management service.
			// The original private mount must remain unchanged across restarts.
			checkAudit(4, 3, 0)
			receiverPolicy.Revision++
			policy, err = control.Sign(receiverPolicy, f.ownerSigner)
			must(t, err)
			input := management.SignedMutation{
				Operation: storage.Hash([]byte("renew-dispatch-policy")), Reason: "POLICY_CHANGE",
				Document: policy, Expected: receiverPolicy.Revision - 1,
			}
			preview, err := registry.PreviewConfiguration(ctx, owner, g.Tenant, g.Ingress, input)
			must(t, err)
			input.PreviewDigest = preview.CandidateDigest
			_, err = registry.ApplyConfiguration(ctx, owner, g.Tenant, g.Ingress, input)
			must(t, err)
			remote = exchange(nil)
			if remote.Phase != "NONE" || remote.Revision != installed.Revision || remote.LocalRevision != 0 {
				t.Fatal("renewal inherited a receipt or lost assignment history")
			}
		}
		// In the ordinary flow, enabled orders 2 and 6 arrive during local holds.
		// In the refusal flow, only step 3 corrects the first order.
		switch step {
		case 1, 3, 5, 6, 7, 9, 10:
			control := management.SourceScheduleControl{
				Format: "outpost-source-schedule-control-1", OperationID: storage.Hash([]byte(fmt.Sprint("owner-order-", step))),
				ExpectedRevision: remote.Revision, Source: g.Source, Profile: g.Profile,
				ConfigurationDigest: storage.Hash(policy), Enabled: step != 6 && step != 7, IntervalMinutes: 15,
			}
			if refusal && step == 3 {
				control.IntervalMinutes = 30
			}
			remote = exchange(&control)
			if remote.Phase != "PENDING" || remote.OperationID != control.OperationID || remote.Revision != control.ExpectedRevision+1 ||
				remote.Enabled != control.Enabled || remote.IntervalMinutes != control.IntervalMinutes || remote.AppliedUnix != 0 ||
				remote.LocalRevision != 0 || remote.RefusalReason != "" || remote.MinimumMinutes != 0 || !storage.ID(remote.OrderDigest) {
				t.Fatalf("step %d: new order was not pending", step)
			}
		}
		started := time.Now().Unix()
		cycle(step)
		pinned, err := os.ReadFile(mounted)
		must(t, err)
		if !bytes.Equal(pinned, original) {
			t.Fatalf("step %d: changed the original policy mount", step)
		}
		observed := exchange(nil)
		a, err := Open(ctx, f.b, false)
		must(t, err)
		local, err := a.ScheduleStatus(ctx)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, err)
		must(t, a.Close())
		if head.Phase != "IDLE" || head.Sequence != 0 || head.Generation != "" || local.Operation != "" || local.PassID != "" ||
			local.LastSequence != 0 || local.Attempts != 0 || local.RetryUnix != 0 || local.ErrorCode != "" {
			t.Fatalf("step %d: installation unexpectedly attempted a capture", step)
		}
		expect := func(route string, status int) []byte {
			t.Helper()
			select {
			case call := <-calls:
				if call.route != route || call.status != status {
					t.Fatalf("step %d: expected %s HTTP %d, received a different request or status %d", step, route, status, call.status)
				}
				return call.document
			default:
				t.Fatalf("step %d: missing %s", step, route)
				return nil
			}
		}
		if refusal {
			var latest []byte
			switch step {
			case 1:
				expect("GET /assignment", http.StatusOK)
				raw := expect("PUT /refusal", http.StatusOK)
				cert, err := tls.LoadX509KeyPair(f.b.Local.CertificateFile, f.b.Local.PrivateKeyFile)
				must(t, err)
				want, err := sourceorder.SignRefusal(sourceorder.Refusal{
					Tenant: g.Tenant, Node: g.Ingress, Domain: g.Trust.Domain, Source: g.Source, Profile: g.Profile,
					OperationID: remote.OperationID, Revision: 1, OrderDigest: remote.OrderDigest,
					Reason: sourceorder.IntervalBelowLocalMinimum, MinimumMinutes: 30,
				}, cert.PrivateKey.(ed25519.PrivateKey))
				must(t, err)
				remote.Phase, remote.RefusalReason, remote.MinimumMinutes = "REFUSED", sourceorder.IntervalBelowLocalMinimum, 30
				if !bytes.Equal(raw, want) || observed != remote || local.Phase != "PAUSED" || local.Config.Enabled ||
					local.Config.Revision != 1 || local.Config.managed() || local.Config.IntervalSeconds != 1800 {
					t.Fatal("refusal changed the initial local schedule or did not match the order")
				}
				held = local
				checkAudit(1, 0, 1)
			case 2:
				expect("GET /assignment", http.StatusConflict)
				if observed != remote || local != held {
					t.Fatal("restart changed or installed the refused assignment")
				}
				checkAudit(1, 0, 1)
			case 3:
				expect("GET /assignment", http.StatusOK)
				expect("PUT /receipt", http.StatusOK)
				latest = expect("PUT /observation", http.StatusOK)
				cfg := local.Config
				remote.Phase, remote.LocalRevision, remote.AppliedUnix = "APPLIED", 2, cfg.AssignmentAppliedUnix
				if observed != remote || remote.Revision != 2 || local.Phase != "READY" || !cfg.Enabled ||
					cfg.Revision != 2 || cfg.AssignmentRevision != remote.Revision || cfg.AssignmentService != serviceID ||
					cfg.AssignmentPolicy != storage.Hash(policy) || cfg.AssignmentDigest != remote.OrderDigest ||
					cfg.AssignmentUntilUnix != remote.ExpiresUnix || cfg.IntervalSeconds != 1800 ||
					remote.AppliedUnix < remote.IssuedUnix || remote.AppliedUnix >= remote.ExpiresUnix ||
					cfg.StartUnix != remote.AppliedUnix+1800 || local.NextUnix != cfg.StartUnix {
					t.Fatal("corrected order was not acknowledged with its own local revision and first interval")
				}
				checkAudit(2, 1, 1)
			}
			if len(calls) != 0 {
				t.Fatalf("step %d: unexpected request in refusal flow", step)
			}
			checkReadback(step, observed, latest)
			continue
		}
		switch step {
		case 2, 3, 4:
			if observed != remote || local.Config.Revision != 3 || local.Config.Enabled || local.Phase != "PAUSED" {
				t.Fatalf("step %d: emergency stop was overridden or acknowledged a waiting order", step)
			}
			if step == 2 {
				held = local
			} else if local != held {
				t.Fatalf("step %d: release or restart changed the held schedule", step)
			}
		case 7:
			if observed != remote || observed.Phase != "PENDING" || local.Config.Revision != 6 ||
				local.Config.Enabled || local.Phase != "PAUSED" || local.Config.AssignmentAppliedUnix < observed.IssuedUnix ||
				local.Config.AssignmentAppliedUnix >= observed.ExpiresUnix {
				t.Fatal("policy approval resumed work or sent a receipt before the next poll")
			}
			held = local
			installed = remote
			installed.AppliedUnix = local.Config.AssignmentAppliedUnix
		case 9:
			if observed != remote || observed.Phase != "PENDING" || !observed.Enabled || local != held {
				t.Fatal("release admitted an enabled order issued during the policy hold")
			}
		default:
			want := map[int]uint64{1: 2, 5: 4, 6: 5, 8: 6, 10: 7}[step]
			if step == 8 && local != held {
				t.Fatal("restart or receipt delivery reinstalled the reviewed policy")
			}
			remote.Phase, remote.LocalRevision, remote.AppliedUnix = "APPLIED", want, local.Config.AssignmentAppliedUnix
			if observed != remote || observed.AppliedUnix < observed.IssuedUnix || observed.AppliedUnix >= observed.ExpiresUnix ||
				local.Config.Revision != want || local.Config.Enabled != observed.Enabled ||
				observed.Enabled && local.Phase != "READY" || !observed.Enabled && local.Phase != "PAUSED" {
				t.Fatalf("step %d: registry receipt does not match local installation (phase %s, remote %d, local %d)",
					step, observed.Phase, observed.Revision, local.Config.Revision)
			}
			installed = observed
			if step == 1 {
				ready = local
			}
		}
		cfg := local.Config
		if cfg.AssignmentRevision != installed.Revision || cfg.AssignmentService != serviceID || cfg.AssignmentPolicy != installed.ConfigurationDigest ||
			cfg.AssignmentDigest != installed.OrderDigest || cfg.AssignmentAppliedUnix != installed.AppliedUnix ||
			cfg.AssignmentUntilUnix != installed.ExpiresUnix || cfg.IntervalSeconds != 900 || cfg.StartUnix != installed.AppliedUnix+900 ||
			local.NextUnix != cfg.StartUnix {
			t.Fatalf("step %d: changed assignment binding or initial delay", step)
		}
		upload := func(status int, schedule ScheduleStatus, hold bool) ([]byte, int64) {
			t.Helper()
			document := expect("PUT /observation", status)
			var o sourceorder.Observation
			must(t, storage.Decode(document, &o, sourceorder.MaxDocument))
			want, err := json.Marshal(sourceorder.Observation{
				Format: sourceorder.ObservationFormat, Tenant: g.Tenant, Node: g.Ingress, Domain: g.Trust.Domain,
				Source: g.Source, Profile: g.Profile, OperationID: installed.OperationID, Revision: installed.Revision,
				OrderDigest: installed.OrderDigest, LocalRevision: schedule.Config.Revision, ObservedUnix: o.ObservedUnix,
				UpdatedUnix: schedule.UpdatedUnix, Enabled: schedule.Config.Enabled, Hold: hold, Phase: schedule.Phase,
				NextUnix: schedule.NextUnix, Signature: o.Signature,
			})
			must(t, err)
			if !bytes.Equal(document, want) || len(o.Signature) != ed25519.SignatureSize ||
				o.ObservedUnix < started || o.ObservedUnix < o.UpdatedUnix || o.ObservedUnix > time.Now().Unix() {
				t.Fatalf("step %d: source observation differs from the signed local schedule", step)
			}
			return document, o.ObservedUnix
		}
		// Under a hold, only explicit review, approval or release may
		// fetch an order. Deliver the pending receipt without a fetch.
		var latest []byte
		if step == 1 || step == 2 || step == 5 || step == 6 || step == 10 {
			expect("GET /assignment", http.StatusOK)
			expect("PUT /receipt", http.StatusOK)
		}
		switch step {
		case 2:
			_, before := upload(http.StatusOK, ready, false)
			var after int64
			latest, after = upload(http.StatusOK, local, true)
			if after <= before {
				t.Fatal("local hold must supersede the earlier ready observation")
			}
		case 3, 4, 9:
			upload(http.StatusConflict, held, true)
			if step == 4 || step == 9 {
				expect("GET /assignment", http.StatusOK) // Explicit release review.
				expect("GET /assignment", http.StatusOK) // Normal poll after release.
			}
		case 7:
			expect("GET /assignment", http.StatusOK) // Explicit local review.
			expect("GET /assignment", http.StatusOK) // Recheck before installation.
		case 8:
			expect("PUT /receipt", http.StatusOK)
			latest, _ = upload(http.StatusOK, local, true)
		case 5, 6, 10:
			latest, _ = upload(http.StatusOK, local, false)
			if step == 5 {
				expect("GET /assignment", http.StatusOK) // Repeated poll, no reinstall or resend.
			}
		}
		if len(calls) != 0 {
			t.Fatalf("step %d: unexpected extra source-schedule requests", step)
		}
		checkReadback(step, observed, latest)
	}
	if refusal {
		t.Log("SOURCE_ASSIGNMENT_REFUSAL_CONSOLE_PASS")
	} else {
		checkAudit(7, 5, 0)
	}
}
