package managementservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

type pullFixture struct {
	*fixture
	profile  reportPullProfile
	file     string
	server   *httptest.Server
	node     ed25519.PrivateKey
	seen     atomic.Int32
	acks     atomic.Int32
	lost     atomic.Bool
	observed int64
	block    chan struct{}
	release  chan struct{}
}

func newPullFixture(t *testing.T) *pullFixture {
	t.Helper()
	f := newFixture(t)
	f.p.TimeoutMillis = 3000
	f.client.Timeout = 5 * time.Second
	remote := newFixture(t)
	cert, roots, e := remote.p.Local.TLS()
	must(t, e)
	client := remote.unknown.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	must(t, e)
	p := reportPullProfile{Format: reportPullFormat, Tenant: id("tenant"), Node: remote.p.Local.Node, Domain: id("domain"),
		Identity: command.Identity(client.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)), IntervalSeconds: 30,
		CAFile: remote.p.Local.CAFile, CertificateFile: filepath.Join(f.root, "collector.crt"), PrivateKeyFile: filepath.Join(f.root, "collector.key")}
	must(t, os.WriteFile(p.CertificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]}), 0600))
	must(t, os.WriteFile(p.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	x := &pullFixture{fixture: f, file: filepath.Join(f.root, "collector.json"), node: cert.PrivateKey.(ed25519.PrivateKey), profile: p, observed: time.Now().Unix() - 90}
	x.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, client.Certificate[0]) {
			t.Error("wrong collector")
			w.WriteHeader(403)
			return
		}
		if r.Method == "PUT" {
			x.acks.Add(1)
			if x.lost.Swap(false) {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
			return
		}
		if x.seen.Add(1) == 1 && x.block != nil {
			close(x.block)
			select {
			case <-x.release:
			case <-r.Context().Done():
				return
			}
		}
		report := management.Report{Format: management.ReportFormat, Tenant: p.Tenant, Node: p.Node, Domain: p.Domain, Sequence: 1, EnrollmentRevision: 1, ConfigurationRevision: 1, ObservedUnix: x.observed, Space: management.Space{State: "UNKNOWN"}, Generations: []management.Generation{}, Jobs: []management.Job{}}
		raw, err := management.SignReport(report, x.enrollment(), x.node, time.Now())
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	x.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	x.server.StartTLS()
	t.Cleanup(x.server.Close)
	x.profile.Endpoint = x.server.URL
	x.write(t, x.profile)
	return x
}

func (x *pullFixture) write(t *testing.T, p reportPullProfile) {
	t.Helper()
	raw, e := json.Marshal(p)
	must(t, e)
	must(t, os.WriteFile(x.file, raw, 0600))
}

func (x *pullFixture) enrollment() management.Enrollment {
	p := x.profile
	return management.Enrollment{Format: management.EnrollmentFormat, Tenant: p.Tenant, Node: p.Node, PublicKey: x.node.Public().(ed25519.PublicKey), Class: "trusted", Revision: 1, NotBefore: x.observed - 30, ExpiresUnix: x.observed + 3600, Domains: []management.DomainAdmission{{Domain: p.Domain, Repository: id("repo"), Epoch: 1}}}
}

func (x *pullFixture) init(t *testing.T, endpoint string) *Service {
	t.Helper()
	ctx := t.Context()
	s, e := Open(ctx, x.p, true)
	must(t, e)
	p := x.profile
	principal := x.p.Principals[0]
	raw, e := management.SignEnrollment(x.enrollment(), x.owner)
	must(t, e)
	_, e = s.registry.ApplyEnrollment(ctx, principal, id("enroll"), "INITIAL_ENROLLMENT", raw, 0)
	must(t, e)
	key := func() ed25519.PublicKey { k, _, e := ed25519.GenerateKey(rand.Reader); must(t, e); return k }
	cfg := control.Config{Format: control.Format, Node: p.Node, Revision: 1, NotBefore: x.observed - 20, ExpiresUnix: x.observed + 1800,
		Limits:  control.Limits{Parallel: 1, AttemptMillis: 1000, PollSeconds: 1, CapacityBytes: 64 << 20, ReserveBytes: 8 << 20, SpoolBytes: 16 << 20, TelemetryBytes: 1 << 20},
		Nodes:   []policy.Node{{ID: p.Node, Class: "trusted", Endpoint: endpoint}},
		Domains: []control.Domain{{Trust: generation.Trust{Domain: p.Domain, Repository: id("repo"), Epoch: 1, Writer: key(), Maintenance: key()}, Planner: key(), Placement: policy.Placement{Domain: p.Domain, AllowedClasses: []string{"trusted"}, Holders: []string{p.Node}}}}}
	doc, e := control.Sign(cfg, x.owner)
	must(t, e)
	in := management.SignedMutation{Operation: id("cfg"), Reason: "POLICY_CHANGE", Document: doc}
	preview, e := s.registry.PreviewConfiguration(ctx, principal, p.Tenant, p.Node, in)
	must(t, e)
	in.PreviewDigest = preview.CandidateDigest
	_, e = s.registry.ApplyConfiguration(ctx, principal, p.Tenant, p.Node, in)
	must(t, e)
	must(t, s.EnableReportPull(x.file))
	return s
}

func (x *pullFixture) change(t *testing.T, action string, rev uint64, want int) management.ReportPullStatus {
	t.Helper()
	p := x.profile
	url := x.p.Origin + "/api/v1/tenants/" + p.Tenant + "/nodes/" + p.Node + "/domains/" + p.Domain + "/report-pull"
	method := "GET"
	var body []byte
	if action != "" {
		method = "POST"
		body, _ = json.Marshal(management.ReportPullControl{Format: management.ReportPullControlFormat, Action: action, ExpectedRevision: rev})
	}
	req, e := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
	must(t, e)
	req.Header.Set("X-Outpost-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	res, e := x.client.Do(req)
	must(t, e)
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("%s expected %d got %d", action, want, res.StatusCode)
	}
	var out management.ReportPullStatus
	if want == 200 {
		must(t, json.NewDecoder(res.Body).Decode(&out))
	}
	return out
}

func TestReportPullServiceOwnerControlsAndDurableReplay(t *testing.T) {
	x := newPullFixture(t)
	ctx := t.Context()
	s := x.init(t, x.server.URL)
	cancel, done := start(t, s, x.client)
	st := x.change(t, "", 0, 200)
	if st.Revision != 1 || st.Enabled || st.Phase != "IDLE" || x.seen.Load() != 0 {
		t.Fatal(st)
	}
	x.lost.Store(true)
	st = x.change(t, "collect", st.Revision, 200)
	if st.Enabled || st.Phase != "FAILED" || st.LastSuccessUnix != 0 || st.ErrorCode != "UNAVAILABLE" || x.acks.Load() != 1 {
		t.Fatal(st)
	}
	x.change(t, "collect", 1, 409)
	if x.seen.Load() != 1 {
		t.Fatal("stale action reached worker")
	}
	stop(t, cancel, done)
	must(t, s.Close())
	s, e := Open(ctx, x.p, false)
	must(t, e)
	defer s.Close()
	must(t, s.EnableReportPull(x.file))
	cancel, done = start(t, s, x.client)
	defer stop(t, cancel, done)
	if got := x.change(t, "", 0, 200); got != st {
		t.Fatal("lost state", got)
	}
	st = x.change(t, "collect", st.Revision, 200)
	if st.Phase != "DELIVERED" || st.Enabled || st.LastSuccessUnix < st.LastAttemptUnix || x.acks.Load() != 2 {
		t.Fatal(st)
	}
	view, e := s.registry.Report(ctx, x.p.Principals[0], st.Tenant, st.Node, st.Domain, time.Minute)
	must(t, e)
	if view.ObservedUnix != x.observed || view.Sequence != 1 || view.State != "STALE" {
		t.Fatal("delivery changed age", view)
	}
	st = x.change(t, "enable", st.Revision, 200)
	if !st.Enabled {
		t.Fatal(st)
	}
	st = x.change(t, "disable", st.Revision, 200)
	if st.Enabled || x.seen.Load() != 2 {
		t.Fatal("unexpected background delivery", st)
	}
}

func TestReportPullScheduleRestartsAndSerializesWithOwner(t *testing.T) {
	x := newPullFixture(t)
	x.block = make(chan struct{})
	x.release = make(chan struct{})
	s := x.init(t, x.server.URL)
	c := s.pull
	ctx := t.Context()
	must(t, c.prepare())
	p := x.profile
	grant, e := c.handle(ctx, x.p.Principals[0], p.Tenant, p.Node, p.Domain, &management.ReportPullControl{Format: management.ReportPullControlFormat, Action: "enable", ExpectedRevision: 1})
	must(t, e)
	if !grant.Enabled || x.seen.Load() != 0 {
		t.Fatal(grant)
	}
	must(t, s.Close())
	s, e = Open(ctx, x.p, false)
	must(t, e)
	defer s.Close()
	must(t, s.EnableReportPull(x.file))
	cancel, done := start(t, s, x.client)
	defer stop(t, cancel, done)
	select {
	case <-x.block:
	case <-time.After(5 * time.Second):
		t.Fatal("enabled poll did not resume")
	}
	st := x.change(t, "", 0, 200)
	if st.Phase != "ACTIVE" || !st.Enabled || st.Revision <= grant.Revision {
		t.Fatal(st)
	}
	x.change(t, "collect", st.Revision, 409)
	close(x.release)
	limit := time.Now().Add(5 * time.Second)
	for st.Phase == "ACTIVE" && time.Now().Before(limit) {
		time.Sleep(10 * time.Millisecond)
		st = x.change(t, "", 0, 200)
	}
	if st.Phase != "DELIVERED" || !st.Enabled || x.seen.Load() != 1 {
		t.Fatal(st)
	}
	must(t, s.pull.tick(ctx))
	if x.seen.Load() != 1 {
		t.Fatal("poll interval not respected")
	}
}

func TestReportPullBindingRejectsRedirectionAndRecoversInterruptedIntent(t *testing.T) {
	x := newPullFixture(t)
	s := x.init(t, "https://other.invalid")
	ctx := t.Context()
	c := s.pull
	must(t, c.prepare())
	p := x.profile
	act := func(action string) (management.ReportPullStatus, error) {
		return c.handle(ctx, x.p.Principals[0], p.Tenant, p.Node, p.Domain, &management.ReportPullControl{Format: management.ReportPullControlFormat, Action: action, ExpectedRevision: c.latest.Status.Revision})
	}
	if _, e := act("enable"); !errors.Is(e, management.ErrDenied) {
		t.Fatal(e)
	}
	got, e := act("collect")
	must(t, e)
	if got.Phase != "FAILED" || got.ErrorCode != "DENIED" || x.seen.Load() != 0 {
		t.Fatal("redirected outside signed policy", got)
	}
	v := c.latest
	v.Status.Enabled, v.Actor = true, x.p.Principals[0].Actor
	v.Status.Phase, v.Status.ErrorCode = "ACTIVE", ""
	must(t, c.save(v))
	must(t, s.Close())
	s, e = Open(ctx, x.p, false)
	must(t, e)
	must(t, s.EnableReportPull(x.file))
	c = s.pull
	must(t, c.prepare())
	if !c.latest.Status.Enabled || c.latest.Status.Phase != "FAILED" || c.latest.Status.ErrorCode != "UNAVAILABLE" {
		t.Fatal(c.latest)
	}
	if _, e = act("disable"); e != nil {
		t.Fatal("cannot withdraw grant", e)
	}
	// Simulate a saved old authorization. A new local binding must be idle.
	v = c.latest
	v.Status.Enabled, v.Actor = true, x.p.Principals[0].Actor
	must(t, c.save(v))
	rev := c.latest.Status.Revision
	must(t, s.Close())
	x.profile.IntervalSeconds++
	x.write(t, x.profile)
	s, e = Open(ctx, x.p, false)
	must(t, e)
	defer s.Close()
	must(t, s.EnableReportPull(x.file))
	c = s.pull
	must(t, c.prepare())
	if c.latest.Status.Enabled || c.latest.Status.Revision <= rev || c.latest.Status.Phase != "IDLE" {
		t.Fatal(c.latest)
	}
	raw, e := s.state.Read(pullFile)
	must(t, e)
	must(t, s.state.Write(pullFile, bytes.Replace(raw, []byte("IDLE"), []byte("ACTIVE"), 1)))
	if _, e = act("collect"); !errors.Is(e, management.ErrInvalid) {
		t.Fatal("tampered control accepted", e)
	}
	if e = c.prepare(); !errors.Is(e, management.ErrInvalid) {
		t.Fatal("tampered file was reset", e)
	}
	if x.seen.Load() != 0 {
		t.Fatal("contacted receiver")
	}
}

func TestReportPullBrokenJournalLeavesOnlyTheReportChannelOffline(t *testing.T) {
	x := newPullFixture(t)
	s := x.init(t, x.server.URL)
	defer s.Close()
	unreadable := []byte("{}")
	must(t, s.state.Write(pullFile, unreadable))
	var failures atomic.Int32
	s.ReportPullUnavailable = func() { failures.Add(1) }
	cancel, done := start(t, s, x.client)
	defer stop(t, cancel, done)
	x.change(t, "", 0, 404)
	x.change(t, "collect", 1, 404)
	raw, e := s.state.Read(pullFile)
	must(t, e)
	if !bytes.Equal(raw, unreadable) || failures.Load() != 1 || x.seen.Load() != 0 {
		t.Fatal("failed report journal was reused")
	}
	if _, e := s.Status(t.Context()); e != nil {
		t.Fatal(e)
	}
}

func TestReportPullProfileIsolation(t *testing.T) {
	x := newPullFixture(t)
	s, e := Open(t.Context(), x.p, true)
	must(t, e)
	defer s.Close()
	for _, change := range []func(*reportPullProfile){
		func(p *reportPullProfile) { p.CAFile = x.p.Local.CAFile },
		func(p *reportPullProfile) { p.IntervalSeconds = 29 },
		func(p *reportPullProfile) { p.IntervalSeconds = 86401 },
		func(p *reportPullProfile) { p.Identity = storage.Hash([]byte("other")) },
		func(p *reportPullProfile) { p.Identity = p.Node },
		func(p *reportPullProfile) { p.Identity = x.p.Local.Node },
		func(p *reportPullProfile) { p.Identity = x.p.Principals[0].Actor },
		func(p *reportPullProfile) { p.Endpoint = "http://receiver.invalid" },
		func(p *reportPullProfile) { p.Endpoint = "https://receiver.invalid/path" },
		func(p *reportPullProfile) { p.CertificateFile = "relative" },
	} {
		p := x.profile
		change(&p)
		x.write(t, p)
		if e = s.EnableReportPull(x.file); e == nil {
			t.Fatal("unbound transport accepted")
		}
	}
	x.write(t, x.profile)
	must(t, s.EnableReportPull(x.file))
	if e = s.EnableReportPull(x.file); e == nil {
		t.Fatal("second profile accepted")
	}
}
