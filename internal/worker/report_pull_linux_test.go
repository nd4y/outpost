package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

func TestReportPullStartupHonorsQueueLockDeadlineAndPreservesPending(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	w := f.nodes[1]
	ctx := t.Context()
	cfg := f.config(t, 1, nil)
	must(t, w.admit(ctx, cfg))
	grant := workerEnrollment(t, f, 1)
	_, collector := f.ca.node(t)
	profile := ReportProfile{
		Format: ReportProfileFormat, Identity: collector, Endpoint: "https://collector.invalid", Domain: f.domain.Trust.Domain,
		EnrollmentFile: filepath.Join(f.base, "enrollment.json"),
		Schedule:       management.DispatchConfig{Format: management.DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 10, AttemptSeconds: 5},
	}
	reporter, err := w.OpenReporter(ctx, collector, profile.Domain, grant, true)
	must(t, err)
	must(t, reporter.SetDispatch(ctx, profile.Schedule))
	snapshot, err := w.ManagementSnapshot(ctx, grant, profile.Domain)
	must(t, err)
	pending, err := reporter.Enqueue(ctx, snapshot)
	must(t, err)
	must(t, reporter.Close())

	// An independent descriptor holds the same kernel lock as a separate
	// reporter process. Keep a watchdog so a regression cannot hang the suite.
	dir := filepath.Join(w.dir, "telemetry", "management", storage.Hash([]byte(collector+"/"+profile.Domain)))
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR, 0)
	must(t, err)
	defer lock.Close()
	must(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	short, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- w.EnableReportPull(short, profile, grant) }()
	select {
	case err = <-done:
		if !errors.Is(err, context.DeadlineExceeded) || w.reportPull != nil {
			t.Fatal("busy queue did not respect caller deadline", err)
		}
	case <-time.After(3 * time.Second):
		must(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_UN))
		t.Fatal("queue open ignored cancellation", <-done)
	}
	must(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_UN))
	must(t, w.EnableReportPull(ctx, profile, grant))
	status, err := w.reportPull.reporter.Status(ctx)
	must(t, err)
	if status.Sequence != 1 || status.PendingDigest != storage.Hash(pending) || status.Acknowledged != nil {
		t.Fatal("retry changed the pending observation")
	}
}

func TestReportPullRequiresInitializedPausedProfileAndCollectorMTLS(t *testing.T) {
	f := newFixture(t)
	server := f.endpoint(t, nil)
	w := f.nodes[1]
	ctx := context.Background()
	f.config(t, 1, nil)
	grant := workerEnrollment(t, f, 1)
	enrollment, err := management.VerifyEnrollment(grant, w.owner)
	must(t, err)
	cert, collector := f.ca.node(t)
	profile := ReportProfile{
		Format: ReportProfileFormat, Identity: collector, Endpoint: "https://collector.invalid", Domain: f.domain.Trust.Domain,
		EnrollmentFile: filepath.Join(f.base, "enrollment.json"),
		Schedule:       management.DispatchConfig{Format: management.DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 10, AttemptSeconds: 5},
	}
	if err = w.EnableReportPull(ctx, profile, grant); err == nil {
		t.Fatal("missing reporter initialized")
	}
	reporter, err := w.OpenReporter(ctx, collector, profile.Domain, grant, true)
	must(t, err)
	defer reporter.Close()
	if err = w.EnableReportPull(ctx, profile, grant); err == nil {
		t.Fatal("missing schedule accepted")
	}
	must(t, reporter.SetDispatch(ctx, profile.Schedule))
	for _, change := range []func(*ReportProfile){
		func(p *ReportProfile) { p.Schedule.Enabled = true },
		func(p *ReportProfile) { p.Schedule.Revision++ },
		func(p *ReportProfile) { p.Domain = storage.Hash([]byte("other")) },
		func(p *ReportProfile) { p.Identity = f.nodes[0].node },
		func(p *ReportProfile) { p.Identity = "" },
	} {
		wrong := profile
		change(&wrong)
		if err = w.EnableReportPull(ctx, wrong, grant); err == nil {
			t.Fatal("unbound profile enabled")
		}
	}
	if err = w.EnableReportPull(ctx, profile, workerEnrollment(t, f, 0)); err == nil {
		t.Fatal("another worker's grant accepted")
	}
	must(t, w.EnableReportPull(ctx, profile, grant))
	if err = w.EnableReportPull(ctx, profile, grant); err == nil {
		t.Fatal("second collector allowed")
	}

	path := "/v1/" + profile.Domain + "/management-report"
	request := management.ReportPullRequest{Format: management.ReportPullRequestFormat, Tenant: enrollment.Tenant, Node: w.node, Domain: profile.Domain, EnrollmentRevision: enrollment.Revision}
	body, err := json.Marshal(request)
	must(t, err)
	send := func(clientCert tls.Certificate, method, route string, payload []byte, modify func(http.Header), want int) []byte {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.ca.pool, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		req, e := http.NewRequestWithContext(ctx, method, server.URL+route, bytes.NewReader(payload))
		must(t, e)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Outpost-Request", "1")
		if modify != nil {
			modify(req.Header)
		}
		res, e := client.Do(req)
		must(t, e)
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, management.MaxReport+1))
		must(t, e)
		if res.StatusCode != want || want != 200 && len(data) != 0 || want == 200 && res.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s received status %d, length %d, want %d", method, res.StatusCode, len(data), want)
		}
		return data
	}
	send(cert, "POST", path, body, nil, 403)
	stop := start(t, w)
	wait(t, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.active != nil })
	send(f.nodes[0].cert, "POST", path, body, nil, 403)
	for _, modify := range []func(http.Header){
		func(h http.Header) { h.Del("X-Outpost-Request") },
		func(h http.Header) { h.Add("X-Outpost-Request", "1") },
		func(h http.Header) { h.Set("Content-Type", "text/plain") },
		func(h http.Header) { h.Set("Content-Encoding", "gzip") },
	} {
		send(cert, "POST", path, body, modify, 400)
	}
	send(cert, "GET", path, body, nil, 400)
	send(cert, "POST", path+"?", body, nil, 400)
	send(cert, "POST", path+"/receipt", body, nil, 400)
	send(cert, "POST", path, bytes.Repeat([]byte("x"), 4097), nil, 400)
	send(cert, "POST", path, bytes.Replace(body, []byte("{"), []byte("{\"format\":\"other\","), 1), nil, 400)
	request.EnrollmentRevision++
	other, err := json.Marshal(request)
	must(t, err)
	send(cert, "POST", path, other, nil, 400)
	w.reportPull.busy <- struct{}{}
	send(cert, "POST", path, body, nil, 429)
	<-w.reportPull.busy
	status, err := reporter.Status(ctx)
	must(t, err)
	if status.Sequence != 0 {
		t.Fatal("invalid request created report")
	}
	raw := send(cert, "POST", path, body, nil, 200)
	report, err := management.VerifyReport(raw, enrollment, time.Now())
	must(t, err)
	if report.Sequence != 1 || report.Domain != profile.Domain || report.ConfigurationRevision != 1 {
		t.Fatal("wrong signed scope")
	}
	if !bytes.Equal(raw, send(cert, "POST", path, body, nil, 200)) {
		t.Fatal("retry replaced pending report")
	}
	wrong, err := json.Marshal(management.Receipt{State: "COMPLETE"})
	must(t, err)
	send(cert, "PUT", path+"/receipt", wrong, nil, 409)

	// Exercise the real collector against the existing worker listener, including
	// the registry commit before the ACK and the worker's local durable queue.
	_, signer := key(t)
	registry, err := management.Open(management.Options{Directory: filepath.Join(f.base, "management"), Owner: f.owner.Public().(ed25519.PublicKey), Signer: signer, Initialize: true})
	must(t, err)
	defer registry.Close()
	owner := management.Principal{Actor: storage.Hash([]byte("owner")), Roles: []string{"owner"}, Scopes: []management.Scope{{Tenant: enrollment.Tenant, Domain: profile.Domain}}}
	_, err = registry.ApplyEnrollment(ctx, owner, storage.Hash([]byte("enroll-worker")), "INITIAL_ENROLLMENT", grant, 0)
	must(t, err)
	client, err := management.NewReportClient(server.URL, w.node, collector, cert, f.ca.pool, 5*time.Second)
	must(t, err)
	defer client.Close()
	receipt, err := registry.CollectReport(ctx, client, enrollment.Tenant, w.node, profile.Domain)
	must(t, err)
	if receipt.RequestDigest != storage.Hash(raw) {
		t.Fatal("collector changed report")
	}
	ack, err := json.Marshal(receipt)
	must(t, err)
	send(cert, "PUT", path+"/receipt", ack, nil, 204)
	next := send(cert, "POST", path, body, nil, 200)
	send(cert, "PUT", path+"/receipt", ack, nil, 204)
	status, err = reporter.Status(ctx)
	must(t, err)
	if status.Sequence != 2 || status.PendingDigest != storage.Hash(next) || status.Acknowledged == nil || *status.Acknowledged != receipt {
		t.Fatal("lost ack affected next sequence")
	}
	enabled := profile.Schedule
	enabled.Revision++
	enabled.Enabled = true
	must(t, reporter.SetDispatch(ctx, enabled))
	send(cert, "POST", path, body, nil, 403)
	send(cert, "PUT", path+"/receipt", ack, nil, 403)
	stop()
	send(cert, "POST", path, body, nil, 403)
}
