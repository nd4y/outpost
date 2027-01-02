package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

// Keep the same two ordinary requests in flight from before admission through
// the signed acknowledgement. Only a worker pause can stop the pending PUT
// within the command deadline, well before the transfer's own timeout.
func TestWorkerPauseCompletesThroughBusyManagementAPI(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 60000
	started, stopped := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut || !held.CompareAndSwap(false, true) {
				next.ServeHTTP(out, r)
				return
			}
			if _, err := io.Copy(io.Discard, http.MaxBytesReader(out, r.Body, generation.MaxCatalog)); err != nil {
				t.Error("could not drain the peer PUT")
				return
			}
			close(started)
			<-r.Context().Done()
			close(stopped)
		})
	})
	w := f.nodes[0]
	push, _ := f.jobs()
	f.config(t, 1, []control.Job{push})
	cert, target := f.ca.node(t)
	operatorCert, actor := f.ca.node(t)
	signer := cert.PrivateKey.(ed25519.PrivateKey)
	registry, err := management.Open(management.Options{
		Directory: filepath.Join(f.base, "management"), Owner: w.owner, Signer: signer, Initialize: true,
	})
	must(t, err)
	defer registry.Close()
	enrolled := make([][]byte, len(f.nodes))
	for i := range f.nodes {
		enrolled[i] = workerEnrollment(t, f, i)
	}
	grant, err := management.VerifyEnrollment(enrolled[0], w.owner)
	must(t, err)
	trust := f.domain.Trust
	owner := management.Principal{Actor: actor, Roles: []string{"owner"},
		Scopes: []management.Scope{{Tenant: grant.Tenant, Domain: trust.Domain}}}
	ctx := context.Background()
	for i, n := range f.nodes {
		_, err = registry.ApplyEnrollment(ctx, owner, storage.Hash([]byte("enroll/"+n.node)), "INITIAL_ENROLLMENT", enrolled[i], 0)
		must(t, err)
	}
	cfg := f.cfg
	cfg.Node, cfg.Domains, cfg.Jobs = w.node, []control.Domain{f.domain}, []control.Job{push}
	authority, err := command.SignAuthority(command.Authority{
		Format: command.AuthorityFormat, Service: signer.Public().(ed25519.PublicKey), Node: w.node,
		Tenant: grant.Tenant, Domain: trust.Domain, Repository: trust.Repository, WriterEpoch: trust.Epoch,
		AuthorityEpoch: 1, Kinds: []string{"pause"}, NotBefore: cfg.NotBefore, ExpiresUnix: cfg.ExpiresUnix,
	}, f.owner)
	must(t, err)
	cfg.Commands = []json.RawMessage{authority}
	signed, err := control.Sign(cfg, f.owner)
	must(t, err)
	input := management.SignedMutation{Operation: storage.Hash([]byte("config")), Reason: "POLICY_CHANGE", Document: signed}
	preview, err := registry.PreviewConfiguration(ctx, owner, grant.Tenant, w.node, input)
	must(t, err)
	input.PreviewDigest = preview.CandidateDigest
	_, err = registry.ApplyConfiguration(ctx, owner, grant.Tenant, w.node, input)
	must(t, err)
	must(t, w.Accept(ctx, signed))

	const normal = 2
	handler, err := management.Handler(registry, management.HTTPOptions{
		Principals: []management.Principal{owner}, Origin: "https://management.invalid",
		Concurrency: normal, Timeout: 10 * time.Second, ReportMaxAge: time.Minute,
	})
	must(t, err)
	ready, release := make(chan int, normal), make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/session" {
			out = heldCommandSessionResponse{out, ready, release}
		}
		handler.ServeHTTP(out, r)
	}))
	server.TLS, err = control.ServerTLS(cert, w.roots, target)
	must(t, err)
	server.StartTLS()
	defer server.Close()
	client, err := management.NewReportClient(server.URL, target, w.node, w.cert, w.roots, 8*time.Second)
	must(t, err)
	defer client.Close()
	operator := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: w.roots, Certificates: []tls.Certificate{operatorCert}},
	}}
	defer operator.CloseIdleConnections()

	start(t, f.nodes[1])
	stop := start(t, w)
	defer stop()
	select {
	case <-started:
	case <-time.After(12 * time.Second):
		t.Fatal("push did not reach the peer")
	}
	busy, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	finished := make(chan int, normal)
	for range normal {
		go func() {
			res, err := operator.Get(server.URL + "/api/v1/session")
			if err != nil {
				finished <- 0
				return
			}
			res.Body.Close()
			finished <- res.StatusCode
		}()
	}
	unblock := sync.OnceFunc(func() {
		close(release)
		for range normal {
			if <-finished != http.StatusOK {
				t.Error("ordinary request did not survive until release")
			}
		}
	})
	defer unblock()
	for range normal {
		select {
		case code := <-ready:
			if code != http.StatusOK {
				t.Fatal("session did not occupy a normal slot")
			}
		case <-busy.Done():
			t.Fatal("ordinary requests did not reach the barrier")
		}
	}
	pause := command.Request{
		Operation: storage.Hash([]byte("pause-active-push")), Reason: "OPERATOR_REQUEST", Tenant: grant.Tenant,
		Domain: trust.Domain, Kind: "pause", ExpectedRevision: cfg.Revision, Authority: authority, ExpiresUnix: time.Now().Unix() + 120,
	}
	base := server.URL + "/api/v1/tenants/" + grant.Tenant
	operation := base + "/operations/" + pause.Operation
	request := func(method, url string, body []byte, want int) management.Receipt {
		t.Helper()
		req, err := http.NewRequestWithContext(busy, method, url, bytes.NewReader(body))
		must(t, err)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Outpost-Request", "1")
		}
		res, err := operator.Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("management %s: got %d, want %d", method, res.StatusCode, want)
		}
		var receipt management.Receipt
		if want != http.StatusTooManyRequests {
			must(t, json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&receipt))
		}
		return receipt
	}
	request(http.MethodGet, operation, nil, http.StatusTooManyRequests)
	raw, err := json.Marshal(pause)
	must(t, err)
	admitted := request(http.MethodPost, base+"/nodes/"+w.node+"/commands", raw, http.StatusAccepted)
	if admitted.Operation != pause.Operation || admitted.State != "ADMITTED" {
		t.Fatal("management did not admit the requested pause")
	}
	page, err := client.Commands(busy, grant, w.owner, 1, "")
	must(t, err)
	if len(page.Commands) != 1 {
		t.Fatal("expected exactly one pending command")
	}
	envelope := page.Commands[0].Document
	before, err := w.Status(busy)
	must(t, err)
	if before.Jobs[push.Operation].Phase != "RUNNING" || before.Controls == nil || before.Controls.Domains[trust.Domain] {
		t.Fatal("push was no longer running before command delivery")
	}
	select {
	case <-stopped:
		t.Fatal("peer PUT ended before the worker received the pause")
	default:
	}
	result, err := w.CommandOnce(busy, client, enrolled[0])
	must(t, err)
	if result.Operation != pause.Operation || result.State != "COMPLETE" {
		t.Fatal("worker did not finish this pause under load")
	}
	select {
	case <-stopped:
	case <-busy.Done():
		t.Fatal("pause did not cancel the active peer PUT")
	}
	after, err := w.Status(busy)
	must(t, err)
	job, ok := after.Jobs[push.Operation]
	if !ok || job.Phase == "RUNNING" || job.Phase == "COMPLETE" || job.Attempts != before.Jobs[push.Operation].Attempts ||
		after.Controls == nil || !after.Controls.Domains[trust.Domain] || after.Controls.Applied != after.Controls.Revision {
		t.Fatal("pause did not join the transfer and retain the domain hold")
	}
	record := after.Controls.Operations[pause.Operation]
	ack := verifyWorkerAck(t, w, envelope, record.Ack)
	if record.Kind != "pause" || record.Envelope != ack.EnvelopeDigest || ack.Operation != pause.Operation ||
		ack.State != "COMPLETE" || ack.ControlRevision != after.Controls.Applied || ack.ControlRevision != before.Controls.Revision+1 {
		t.Fatal("signed worker acknowledgement does not cover the applied pause")
	}
	request(http.MethodGet, operation, nil, http.StatusTooManyRequests)
	unblock()
	published := request(http.MethodGet, operation, nil, http.StatusOK)
	if published.Operation != pause.Operation || published.RequestDigest != admitted.RequestDigest ||
		published.ResultDigest != storage.Hash(record.Ack) || published.State != ack.State || published.ObservedUnix != ack.ObservedUnix {
		t.Fatal("management receipt does not match the same signed worker acknowledgement")
	}
}
