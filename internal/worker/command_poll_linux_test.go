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
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

type heldCommandSessionResponse struct {
	http.ResponseWriter
	ready   chan<- int
	release <-chan struct{}
}

func (w heldCommandSessionResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w heldCommandSessionResponse) WriteHeader(code int) {
	w.ready <- code
	<-w.release
	w.ResponseWriter.WriteHeader(code)
}

func TestWorkerCommandRealManagementLostAckAndPersistedPollDeadline(t *testing.T) {
	f := newFixture(t)
	w := f.nodes[0]
	ctx := context.Background()
	cert, target := f.ca.node(t)
	signer := cert.PrivateKey.(ed25519.PrivateKey)
	tenant := storage.Hash([]byte("command-tenant"))
	domain := f.domain.Trust.Domain
	operatorCertificate, operatorIdentity := f.ca.node(t)
	principal := management.Principal{Actor: operatorIdentity, Roles: []string{"owner"}, Scopes: []management.Scope{{Tenant: tenant, Domain: domain}}}
	registry, e := management.Open(management.Options{Directory: filepath.Join(f.base, "management"), Owner: w.owner, Signer: signer, Initialize: true})
	must(t, e)
	defer registry.Close()
	enrollment := management.Enrollment{Format: management.EnrollmentFormat, Tenant: tenant, Node: w.node, PublicKey: w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey), Class: "trusted", Revision: 1, NotBefore: f.cfg.NotBefore, ExpiresUnix: f.cfg.ExpiresUnix, Domains: []management.DomainAdmission{{Domain: domain, Repository: f.domain.Trust.Repository, Epoch: 1}}}
	enrolled, e := management.SignEnrollment(enrollment, f.owner)
	must(t, e)
	_, e = registry.ApplyEnrollment(ctx, principal, storage.Hash([]byte("enroll")), "INITIAL_ENROLLMENT", enrolled, 0)
	must(t, e)
	c := f.cfg
	c.Node = w.node
	c.Nodes = []policy.Node{f.cfg.Nodes[0]}
	d := f.domain
	d.Placement.Holders = []string{w.node}
	d.Placement.Edges = nil
	c.Domains = []control.Domain{d}
	authority, e := command.SignAuthority(command.Authority{Format: command.AuthorityFormat, Service: signer.Public().(ed25519.PublicKey), Node: w.node, Tenant: tenant, Domain: domain, Repository: d.Trust.Repository, WriterEpoch: 1, AuthorityEpoch: 1, Kinds: []string{"pause", "resume"}, NotBefore: c.NotBefore, ExpiresUnix: c.ExpiresUnix}, f.owner)
	must(t, e)
	c.Commands = []json.RawMessage{authority}
	config, e := control.Sign(c, f.owner)
	must(t, e)
	mutation := management.SignedMutation{Operation: storage.Hash([]byte("config")), Reason: "POLICY_CHANGE", Document: config}
	preview, e := registry.PreviewConfiguration(ctx, principal, tenant, w.node, mutation)
	must(t, e)
	mutation.PreviewDigest = preview.CandidateDigest
	_, e = registry.ApplyConfiguration(ctx, principal, tenant, w.node, mutation)
	must(t, e)
	must(t, w.Accept(ctx, config))
	req := command.Request{Operation: storage.Hash([]byte("pause")), Reason: "OPERATOR_REQUEST", Tenant: tenant, Domain: domain, Kind: "pause", ExpectedRevision: 1, Authority: authority, ExpiresUnix: time.Now().Unix() + 120}
	_, e = registry.AdmitCommand(ctx, principal, tenant, w.node, req)
	must(t, e)
	handler, e := management.Handler(registry, management.HTTPOptions{Principals: []management.Principal{principal}, Origin: "https://management.invalid", Concurrency: 2, Timeout: time.Second, ReportMaxAge: time.Minute})
	must(t, e)
	var ackBodies [][]byte
	var mu sync.Mutex
	var calls atomic.Int64
	normalReady := make(chan int, 2)
	releaseNormal := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/session" {
			out = heldCommandSessionResponse{out, normalReady, releaseNormal}
		}
		if r.Method == http.MethodPut {
			raw, e := io.ReadAll(io.LimitReader(r.Body, 128<<10))
			if e != nil {
				http.Error(out, "unavailable", 503)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			mu.Lock()
			ackBodies = append(ackBodies, append([]byte(nil), raw...))
			attempt := len(ackBodies)
			mu.Unlock()
			switch attempt {
			case 1:
				// The first ACK never reaches the registry.
				http.Error(out, "unavailable", http.StatusServiceUnavailable)
				return
			case 2:
				// The second ACK commits; only its HTTP reply is lost.
				discard := httptest.NewRecorder()
				handler.ServeHTTP(discard, r)
				if discard.Code != http.StatusOK || discard.Header().Get("Outpost-Command-Stage") != "" {
					t.Error("acknowledgement did not commit through the mutation route")
				}
				http.Error(out, "unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		handler.ServeHTTP(out, r)
	}))
	server.TLS, e = control.ServerTLS(cert, w.roots, target)
	must(t, e)
	server.StartTLS()
	defer server.Close()
	client, e := management.NewReportClient(server.URL, target, w.node, w.cert, w.roots, time.Second)
	must(t, e)
	defer client.Close()
	ownerTransport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: w.roots,
			Certificates: []tls.Certificate{operatorCertificate}},
	}
	defer ownerTransport.CloseIdleConnections()
	owner := &http.Client{Transport: ownerTransport, Timeout: 3 * time.Second}
	readStage := func(expectedStage, expectedReceipt string) management.Receipt {
		t.Helper()
		response, err := owner.Get(server.URL + "/api/v1/tenants/" + tenant + "/operations/" + req.Operation)
		must(t, err)
		defer response.Body.Close()
		var receipt management.Receipt
		must(t, json.NewDecoder(response.Body).Decode(&receipt))
		if response.StatusCode != http.StatusOK || response.Header.Get("Outpost-Command-Stage") != expectedStage ||
			receipt.Operation != req.Operation || receipt.State != expectedReceipt {
			t.Fatalf("unexpected command stage after delivery: HTTP %d, stage %q, receipt state %q",
				response.StatusCode, response.Header.Get("Outpost-Command-Stage"), receipt.State)
		}
		return receipt
	}

	published := readStage("PUBLISHED", "ADMITTED")
	result, e := w.CommandOnce(ctx, client, enrolled)
	if e == nil || result.State != "ACK_PENDING" {
		t.Fatal("lost acknowledgement hidden", result, e)
	}
	first, e := w.Status(ctx)
	must(t, e)
	var saved []byte
	for _, op := range first.Controls.Operations {
		saved = op.Ack
	}
	if len(saved) == 0 || !first.Controls.Domains[domain] {
		t.Fatal("worker result not durable")
	}
	if readStage("PUBLISHED", "ADMITTED") != published {
		t.Fatal("a locally applied effect without an accepted ACK changed the registry receipt")
	}
	other, e := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, e)
	defer other.Close()
	result, e = other.CommandOnce(ctx, client, enrolled)
	if e == nil || result.State != "ACK_PENDING" {
		t.Fatal("lost reply after committing acknowledgement hidden", result, e)
	}
	acknowledged := readStage("ACKNOWLEDGED", "COMPLETE")
	if acknowledged.ResultDigest != storage.Hash(saved) {
		t.Fatal("registry acknowledged different signed bytes")
	}
	result, e = other.CommandOnce(ctx, client, enrolled)
	must(t, e)
	if result.State != "IDLE" {
		t.Fatal("acknowledged command was delivered again", result)
	}
	mu.Lock()
	same := len(ackBodies) == 2 && bytes.Equal(ackBodies[0], ackBodies[1])
	mu.Unlock()
	if !same {
		t.Fatal("retry changed acknowledgement")
	}
	receipt, e := registry.Operation(ctx, principal, tenant, req.Operation)
	must(t, e)
	if receipt != acknowledged || readStage("ACKNOWLEDGED", "COMPLETE") != acknowledged {
		t.Fatal("recovery changed the accepted receipt")
	}
	applied, e := other.Status(ctx)
	must(t, e)
	if applied.Controls.Revision != first.Controls.Revision || !applied.Controls.Domains[domain] {
		t.Fatal("acknowledgement replay changed the original worker effect")
	}
	profile := CommandProfile{Format: CommandProfileFormat, Endpoint: server.URL, Identity: target, EnrollmentFile: filepath.Join(f.base, "enrollment.json"), PollSeconds: 30, RetrySeconds: 5, AttemptSeconds: 5}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- other.RunCommands(bounded, profile, enrolled, client) }()
	wait(t, func() bool {
		state, err := other.Status(bounded)
		return err == nil && state.Controls.Delivery != nil && state.Controls.Delivery.Phase == "IDLE"
	})
	cancel()
	must(t, <-done)
	state, e := other.Status(ctx)
	must(t, e)
	if state.Controls.Delivery == nil || state.Controls.Delivery.Phase != "IDLE" {
		t.Fatal("poll state absent")
	}
	deadline := state.Controls.Delivery.NextUnix
	before := calls.Load()
	restarted, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	e = w.RunCommands(restarted, profile, enrolled, client)
	stop()
	must(t, e)
	state, e = w.Status(ctx)
	must(t, e)
	if calls.Load() != before || state.Controls.Delivery.NextUnix != deadline {
		t.Fatal("restart bypassed durable poll deadline")
	}

	t.Run("normal-request-overload", func(t *testing.T) {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: w.roots, Certificates: []tls.Certificate{operatorCertificate}},
			MaxConnsPerHost: 3,
		}
		defer transport.CloseIdleConnections()
		operator := &http.Client{Transport: transport, Timeout: 12 * time.Second}
		finished := make(chan struct{}, 2)
		for i := 0; i < 2; i++ {
			go func() {
				defer func() { finished <- struct{}{} }()
				response, err := operator.Get(server.URL + "/api/v1/session")
				if err == nil {
					response.Body.Close()
				}
			}()
		}
		defer func() {
			close(releaseNormal)
			for i := 0; i < 2; i++ {
				<-finished
			}
		}()
		for i := 0; i < 2; i++ {
			select {
			case code := <-normalReady:
				if code != http.StatusOK {
					t.Fatalf("normal request did not occupy its slot: %d", code)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("normal request never reached its response")
			}
		}

		resume, pause := req, req
		resume.Operation, resume.Kind = storage.Hash([]byte("overload-resume")), "resume"
		pause.Operation = storage.Hash([]byte("overload-pause"))
		for _, input := range []command.Request{resume, pause} {
			raw, err := json.Marshal(input)
			must(t, err)
			post, err := http.NewRequestWithContext(ctx, http.MethodPost,
				server.URL+"/api/v1/tenants/"+tenant+"/nodes/"+w.node+"/commands", bytes.NewReader(raw))
			must(t, err)
			post.Header.Set("Content-Type", "application/json")
			post.Header.Set("X-Outpost-Request", "1")
			response, err := operator.Do(post)
			must(t, err)
			response.Body.Close()
			if response.StatusCode != http.StatusAccepted {
				t.Fatalf("control admission under normal overload: %d", response.StatusCode)
			}
		}
		got, err := other.CommandOnce(ctx, client, enrolled)
		must(t, err)
		if got.Operation != pause.Operation || got.State != "COMPLETE" {
			t.Fatal("worker failed to advance through the earlier receipt to the pause", got)
		}
		final, err := other.Status(ctx)
		must(t, err)
		if final.Controls == nil || !final.Controls.Domains[domain] {
			t.Fatal("pause did not reach worker state under normal overload")
		}
		for _, input := range []command.Request{resume, pause} {
			record, err := registry.Operation(ctx, principal, tenant, input.Operation)
			must(t, err)
			if record.State != "COMPLETE" || len(final.Controls.Operations[input.Operation].Ack) == 0 {
				t.Fatal("control acknowledgment missing under normal overload", record)
			}
		}
	})
}
