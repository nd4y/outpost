package management

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManagementCommandHTTPSAdmissionPagingAckAndReservedLane(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	_, input, _ := commandFixture(t, f)
	ctx := context.Background()
	service := h.handler.(*httpService)
	// Inventory/report congestion must not consume the reserved control lane.
	for i := 0; i < cap(service.slots); i++ {
		service.slots <- struct{}{}
	}
	service.large <- struct{}{}
	status, raw := h.request(t, h.owner, "POST", h.base()+"/commands", input)
	<-service.large
	for i := 0; i < cap(service.slots); i++ {
		<-service.slots
	}
	if status != 202 {
		t.Fatalf("admission %d %s", status, raw)
	}
	var admitted Receipt
	must(t, json.Unmarshal(raw, &admitted))
	if admitted.State != "ADMITTED" {
		t.Fatal(admitted)
	}
	status, _ = h.request(t, h.viewer, "POST", h.base()+"/commands", input)
	if status != 403 {
		t.Fatal("viewer admitted", status)
	}
	cfg := h.node.Transport.(*http.Transport).TLSClientConfig
	client, e := NewReportClient(h.server.URL, identity(f.options.Signer.Public().(ed25519.PublicKey)), f.e.Node, cfg.Certificates[0], cfg.RootCAs, 5*time.Second)
	must(t, e)
	defer client.Close()
	page, e := client.Commands(ctx, f.e, f.options.Owner, 1, "")
	must(t, e)
	if len(page.Commands) != 1 || page.NextCursor == "" {
		t.Fatal(page)
	}
	next, e := client.Commands(ctx, f.e, f.options.Owner, 1, page.NextCursor)
	must(t, e)
	if len(next.Commands) != 0 {
		t.Fatal("paging duplicate")
	}
	status, _ = h.request(t, h.owner, "GET", h.base()+"/commands", nil)
	if status != 403 {
		t.Fatal("operator read node queue", status)
	}
	status, _ = h.request(t, h.node, "GET", h.base()+"/commands?limit=33", nil)
	if status != 400 {
		t.Fatal("command limit", status)
	}
	ack := commandAck(t, f, page.Commands[0].Document)
	receipt, e := client.AcknowledgeCommand(ctx, f.e, f.options.Owner, page.Commands[0].Document, ack)
	must(t, e)
	if receipt.State != "COMPLETE" {
		t.Fatal(receipt)
	}
	if _, e = client.Commands(ctx, f.e, f.options.Owner, 1, page.NextCursor); !errors.Is(e, ErrConflict) {
		t.Fatal("stale queue cursor", e)
	}
	status, _ = h.request(t, h.owner, "POST", h.base()+"/commands", input)
	if status != 200 {
		t.Fatal("replay completion status", status)
	}
}

type heldCommandHTTPResponse struct {
	*httptest.ResponseRecorder
	ready   chan struct{}
	release <-chan struct{}
}

func (w heldCommandHTTPResponse) WriteHeader(code int) {
	w.ResponseRecorder.WriteHeader(code)
	close(w.ready)
	<-w.release
}

func TestManagementCommandAdmissionLaneExcludesQueueReadsReceiptsAndUnauthorizedRequests(t *testing.T) {
	f := newFixture(t)
	f.p.Actor = identity(f.options.Owner)
	viewerKey := f.options.Signer.Public().(ed25519.PublicKey)
	viewer := Principal{Actor: identity(viewerKey), Roles: []string{"viewer"}, Scopes: f.p.Scopes}
	handler, err := Handler(f.r, HTTPOptions{Principals: []Principal{f.p, viewer}, Origin: "https://management.invalid",
		Concurrency: 2, Timeout: 10 * time.Second, ReportMaxAge: 5 * time.Second})
	must(t, err)
	_, pause, node := commandFixture(t, f)
	prior := pause
	prior.Operation = id("command-for-receipt")
	_, err = f.r.AdmitCommand(context.Background(), f.p, f.e.Tenant, f.e.Node, prior)
	must(t, err)
	base := "/api/v1/tenants/" + f.e.Tenant + "/nodes/" + f.e.Node
	path := base + "/commands"
	page, err := f.r.CommandPage(context.Background(), node, f.e.Tenant, f.e.Node, 1, "", path)
	must(t, err)
	if len(page.Commands) != 1 {
		t.Fatal("expected one command for the enrolled node")
	}
	ack := struct {
		Document []byte `json:"document"`
	}{commandAck(t, f, page.Commands[0].Document)}
	now := time.Now()
	request := func(key ed25519.PublicKey, method, url string, value any) *http.Request {
		var body []byte
		if value != nil {
			var err error
			body, err = json.Marshal(value)
			must(t, err)
		}
		r := httptest.NewRequest(method, url, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Outpost-Request", "1")
		r.Header.Set("Origin", "https://management.invalid")
		publicKeyInfo, err := x509.MarshalPKIXPublicKey(key)
		must(t, err)
		leaf := &x509.Certificate{RawSubjectPublicKeyInfo: publicKeyInfo, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
		// Match the verified state supplied by the real TLS server to this handler.
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	hold := func(r *http.Request) func() {
		release := make(chan struct{})
		finished := make(chan struct{})
		stop := sync.OnceFunc(func() {
			close(release)
			<-finished
		})
		t.Cleanup(stop)
		w := heldCommandHTTPResponse{httptest.NewRecorder(), make(chan struct{}), release}
		go func() {
			defer close(finished)
			handler.ServeHTTP(w, r)
		}()
		select {
		case <-w.ready:
			if w.Code != http.StatusOK {
				t.Fatalf("%s did not reach its successful response: %d", r.Method, w.Code)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not reach its successful response", r.Method)
		}
		return stop
	}
	first := hold(request(viewerKey, http.MethodGet, "/api/v1/session", nil))
	second := hold(request(viewerKey, http.MethodGet, "/api/v1/session", nil))
	otherNode := "/api/v1/tenants/" + f.e.Tenant + "/nodes/" + id("foreign-node") + "/commands"
	controls := []struct {
		key    ed25519.PublicKey
		method string
		path   string
		body   any
		code   int
	}{
		{viewerKey, http.MethodPost, path, pause, http.StatusForbidden},
		{f.options.Owner, http.MethodPost, base + "/commands-unused", pause, http.StatusNotFound},
		{f.options.Owner, http.MethodPost, path + "?limit=1", pause, http.StatusBadRequest},
		{f.e.PublicKey, http.MethodGet, otherNode + "?limit=32", nil, http.StatusForbidden},
		{f.e.PublicKey, http.MethodPut, otherNode + "/" + prior.Operation + "/receipt", ack, http.StatusForbidden},
	}
	for _, check := range controls {
		w := serve(request(check.key, check.method, check.path, check.body))
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("unqualified request bypassed normal capacity: %d", w.Code)
		}
	}
	unverified := request(f.e.PublicKey, http.MethodGet, path, nil)
	unverified.TLS.VerifiedChains = nil
	if w := serve(unverified); w.Code != http.StatusTooManyRequests {
		t.Fatalf("unverified node bypassed normal capacity: %d", w.Code)
	}
	admit := func(input command.Request) {
		w := serve(request(f.options.Owner, http.MethodPost, path, input))
		var receipt Receipt
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &receipt) != nil ||
			receipt.Operation != input.Operation || receipt.State != "ADMITTED" {
			t.Fatalf("pause admission while normal requests are held: %d %s", w.Code, w.Body.Bytes())
		}
	}
	oversized := request(f.options.Owner, http.MethodPost, path, pause)
	oversized.ContentLength = command.MaxRequest + 1
	if w := serve(oversized); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("control request size limit failed: %d", w.Code)
	}
	admit(pause)
	poll := func() *http.Request { return request(f.e.PublicKey, http.MethodGet, path+"?limit=32", nil) }
	receipt := func() *http.Request {
		return request(f.e.PublicKey, http.MethodPut, path+"/"+prior.Operation+"/receipt", ack)
	}
	w := serve(poll())
	var delivered CommandPage
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &delivered) != nil || len(delivered.Commands) != 2 {
		t.Fatalf("worker delivery while normal requests are held: %d %s", w.Code, w.Body.Bytes())
	}
	got, _, err := command.VerifyEnvelope(delivered.Commands[1].Document, f.options.Owner)
	must(t, err)
	if got.Request.Operation != pause.Operation || got.Request.Kind != "pause" {
		t.Fatal("worker did not receive the admitted pause")
	}
	stopDelivery := hold(poll())
	if w := serve(receipt()); w.Code != http.StatusTooManyRequests {
		t.Fatalf("occupied worker delivery slot failed to bound receipt traffic: %d", w.Code)
	}
	next := pause
	next.Operation = id("pause-while-delivery-busy")
	admit(next)
	stopDelivery()
	w = serve(receipt())
	var finished Receipt
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &finished) != nil ||
		finished.Operation != prior.Operation || finished.State != "COMPLETE" {
		t.Fatalf("signed receipt retry while normal requests are held: %d %s", w.Code, w.Body.Bytes())
	}
	first()
	second()
	if w := serve(unverified); w.Code != http.StatusForbidden {
		t.Fatalf("unverified node was not denied: %d", w.Code)
	}
	for _, check := range controls {
		w := serve(request(check.key, check.method, check.path, check.body))
		if w.Code != check.code {
			t.Fatalf("request lost its normal validation status: want %d, got %d", check.code, w.Code)
		}
	}
}

func TestManagementCommandClientRejectsSubstitutedEnvelopeAndFalseReceipt(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	_, input, node := commandFixture(t, f)
	ctx := context.Background()
	_, e := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, input)
	must(t, e)
	page, e := f.r.CommandPage(ctx, node, f.e.Tenant, f.e.Node, 1, "", h.base()+"/commands")
	must(t, e)
	ack := commandAck(t, f, page.Commands[0].Document)
	for _, kind := range []string{"sequence", "signature", "receipt", "redirect"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if kind == "redirect" {
					http.Redirect(w, r, h.server.URL+r.URL.Path, 307)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if kind == "receipt" {
					json.NewEncoder(w).Encode(Receipt{Format: "outpost-management-receipt-1", Operation: input.Operation, State: "COMPLETE"})
					return
				}
				bad := page
				bad.Commands = append([]QueuedCommand(nil), page.Commands...)
				if kind == "sequence" {
					bad.Commands[0].Sequence++
				} else {
					var env command.Envelope
					json.Unmarshal(bad.Commands[0].Document, &env)
					env.Signature[0] ^= 1
					bad.Commands[0].Document, _ = json.Marshal(env)
				}
				json.NewEncoder(w).Encode(bad)
			}))
			server.TLS = h.server.TLS.Clone()
			server.StartTLS()
			defer server.Close()
			cfg := h.node.Transport.(*http.Transport).TLSClientConfig
			client, e := NewReportClient(server.URL, identity(f.options.Signer.Public().(ed25519.PublicKey)), f.e.Node, cfg.Certificates[0], cfg.RootCAs, time.Second)
			must(t, e)
			defer client.Close()
			if kind == "receipt" {
				_, e = client.AcknowledgeCommand(ctx, f.e, f.options.Owner, page.Commands[0].Document, ack)
			} else {
				_, e = client.Commands(ctx, f.e, f.options.Owner, 1, "")
			}
			if e == nil {
				t.Fatal("false response accepted")
			}
		})
	}
}

// Before the registry verified standalone permits, an opaque 1 MiB payload
// could be published under a valid envelope. Reopen that state to exercise the
// byte limit with real signed documents, without relaxing current admission.
func seedLegacyMaintenance(t *testing.T, f *fixture, req command.Request) {
	t.Helper()
	must(t, f.r.store.WithLock(t.Context(), func() error {
		s, err := f.r.load()
		if err != nil {
			return err
		}
		raw, err := json.Marshal(req)
		if err != nil {
			return err
		}
		if err = f.r.commandBlob("request", req.Digest(), raw); err != nil {
			return err
		}
		now := time.Now().Unix()
		digest := commandRequestDigest(f.p, f.e.Node, req)
		env := command.Envelope{
			Format: command.EnvelopeFormat, Actor: f.p.Actor, Node: f.e.Node, Sequence: s.Revision + 1,
			Service:             identity(f.options.Signer.Public().(ed25519.PublicKey)),
			ConfigurationDigest: s.Configurations[f.e.Node].Digest, AdmittedUnix: now, Request: req,
		}
		document, err := command.SignEnvelope(env, f.options.Owner, f.options.Signer)
		if err != nil {
			return err
		}
		if err = f.r.commandBlob("envelope", storage.Hash(document), document); err != nil {
			return err
		}
		if s.CommandOperations == nil {
			s.CommandOperations = map[string]commandOperation{}
		}
		s.CommandOperations[req.Operation] = commandOperation{
			Node: f.e.Node, NodeKey: f.e.PublicKey, Request: req.Digest(), Envelope: storage.Hash(document), Configuration: env.ConfigurationDigest,
			Receipt: Receipt{Format: "outpost-management-receipt-1", Operation: req.Operation, RequestDigest: digest, State: "ADMITTED", ObservedUnix: now},
			Audit: Audit{Operation: req.Operation, Sequence: env.Sequence, Actor: f.p.Actor, Tenant: f.e.Tenant, Domain: req.Domain,
				Reason: req.Reason, Action: "COMMAND_MAINTENANCE", State: "ADMITTED", ObservedUnix: now, RequestDigest: digest},
		}
		return f.r.save(s)
	}))
}

func TestManagementCommandPageBoundsAggregatePayload(t *testing.T) {
	f := newFixture(t)
	_, input, node := commandFixture(t, f)
	ctx := context.Background()
	input.Kind = "maintenance"
	input.Reason = "OWNER_MAINTENANCE"
	input.MaintenancePermit = make([]byte, 1<<20)
	for _, name := range []string{"a", "b", "c", "d"} {
		input.Operation = id(name)
		seedLegacyMaintenance(t, f, input)
	}
	f.reopen(t)
	receipt, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	if receipt.Operation != input.Operation || receipt.State != "ADMITTED" {
		t.Fatal("published legacy receipt lost after reopen")
	}
	page, e := f.r.CommandPage(ctx, node, f.e.Tenant, f.e.Node, 32, "", "commands")
	must(t, e)
	raw, e := json.Marshal(page)
	must(t, e)
	if len(page.Commands) == 0 || len(page.Commands) >= 4 || len(raw) > MaxCommandPage {
		t.Fatal("unbounded aggregate response", len(page.Commands), len(raw))
	}
	next, e := f.r.CommandPage(ctx, node, f.e.Tenant, f.e.Node, 32, page.NextCursor, "commands")
	must(t, e)
	if len(next.Commands)+len(page.Commands) != 4 {
		t.Fatal("page truncation lost commands")
	}
}
