package management

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManagementCommandStageHTTPSUsesDurableReceiptAndScope(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	f := h.f
	ctx := t.Context()
	_, req, node := commandFixture(t, f)
	root := "/api/v1/tenants/" + f.e.Tenant + "/operations/"
	operation := root + req.Operation

	request := func(url string, client *http.Client, method, path string, body any) (int, string, []byte) {
		t.Helper()
		var raw []byte
		if body != nil {
			data, err := json.Marshal(body)
			must(t, err)
			raw = data
		}
		input, err := http.NewRequestWithContext(ctx, method, url+path, bytes.NewReader(raw))
		must(t, err)
		if method != http.MethodGet {
			input.Header.Set("Content-Type", "application/json")
			input.Header.Set("X-Outpost-Request", "1")
			input.Header.Set("Origin", "https://management.invalid")
		}
		response, err := client.Do(input)
		must(t, err)
		defer response.Body.Close()
		raw, err = io.ReadAll(io.LimitReader(response.Body, 4096))
		must(t, err)
		return response.StatusCode, response.Header.Get("Outpost-Command-Stage"), raw
	}
	read := func(client *http.Client, path, wantStage string, want Receipt) {
		t.Helper()
		before, err := f.r.store.Read("registry.json")
		must(t, err)
		code, stage, raw := request(h.server.URL, client, http.MethodGet, path, nil)
		encoded, err := json.Marshal(want)
		must(t, err)
		if code != http.StatusOK || stage != wantStage || !bytes.Equal(raw, append(encoded, '\n')) {
			t.Fatalf("receipt read changed body or stage: HTTP %d, stage %q", code, stage)
		}
		after, err := f.r.store.Read("registry.json")
		must(t, err)
		if !bytes.Equal(before, after) {
			t.Fatal("reading command stage modified the registry")
		}
	}
	receipt := func(id string) Receipt {
		t.Helper()
		out, err := f.r.Operation(ctx, f.p, f.e.Tenant, id)
		must(t, err)
		return out
	}

	// The signed blob can be durable while its reference is still unpublished.
	stopped := errors.New("stop before command publication")
	f.r.Fault = func(point string) error {
		if point == "management-command-envelope-durable" {
			return stopped
		}
		return nil
	}
	if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req); !errors.Is(err, stopped) {
		t.Fatal("command did not stop at the envelope boundary", err)
	}
	f.r.Fault = nil
	initial := receipt(req.Operation)
	read(h.owner, operation, "UNPUBLISHED", initial)
	cold, err := Open(f.options)
	must(t, err)
	persisted, stage, err := cold.operationWithCommandStage(ctx, f.p, f.e.Tenant, req.Operation)
	must(t, err)
	must(t, cold.Close())
	if persisted != initial || stage != "UNPUBLISHED" {
		t.Fatal("cold registry did not retain the unpublished command receipt")
	}

	resolution := resolutionInput(t, f, req.Operation)
	code, stage, _ := request(h.server.URL, h.owner, http.MethodPost, operation+"/resolution", resolution)
	if code != http.StatusOK || stage != "" {
		t.Fatal("resolution mutation exposed the GET-only stage", code, stage)
	}
	abandoned := receipt(req.Operation)
	if abandoned.State != "ABANDONED" {
		t.Fatal("command abandonment did not produce its prior terminal receipt")
	}
	read(h.owner, operation, "ABANDONED", abandoned)
	read(h.owner, root+resolution.Operation, "", receipt(resolution.Operation))
	read(h.owner, root+id("enroll"), "", receipt(id("enroll")))

	req.Operation = id("published-command-stage")
	operation = root + req.Operation
	code, stage, _ = request(h.server.URL, h.owner, http.MethodPost, h.base()+"/commands", req)
	if code != http.StatusAccepted || stage != "" {
		t.Fatal("command admission exposed the GET-only stage", code, stage)
	}
	published := receipt(req.Operation)
	if published.State != "ADMITTED" || published.ResultDigest != "" {
		t.Fatal("publication claimed a receiver result")
	}
	read(h.owner, operation, "PUBLISHED", published)
	read(h.operator, operation, "PUBLISHED", published)

	for _, test := range []struct {
		client *http.Client
		path   string
		code   int
	}{
		{h.owner, root + id("unknown-command-stage"), http.StatusNotFound},
		{h.viewer, operation, http.StatusForbidden},
		{h.owner, "/api/v1/tenants/" + id("foreign-tenant") + "/operations/" + req.Operation, http.StatusForbidden},
	} {
		got, header, _ := request(h.server.URL, test.client, http.MethodGet, test.path, nil)
		if got != test.code || header != "" {
			t.Fatal("failed command lookup exposed a stage", got, header)
		}
	}

	// Keep the role and tenant, but deny the command's exact domain.
	operatorKey := h.operator.Transport.(*http.Transport).TLSClientConfig.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	restricted := Principal{Actor: identity(operatorKey.Public().(ed25519.PublicKey)), Roles: []string{"operator"},
		Scopes: []Scope{{Tenant: f.e.Tenant, Domain: id("second-domain")}}}
	handler, err := Handler(f.r, HTTPOptions{Principals: []Principal{restricted}, Origin: "https://management.invalid",
		Concurrency: 1, Timeout: time.Second, ReportMaxAge: time.Minute})
	must(t, err)
	scopedServer := httptest.NewUnstartedServer(handler)
	scopedServer.TLS = h.server.TLS.Clone()
	scopedServer.StartTLS()
	defer scopedServer.Close()
	code, stage, _ = request(scopedServer.URL, h.operator, http.MethodGet, operation, nil)
	if code != http.StatusNotFound || stage != "" {
		t.Fatal("command stage escaped its domain", code, stage)
	}

	for _, result := range []string{"COMPLETE", "FAILED"} {
		if result == "FAILED" {
			req.Operation = id("failed-command-stage")
			operation = root + req.Operation
			_, err = f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
			must(t, err)
		}
		queue, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 32)
		must(t, err)
		if len(queue) != 1 {
			t.Fatal("expected exactly one published unacknowledged command")
		}
		envelope := queue[0].Document
		ack := commandAck(t, f, envelope)
		if result == "FAILED" {
			var failed command.Ack
			must(t, json.Unmarshal(ack, &failed))
			failed.State, failed.ResultDigest, failed.ErrorCode = "FAILED", "", "POLICY_BLOCKED"
			ack, err = command.SignAck(failed, envelope, f.options.Owner, f.node, time.Now())
			must(t, err)
		}
		code, stage, _ = request(h.server.URL, h.node, http.MethodPut,
			h.base()+"/commands/"+req.Operation+"/receipt", map[string][]byte{"document": ack})
		if code != http.StatusOK || stage != "" {
			t.Fatal("acknowledgement mutation exposed the GET-only stage", code, stage)
		}
		acknowledged := receipt(req.Operation)
		if acknowledged.State != result || acknowledged.ResultDigest != storage.Hash(ack) {
			t.Fatal("stage did not correspond to the original accepted acknowledgement")
		}
		read(h.recovery, operation, "ACKNOWLEDGED", acknowledged)
	}
}
