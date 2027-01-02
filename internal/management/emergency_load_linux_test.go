package management

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
)

// The HTTP/1.1 server sends 100 Continue on the first read of the request
// body. At that point the real handler has admitted the request. Leave the
// last byte outstanding until the caller has checked the reserved lanes.
func holdManagementBody(t *testing.T, h *httpFixture, method, path string) func() {
	t.Helper()
	addr := h.server.Listener.Addr().String()
	cfg := h.owner.Transport.(*http.Transport).TLSClientConfig.Clone()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	must(t, conn.SetDeadline(time.Now().Add(12*time.Second)))
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"+
		"X-Outpost-Request: 1\r\nOrigin: https://management.invalid\r\n"+
		"Expect: 100-continue\r\nContent-Length: 2\r\nConnection: close\r\n\r\n", method, path, addr)
	must(t, err)
	reader := bufio.NewReader(conn)
	request := &http.Request{Method: method}
	ready, err := http.ReadResponse(reader, request)
	must(t, err)
	must(t, ready.Body.Close())
	if ready.StatusCode != http.StatusContinue {
		t.Fatalf("request did not reach body admission: %d", ready.StatusCode)
	}
	_, err = io.WriteString(conn, "[")
	must(t, err)
	return func() {
		t.Helper()
		_, err := io.WriteString(conn, "]")
		must(t, err)
		response, err := http.ReadResponse(reader, request)
		must(t, err)
		defer response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected rejection of non-object JSON, got %d", response.StatusCode)
		}
	}
}

func TestManagementEmergencyPauseUnderMTLSLoad(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	_, pause, _ := commandFixture(t, f)
	// Use the supported ten-second request budget to cover durable HDD writes
	// while three other clients hold incomplete bodies. Set it before serving.
	service := *h.handler.(*httpService)
	service.timeout = 10 * time.Second
	server := httptest.NewUnstartedServer(&service)
	server.TLS = h.server.TLS.Clone()
	server.StartTLS()
	t.Cleanup(server.Close)
	h.server = server

	cfg := h.node.Transport.(*http.Transport).TLSClientConfig
	node, err := NewReportClient(server.URL, identity(f.options.Signer.Public().(ed25519.PublicKey)), f.e.Node, cfg.Certificates[0], cfg.RootCAs, 5*time.Second)
	must(t, err)
	defer node.Close()
	poll := func() CommandPage {
		t.Helper()
		page, err := node.Commands(t.Context(), f.e, f.options.Owner, 32, "")
		must(t, err)
		return page
	}
	post := func(input command.Request, want int) Receipt {
		t.Helper()
		status, raw := h.request(t, h.owner, http.MethodPost, h.base()+"/commands", input)
		if status != want {
			t.Fatalf("unexpected command status: %d", status)
		}
		var receipt Receipt
		must(t, json.Unmarshal(raw, &receipt))
		if receipt.Operation != input.Operation || receipt.RequestDigest != commandRequestDigest(f.p, f.e.Node, input) {
			t.Fatal("command receipt lost its binding")
		}
		return receipt
	}
	work := pause
	work.Operation, work.Kind, work.Generation = id("prior-scrub"), "scrub", id("generation")
	prior := post(work, http.StatusAccepted)
	original := poll()
	if prior.State != "ADMITTED" || len(original.Commands) != 1 {
		t.Fatal("expected one pending operation before overload")
	}

	var finish []func()
	for range cap(service.slots) {
		finish = append(finish, holdManagementBody(t, h, http.MethodPut, h.base()+"/enrollment"))
	}
	finish = append(finish, holdManagementBody(t, h, http.MethodPost, h.base()+"/configuration/preview"))
	checkBusy := func() {
		t.Helper()
		for _, path := range []string{"/api/v1/session", h.base() + "/configuration"} {
			status, raw := h.request(t, h.owner, http.MethodGet, path, nil)
			var failure httpFailure
			if status != http.StatusTooManyRequests || decodeHTTP(raw, &failure, 128) != nil ||
				failure.Format != "outpost-management-error-1" || failure.Code != "BUSY" {
				t.Fatalf("expected only a bounded busy response, got status %d", status)
			}
		}
	}
	checkBusy()
	admitted := post(pause, http.StatusAccepted)
	if admitted.State != "ADMITTED" || admitted.ResultDigest != "" {
		t.Fatal("pause admission claimed a result")
	}
	page := poll()
	if len(page.Commands) != 2 || !bytes.Equal(page.Commands[1].Document, original.Commands[0].Document) {
		t.Fatal("priority pause did not preserve the earlier work")
	}
	document := page.Commands[0].Document
	envelope, _, err := command.VerifyEnvelope(document, f.options.Owner)
	must(t, err)
	if envelope.Request.Digest() != pause.Digest() || envelope.Actor != f.p.Actor {
		t.Fatal("node did not receive the exact signed pause")
	}
	for range 4 {
		if post(pause, http.StatusAccepted) != admitted {
			t.Fatal("repeated pause changed admission")
		}
	}
	changed := pause
	changed.Kind = "resume"
	if status, _ := h.request(t, h.owner, http.MethodPost, h.base()+"/commands", changed); status != http.StatusConflict {
		t.Fatal("same operation ID admitted a different command")
	}
	replayed := poll()
	if replayed.Revision != page.Revision || len(replayed.Commands) != 2 || !bytes.Equal(replayed.Commands[0].Document, document) {
		t.Fatal("retries changed the queue or republished the pause")
	}

	// This is a signed fixture acknowledgement, not actual worker execution.
	ack := commandAck(t, f, document)
	done, err := node.AcknowledgeCommand(t.Context(), f.e, f.options.Owner, document, ack)
	must(t, err)
	after := poll()
	if done.State != "COMPLETE" || len(after.Commands) != 1 || !bytes.Equal(after.Commands[0].Document, original.Commands[0].Document) {
		t.Fatal("pause acknowledgement changed earlier work or left the pause pending")
	}
	again, err := node.AcknowledgeCommand(t.Context(), f.e, f.options.Owner, document, ack)
	must(t, err)
	if again != done || post(pause, http.StatusOK) != done {
		t.Fatal("completed pause was not idempotent")
	}
	checkBusy()
	for _, release := range finish {
		release()
	}
	for _, path := range []string{"/api/v1/session", h.base() + "/configuration"} {
		if status, _ := h.request(t, h.owner, http.MethodGet, path, nil); status != http.StatusOK {
			t.Fatal("ordinary or configuration request capacity was not restored")
		}
	}
	last := poll()
	if last.Revision != after.Revision || len(last.Commands) != 1 || !bytes.Equal(last.Commands[0].Document, original.Commands[0].Document) {
		t.Fatal("a replay or rejected body changed durable work")
	}
}
