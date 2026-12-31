package management

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// Enroll the fixture's previously unknown TLS identity as the direct source.
// This exercises both the configured owner ACL and enrollment-derived node ACL.
func sourceScheduleHTTPFixture(t *testing.T, relay bool) (*httpFixture, *sourceScheduleFixture, string) {
	t.Helper()
	h := newHTTPFixtureWithBrowserRoles(t, false, 5*time.Second, true)
	key := h.unknown.Transport.(*http.Transport).TLSClientConfig.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	f := installSourceSchedule(t, h.f, key)
	if relay {
		var principals []Principal
		for _, p := range h.handler.(*httpService).principals {
			principals = append(principals, p)
		}
		handler, err := Handler(h.f.r, HTTPOptions{Principals: principals, Relays: map[string][]string{f.source.Node: {f.e.Node}},
			Origin: "https://management.invalid", Concurrency: 2, Timeout: 2 * time.Second, ReportMaxAge: 5 * time.Second})
		must(t, err)
		server := httptest.NewUnstartedServer(handler)
		server.TLS = h.server.TLS.Clone()
		server.StartTLS()
		t.Cleanup(server.Close)
		h.server, h.handler = server, handler
	}
	return h, f, h.base() + "/domains/" + id("domain") + "/source-schedule"
}

func TestSourceScheduleHTTPDirectAssignmentAndReceipt(t *testing.T) {
	h, f, path := sourceScheduleHTTPFixture(t, true)
	send := func(client *http.Client, method, suffix string, input any, want int) []byte {
		t.Helper()
		status, raw := h.request(t, client, method, path+suffix, input)
		if status != want {
			t.Fatalf("%s %s returned %d, want %d", method, suffix, status, want)
		}
		return raw
	}
	var status SourceScheduleStatus
	must(t, json.Unmarshal(send(h.owner, "GET", "", nil, 200), &status))
	if status.Format != "outpost-source-schedule-status-1" || status.Phase != "NONE" || status.Source != f.source.Node {
		t.Fatal("wrong schedule scope")
	}
	var delivery struct {
		Format   string  `json:"format"`
		Document *string `json:"document"`
	}
	must(t, json.Unmarshal(send(h.unknown, "GET", "/assignment", nil, 200), &delivery))
	if delivery.Format != "outpost-source-assignment-delivery-1" || delivery.Document == nil || *delivery.Document != "" {
		t.Fatal("absent assignment must be an empty string")
	}
	pending := send(h.owner, "POST", "", f.input, 200)
	must(t, json.Unmarshal(pending, &status))
	if status.Phase != "PENDING" || status.Revision != 1 || !bytes.Equal(pending, send(h.owner, "POST", "", f.input, 200)) {
		t.Fatal("POST replay changed order")
	}
	stale := f.input
	stale.OperationID = id("stale")
	send(h.owner, "POST", "", stale, 409)
	var signed struct {
		Document []byte `json:"document"`
	}
	must(t, json.Unmarshal(send(h.unknown, "GET", "/assignment", nil, 200), &signed))
	o, err := sourceorder.VerifyOrder(signed.Document, identity(f.options.Signer.Public().(ed25519.PublicKey)))
	must(t, err)
	if o.OperationID != f.input.OperationID || storage.Hash(signed.Document) != status.OrderDigest {
		t.Fatal("wrong signed document")
	}
	ack := f.sign(t, status, 2, status.IssuedUnix)
	envelope := func(data []byte) any {
		return map[string]any{"format": "outpost-source-assignment-ack-1", "document": data}
	}
	var invalid sourceorder.Receipt
	must(t, json.Unmarshal(ack, &invalid))
	invalid.Signature[0] ^= 1
	bad, err := json.Marshal(invalid)
	must(t, err)
	send(h.unknown, "PUT", "/receipt", envelope(bad), 403)
	reply := send(h.unknown, "PUT", "/receipt", envelope(ack), 200)
	var accepted struct {
		Format, OrderDigest     string
		Revision, LocalRevision uint64
	}
	must(t, json.Unmarshal(reply, &accepted))
	if accepted.Format != "outpost-source-assignment-acknowledged-1" || accepted.OrderDigest != status.OrderDigest ||
		accepted.Revision != 1 || accepted.LocalRevision != 2 || !bytes.Equal(reply, send(h.unknown, "PUT", "/receipt", envelope(ack), 200)) {
		t.Fatal("wrong assignment acknowledgment")
	}
	send(h.unknown, "PUT", "/receipt", envelope(f.sign(t, status, 3, status.IssuedUnix)), 409)
	must(t, json.Unmarshal(send(h.owner, "GET", "", nil, 200), &status))
	if status.Phase != "APPLIED" || status.LocalRevision != 2 || status.AppliedUnix != status.IssuedUnix {
		t.Fatal("installation readback missing")
	}
	pause := f.input
	pause.OperationID, pause.ExpectedRevision, pause.Enabled = id("pause-source"), 1, false
	var disabled SourceScheduleStatus
	must(t, json.Unmarshal(send(h.owner, "POST", "", pause, 200), &disabled))
	must(t, json.Unmarshal(send(h.unknown, "GET", "/assignment", nil, 200), &signed))
	order, err := sourceorder.VerifyOrder(signed.Document, status.Service)
	must(t, err)
	if order.Enabled || order.Revision != 2 || disabled.Phase != "PENDING" || disabled.AppliedUnix != 0 {
		t.Fatal("pause did not reach the source independently of the earlier receipt")
	}
	send(h.unknown, "PUT", "/receipt", envelope(ack), 409)
	send(h.unknown, "PUT", "/receipt", envelope(f.sign(t, disabled, 3, disabled.IssuedUnix)), 200)
}

func TestSourceScheduleHTTPRequiresRelayExactActorAndOwner(t *testing.T) {
	for _, relay := range []bool{false, true} {
		h, f, path := sourceScheduleHTTPFixture(t, relay)
		denied := func(client *http.Client, method, suffix string, body any) {
			t.Helper()
			status, raw := h.request(t, client, method, path+suffix, body)
			var failure httpFailure
			if status != 403 || json.Unmarshal(raw, &failure) != nil || failure.Code != "DENIED" ||
				bytes.Contains(raw, []byte(f.source.Node)) || bytes.Contains(raw, []byte(f.input.Profile)) {
				t.Fatalf("bad authorization error %d", status)
			}
		}
		for _, client := range []*http.Client{h.operator, h.viewer, h.recovery, h.node, h.unknown} {
			denied(client, "GET", "", nil)
			denied(client, "POST", "", f.input)
		}
		for _, client := range []*http.Client{h.owner, h.operator, h.node, h.viewer, h.recovery} {
			denied(client, "GET", "/assignment", nil)
			denied(client, "PUT", "/receipt", map[string]string{})
		}
		if !relay {
			denied(h.owner, "GET", "", nil)
			denied(h.owner, "POST", "", f.input)
			denied(h.unknown, "GET", "/assignment", nil)
			denied(h.unknown, "PUT", "/receipt", map[string]string{})
		}
	}
}

func TestSourceScheduleHTTPRejectsMissingNullDuplicateAndUnknownFields(t *testing.T) {
	h, f, path := sourceScheduleHTTPFixture(t, true)
	raw, err := json.Marshal(f.input)
	must(t, err)
	var fields map[string]any
	must(t, json.Unmarshal(raw, &fields))
	invalid := func(input any) {
		t.Helper()
		status, _ := h.request(t, h.owner, "POST", path, input)
		if status != 400 {
			t.Fatalf("ambiguous request status %d", status)
		}
	}
	for name, value := range fields {
		delete(fields, name)
		invalid(fields)
		fields[name] = nil
		invalid(fields)
		fields[name] = value
	}
	for _, member := range []string{`"expectedRevision":0`, `"Enabled":true`, `"enabled":false`, `"path":"/private"`, `"command":"run"`} {
		invalid(json.RawMessage("{" + member + "," + string(raw[1:])))
	}
	invalid(json.RawMessage(strings.Replace(string(raw), `"enabled"`, `"Enabled"`, 1)))
	for _, minutes := range []int64{0, 14, 525601} {
		input := f.input
		input.IntervalMinutes = minutes
		invalid(input)
	}
	state, err := f.r.load()
	must(t, err)
	if len(state.SourceAssignments) != 0 {
		t.Fatal("bad request changed assignment history")
	}
}
