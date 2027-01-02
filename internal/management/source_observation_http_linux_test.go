package management

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
)

func observationRequest(t *testing.T, h *httpFixture, client *http.Client, method, path string, body any, want int) []byte {
	t.Helper()
	status, raw := h.request(t, client, method, path, body)
	if status != want {
		t.Fatalf("%s returned %d, want %d", method, status, want)
	}
	if status != 200 {
		code := map[int]string{400: "INVALID", 403: "DENIED", 409: "CONFLICT", 413: "INVALID"}[status]
		expected, err := json.Marshal(httpFailure{"outpost-management-error-1", code})
		must(t, err)
		if !bytes.Equal(bytes.TrimSpace(raw), expected) {
			t.Fatal("unexpected observation error body")
		}
	}
	return raw
}

func observationUpload(document []byte) map[string]string {
	return map[string]string{"format": "outpost-source-observation-upload-1", "document": base64.StdEncoding.EncodeToString(document)}
}

func appliedObservationHTTP(t *testing.T) (*httpFixture, *sourceScheduleFixture, string, SourceScheduleStatus, []byte) {
	t.Helper()
	h, f, path := sourceScheduleHTTPFixture(t, true)
	var pending SourceScheduleStatus
	must(t, json.Unmarshal(observationRequest(t, h, h.owner, "POST", path, f.input, 200), &pending))
	if pending.Phase != "PENDING" {
		t.Fatal("expected a pending assignment")
	}
	receipt := f.sign(t, pending, 2, pending.IssuedUnix)
	observationRequest(t, h, h.unknown, "PUT", path+"/receipt", map[string]any{
		"format": "outpost-source-assignment-ack-1", "document": receipt,
	}, 200)
	var applied SourceScheduleStatus
	must(t, json.Unmarshal(observationRequest(t, h, h.owner, "GET", path, nil, 200), &applied))
	if applied.Phase != "APPLIED" || applied.OrderDigest != pending.OrderDigest || applied.LocalRevision != 2 {
		t.Fatal("missing installation receipt")
	}
	raw, err := sourceorder.SignObservation(sourceorder.Observation{
		Tenant: applied.Tenant, Node: applied.Node, Domain: applied.Domain, Source: applied.Source,
		Profile: applied.Profile, OperationID: applied.OperationID, Revision: applied.Revision, OrderDigest: applied.OrderDigest,
		LocalRevision: applied.LocalRevision, ObservedUnix: time.Now().Unix(), UpdatedUnix: applied.AppliedUnix,
		Enabled: applied.Enabled, Phase: "READY", NextUnix: applied.AppliedUnix + applied.IntervalMinutes*60,
	}, f.key)
	must(t, err)
	return h, f, path + "/observation", applied, raw
}

func TestSourceObservationHTTPAppliedAndReplay(t *testing.T) {
	h, f, path, applied, raw := appliedObservationHTTP(t)
	read := func() []byte {
		t.Helper()
		return observationRequest(t, h, h.owner, "GET", path, nil, 200)
	}
	check := func(body []byte, state string) {
		t.Helper()
		var view SourceObservationView
		must(t, json.Unmarshal(body, &view))
		if view.Format != "outpost-source-observation-view-1" || view.State != state ||
			view.Tenant != applied.Tenant || view.Node != applied.Node || view.Domain != applied.Domain ||
			view.Source != applied.Source || view.Profile != applied.Profile || view.ConfigurationDigest != applied.ConfigurationDigest ||
			view.Revision != applied.Revision || view.OrderDigest != applied.OrderDigest {
			t.Fatal("observation view differs from the installed order")
		}
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(body, &fields))
		if state == "NONE" {
			if _, found := fields["observation"]; found || len(fields) != 10 {
				t.Fatal("installation alone supplied an observation")
			}
		} else if len(fields) != 11 || !bytes.Equal(fields["observation"], raw) {
			t.Fatal("signed observation changed in transit")
		}
	}
	check(read(), "NONE")
	publish := func(document []byte, want int) []byte {
		t.Helper()
		return observationRequest(t, h, h.unknown, "PUT", path, observationUpload(document), want)
	}
	check(publish(raw, 200), "CURRENT")
	check(read(), "CURRENT")
	check(publish(raw, 200), "CURRENT")
	var other sourceorder.Observation
	must(t, json.Unmarshal(raw, &other))
	other.Blocked = true
	changed, err := sourceorder.SignObservation(other, f.key)
	must(t, err)
	publish(changed, 409)
	check(read(), "CURRENT")
	var unchanged SourceScheduleStatus
	must(t, json.Unmarshal(observationRequest(t, h, h.owner, "GET", strings.TrimSuffix(path, "/observation"), nil, 200), &unchanged))
	if unchanged != applied {
		t.Fatal("publishing changed the assignment or receipt")
	}
}

func TestSourceObservationHTTPRequiresOwnerAndExactRelay(t *testing.T) {
	h, f, path, applied, raw := appliedObservationHTTP(t)
	upload := observationUpload(raw)
	outside := strings.Replace(path, applied.Domain, id("outside-owner-scope"), 1)
	observationRequest(t, h, h.owner, "GET", outside, nil, 403)
	observationRequest(t, h, h.unknown, "PUT", outside, upload, 403)
	for _, client := range []*http.Client{h.operator, h.viewer, h.recovery, h.node, h.unknown} {
		observationRequest(t, h, client, "GET", path, nil, 403)
	}
	for _, client := range []*http.Client{h.owner, h.operator, h.viewer, h.recovery, h.node} {
		observationRequest(t, h, client, "PUT", path, upload, 403)
	}
	// Use independent TLS handlers over the same installed order. An explicit
	// principal can restrict the node permissions derived from enrollment.
	withACL := func(relays map[string][]string, principals ...Principal) *httpFixture {
		t.Helper()
		handler, err := Handler(f.r, HTTPOptions{
			Principals: append([]Principal{f.p}, principals...), Relays: relays,
			Origin: "https://management.invalid", Concurrency: 2, Timeout: 2 * time.Second, ReportMaxAge: time.Minute,
		})
		must(t, err)
		server := httptest.NewUnstartedServer(handler)
		server.TLS = h.server.TLS.Clone()
		server.StartTLS()
		t.Cleanup(server.Close)
		alternate := *h
		alternate.handler, alternate.server = handler, server
		return &alternate
	}
	denied := func(other *httpFixture) {
		t.Helper()
		observationRequest(t, other, other.owner, "GET", path, nil, 403)
		observationRequest(t, other, other.unknown, "PUT", path, upload, 403)
	}
	denied(withACL(nil))
	relays := map[string][]string{f.source.Node: {f.e.Node}, f.e.Node: {f.e.Node}}
	denied(withACL(relays, Principal{Actor: f.source.Node, Roles: []string{"viewer"}, Scopes: f.p.Scopes}))
	denied(withACL(relays, Principal{Actor: f.source.Node, Roles: []string{"node"}, Scopes: f.p.Scopes[1:]}))
	// The receiver is an enrolled node with explicit relay permission here,
	// but the original signed source document still belongs to another actor.
	other := withACL(relays)
	observationRequest(t, other, other.node, "PUT", path, upload, 403)
	observationRequest(t, other, other.unknown, "PUT", path, upload, 200)
}

func TestSourceObservationHTTPRejectsInvalidUpload(t *testing.T) {
	h, _, path, _, raw := appliedObservationHTTP(t)
	upload := observationUpload(raw)
	format, encoded := upload["format"], upload["document"]
	wire, err := json.Marshal(upload)
	must(t, err)
	before := observationRequest(t, h, h.owner, "GET", path, nil, 200)
	for _, input := range []any{
		nil, []string{format, encoded}, map[string]string{"document": encoded}, map[string]string{"format": format},
		map[string]any{"format": nil, "document": encoded}, map[string]any{"format": format, "document": nil},
		map[string]string{"format": format, "Document": encoded}, map[string]string{"Format": format, "document": encoded},
		map[string]string{"format": "outpost-source-assignment-ack-1", "document": encoded},
		map[string]string{"format": format, "document": encoded, "extra": "unexpected"},
		json.RawMessage(`{"document":"` + encoded + `",` + string(wire[1:])),
		json.RawMessage(`{"format":"` + format + `",` + string(wire[1:])),
		map[string]any{"format": format, "document": false},
		map[string]string{"format": format, "document": ""}, map[string]string{"format": format, "document": "Zh=="},
		map[string]string{"format": format, "document": encoded[:4] + "\n" + encoded[4:]},
		observationUpload(append(bytes.Clone(raw), '\n')), observationUpload(bytes.Repeat([]byte{'a'}, sourceorder.MaxDocument+1)),
	} {
		observationRequest(t, h, h.unknown, "PUT", path, input, 400)
	}
	observationRequest(t, h, h.unknown, "PUT", path, map[string]string{"format": format, "document": strings.Repeat("a", 16<<10)}, 413)
	observationRequest(t, h, h.owner, "GET", path, upload, 400)
	observationRequest(t, h, h.owner, "GET", path+"?limit=1", nil, 400)
	observationRequest(t, h, h.unknown, "PUT", path+"?limit=1", upload, 400)
	observationRequest(t, h, h.unknown, "PUT", path+"/extra", upload, 400)
	observationRequest(t, h, h.unknown, "POST", path, upload, 400)
	observationRequest(t, h, h.unknown, "PUT", strings.TrimSuffix(path, "/observation")+"/receipt", upload, 400)
	for _, header := range []string{"X-Outpost-Request", "Content-Type"} {
		req, err := http.NewRequest("PUT", h.server.URL+path, bytes.NewReader(wire))
		must(t, err)
		req.Header.Set("X-Outpost-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Del(header)
		res, err := h.unknown.Do(req)
		must(t, err)
		must(t, res.Body.Close())
		if header == "X-Outpost-Request" && res.StatusCode != 403 || header == "Content-Type" && res.StatusCode != 400 {
			t.Fatalf("unexpected status %d without %s", res.StatusCode, header)
		}
	}
	if !bytes.Equal(before, observationRequest(t, h, h.owner, "GET", path, nil, 200)) {
		t.Fatal("invalid request changed the stored observation")
	}
}
