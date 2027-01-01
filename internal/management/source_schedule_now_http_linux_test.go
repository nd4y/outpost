package management

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceScheduleHTTPStartNowSurvivesRestart(t *testing.T) {
	h, f, path := sourceScheduleHTTPFixture(t, true)
	request := func(client *http.Client, method, suffix string, body any, want int) []byte {
		t.Helper()
		return observationRequest(t, h, client, method, path+suffix, body, want)
	}
	restart := func() {
		t.Helper()
		tlsConfig := h.server.TLS.Clone()
		h.server.Close()
		f.reopen(t)
		handler, err := Handler(f.r, HTTPOptions{Principals: []Principal{f.p}, Relays: map[string][]string{f.source.Node: {f.e.Node}},
			Origin:      "https://management.invalid",
			Concurrency: 2, Timeout: 2 * time.Second, ReportMaxAge: 5 * time.Second})
		must(t, err)
		server := httptest.NewUnstartedServer(handler)
		server.TLS = tlsConfig
		server.StartTLS()
		t.Cleanup(server.Close)
		h.server, h.handler = server, handler
	}
	readOrder := func() []byte {
		t.Helper()
		var delivery struct{ Document []byte }
		must(t, json.Unmarshal(request(h.unknown, http.MethodGet, "/assignment", nil, http.StatusOK), &delivery))
		return delivery.Document
	}
	receipt := func(data []byte, want int) []byte {
		t.Helper()
		return request(h.unknown, http.MethodPut, "/receipt",
			map[string]any{"format": "outpost-source-assignment-ack-1", "document": data}, want)
	}

	now := f.input
	now.Format, now.StartNow = "outpost-source-schedule-control-2", true
	pending := request(h.owner, http.MethodPost, "", now, http.StatusOK)
	var status SourceScheduleStatus
	must(t, json.Unmarshal(pending, &status))
	if status.Format != "outpost-source-schedule-status-2" || status.Phase != "PENDING" ||
		!status.StartNow || !status.Enabled || status.Revision != 1 || status.OperationID != now.OperationID {
		t.Fatal("immediate start missing from pending schedule")
	}
	signed := readOrder()
	service := identity(f.options.Signer.Public().(ed25519.PublicKey))
	order, err := sourceorder.VerifyOrder(signed, service)
	must(t, err)
	if order.Format != "outpost-source-assignment-2" || !order.StartNow || !order.Enabled ||
		order.OperationID != now.OperationID || order.Revision != status.Revision ||
		order.Actor != f.p.Actor || order.Source != now.Source || order.Profile != now.Profile ||
		order.ConfigurationDigest != now.ConfigurationDigest || status.OrderDigest != storage.Hash(signed) {
		t.Fatal("signed immediate start missing or bound to the wrong assignment")
	}

	// Produce a valid v1 order for the same scope, then transplant the v2 signature.
	ordinary := order
	ordinary.Format, ordinary.StartNow = "outpost-source-assignment-1", false
	ordinarySigned, err := sourceorder.SignOrder(ordinary, f.options.Signer)
	must(t, err)
	ordinary, err = sourceorder.VerifyOrder(ordinarySigned, service)
	must(t, err)
	ordinary.Signature = order.Signature
	tampered, err := json.Marshal(ordinary)
	must(t, err)
	if _, err := sourceorder.VerifyOrder(tampered, service); err == nil {
		t.Fatal("immediate start signature accepted after downgrading the order")
	}

	request(h.owner, http.MethodPost, "", f.input, http.StatusConflict)
	another := now
	another.OperationID, another.ExpectedRevision = id("another immediate start"), 1
	request(h.owner, http.MethodPost, "", another, http.StatusConflict)
	restart()
	if !bytes.Equal(pending, request(h.owner, http.MethodGet, "", nil, http.StatusOK)) ||
		!bytes.Equal(pending, request(h.owner, http.MethodPost, "", now, http.StatusOK)) ||
		!bytes.Equal(signed, readOrder()) {
		t.Fatal("reopening changed the pending schedule, replay response or signed bytes")
	}

	wrong := status
	wrong.OrderDigest = storage.Hash(ordinarySigned)
	receipt(f.sign(t, wrong, 2, status.IssuedUnix), http.StatusForbidden)
	ack := f.sign(t, status, 2, status.IssuedUnix)
	reply := receipt(ack, http.StatusOK)
	var accepted struct {
		Format, OrderDigest     string
		Revision, LocalRevision uint64
	}
	must(t, json.Unmarshal(reply, &accepted))
	if accepted.Format != "outpost-source-assignment-acknowledged-1" ||
		accepted.OrderDigest != status.OrderDigest || accepted.Revision != 1 || accepted.LocalRevision != 2 {
		t.Fatal("acknowledgment missing the exact immediate assignment")
	}
	applied := request(h.owner, http.MethodGet, "", nil, http.StatusOK)
	var installed SourceScheduleStatus
	must(t, json.Unmarshal(applied, &installed))
	if installed.Format != status.Format || !installed.StartNow || installed.Phase != "APPLIED" ||
		installed.OrderDigest != status.OrderDigest || installed.AppliedUnix != status.IssuedUnix ||
		installed.LocalRevision != 2 {
		t.Fatal("installation status lost immediate start or its acknowledgment")
	}
	request(h.owner, http.MethodPost, "", another, http.StatusConflict)
	restart()
	if !bytes.Equal(applied, request(h.owner, http.MethodGet, "", nil, http.StatusOK)) ||
		!bytes.Equal(applied, request(h.owner, http.MethodPost, "", now, http.StatusOK)) ||
		!bytes.Equal(reply, receipt(ack, http.StatusOK)) {
		t.Fatal("reopening changed the applied schedule or acknowledged replay")
	}

	pause := f.input
	pause.OperationID, pause.ExpectedRevision, pause.Enabled = id("pause after immediate start"), 1, false
	paused := request(h.owner, http.MethodPost, "", pause, http.StatusOK)
	var waiting SourceScheduleStatus
	must(t, json.Unmarshal(paused, &waiting))
	pauseOrder := readOrder()
	legacy, err := sourceorder.VerifyOrder(pauseOrder, service)
	must(t, err)
	if waiting.Format != "outpost-source-schedule-status-1" || waiting.Phase != "PENDING" ||
		waiting.StartNow || waiting.Enabled || waiting.Revision != 2 || waiting.OrderDigest != storage.Hash(pauseOrder) ||
		legacy.Format != "outpost-source-assignment-1" || legacy.StartNow || legacy.Enabled ||
		bytes.Contains(paused, []byte(`"startNow"`)) || bytes.Contains(pauseOrder, []byte(`"startNow"`)) {
		t.Fatal("ordinary pause changed the v1 wire contract")
	}
	another.ExpectedRevision = 2
	request(h.owner, http.MethodPost, "", another, http.StatusConflict)
	receipt(f.sign(t, waiting, 3, waiting.IssuedUnix), http.StatusOK)
	restart()
	if !bytes.Equal(pauseOrder, readOrder()) {
		t.Fatal("reopening mixed v1 and v2 history changed the v1 assignment")
	}
	var resumed SourceScheduleStatus
	must(t, json.Unmarshal(request(h.owner, http.MethodPost, "", another, http.StatusOK), &resumed))
	if resumed.Format != status.Format || resumed.Phase != "PENDING" || !resumed.StartNow ||
		resumed.Revision != 3 || resumed.OperationID != another.OperationID {
		t.Fatal("applied pause did not allow a new immediate start")
	}
}

func TestSourceScheduleHTTPRejectsInvalidStartNow(t *testing.T) {
	h, f, path := sourceScheduleHTTPFixture(t, true)
	v1, err := json.Marshal(f.input)
	must(t, err)
	v2 := bytes.Replace(v1, []byte("outpost-source-schedule-control-1"), []byte("outpost-source-schedule-control-2"), 1)
	with := func(raw []byte, members string) json.RawMessage {
		return json.RawMessage("{" + members + "," + string(raw[1:]))
	}
	paused := bytes.Replace(v2, []byte(`"enabled":true`), []byte(`"enabled":false`), 1)
	for _, tc := range []struct {
		name string
		body json.RawMessage
	}{
		{"v1 true", with(v1, `"startNow":true`)},
		{"v1 false", with(v1, `"startNow":false`)},
		{"v1 null", with(v1, `"startNow":null`)},
		{"v2 missing", v2},
		{"v2 false", with(v2, `"startNow":false`)},
		{"v2 null", with(v2, `"startNow":null`)},
		{"v2 paused", with(paused, `"startNow":true`)},
		{"v2 extra field", with(v2, `"startNow":true,"extra":true`)},
		{"v2 wrong case", with(v2, `"StartNow":true`)},
		{"v2 duplicate", with(v2, `"startNow":true,"startNow":true`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observationRequest(t, h, h.owner, http.MethodPost, path, tc.body, http.StatusBadRequest)
		})
	}
	state, err := f.r.load()
	must(t, err)
	if len(state.SourceAssignments) != 0 {
		t.Fatal("invalid start requests changed assignment history")
	}
}
