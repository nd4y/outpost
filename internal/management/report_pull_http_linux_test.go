package management

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const pullControlJSON = `{"format":"outpost-report-pull-control-1","action":"collect","expectedRevision":7}`

// Use the browser fixture's actual owner, viewer, operator, recovery and node
// certificates. Only the collector is substituted, never the HTTP handler.
func reportPullHTTPFixture(t *testing.T, pull ReportPullHandler) (*httpFixture, string) {
	t.Helper()
	h := newHTTPFixtureWithBrowserRoles(t, false, 5*time.Second, true)
	h.f.enroll(t)
	if pull != nil {
		var principals []Principal
		for _, p := range h.handler.(*httpService).principals {
			principals = append(principals, p)
		}
		handler, err := Handler(h.f.r, HTTPOptions{
			Principals: principals, Origin: "https://management.invalid",
			Concurrency: 2, Timeout: 2 * time.Second, ReportMaxAge: 5 * time.Second,
			ReportPull: pull,
		})
		must(t, err)
		server := httptest.NewUnstartedServer(handler)
		server.TLS = h.server.TLS.Clone()
		server.StartTLS()
		t.Cleanup(server.Close)
		h.server, h.handler = server, handler
	}
	return h, h.base() + "/domains/" + id("domain") + "/report-pull"
}

func reportPullResponse(t *testing.T, status int, raw []byte, want int, code string) {
	t.Helper()
	var failure httpFailure
	if status != want || json.Unmarshal(raw, &failure) != nil || failure.Format != "outpost-management-error-1" || failure.Code != code {
		t.Fatalf("want HTTP %d %s, got %d %s", want, code, status, raw)
	}
}

func TestReportPullHTTPReadAndRevisionBoundControl(t *testing.T) {
	type call struct {
		principal            Principal
		tenant, node, domain string
		input                *ReportPullControl
	}
	calls := make(chan call, 12)
	h, path := reportPullHTTPFixture(t, func(ctx context.Context, p Principal, tenant, node, domain string, in *ReportPullControl) (ReportPullStatus, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("collector missing request deadline")
		}
		calls <- call{p, tenant, node, domain, in}
		out := ReportPullStatus{
			Format: "outpost-report-pull-status-1", Tenant: tenant, Node: node, Domain: domain,
			Revision: 7, IntervalSeconds: 120, Phase: "IDLE",
		}
		if in != nil {
			switch in.ExpectedRevision {
			case 6:
				return ReportPullStatus{}, ErrConflict
			case 8:
				return ReportPullStatus{}, ErrCapacity
			}
			out.Revision = in.ExpectedRevision + 1
			out.Enabled = in.Action == "enable"
			if in.Action == "collect" {
				out.Phase, out.LastAttemptUnix, out.ErrorCode = "FAILED", 1710000000, "UNAVAILABLE"
			}
		}
		return out, nil
	})
	for _, action := range []string{"", "collect", "enable", "disable"} {
		method := "GET"
		var body any
		var control *ReportPullControl
		if action != "" {
			method = "POST"
			body = json.RawMessage(strings.Replace(pullControlJSON, "collect", action, 1))
			control = &ReportPullControl{Format: "outpost-report-pull-control-1", Action: action, ExpectedRevision: 7}
		}
		status, raw := h.request(t, h.owner, method, path, body)
		if status != 200 || len(calls) != 1 {
			t.Fatalf("%s: status=%d calls=%d", action, status, len(calls))
		}
		got := <-calls
		if !reflect.DeepEqual(got.principal, h.f.p) || got.tenant != h.f.e.Tenant || got.node != h.f.e.Node || got.domain != id("domain") || !reflect.DeepEqual(got.input, control) {
			t.Fatalf("changed caller, scope or action for %q", action)
		}
		// Compare the wire keys independently of Go field-name matching.
		want := map[string]any{
			"format": "outpost-report-pull-status-1", "tenant": h.f.e.Tenant, "node": h.f.e.Node, "domain": id("domain"),
			"revision": float64(7), "enabled": action == "enable", "intervalSeconds": float64(120),
			"phase": "IDLE", "lastAttemptUnix": float64(0), "lastSuccessUnix": float64(0), "errorCode": "",
		}
		if action != "" {
			want["revision"] = float64(8)
		}
		if action == "collect" {
			want["phase"], want["lastAttemptUnix"], want["errorCode"] = "FAILED", float64(1710000000), "UNAVAILABLE"
		}
		var result map[string]any
		must(t, json.Unmarshal(raw, &result))
		if !reflect.DeepEqual(result, want) {
			t.Fatalf("status for %s: %s", action, raw)
		}
	}
	for _, tc := range []struct {
		revision string
		status   int
		code     string
	}{
		{"6", 409, "CONFLICT"}, {"8", 503, "CAPACITY"},
	} {
		status, raw := h.request(t, h.owner, "POST", path, json.RawMessage(strings.Replace(pullControlJSON, ":7}", ":"+tc.revision+"}", 1)))
		reportPullResponse(t, status, raw, tc.status, tc.code)
		if len(calls) != 1 {
			t.Fatal("missing or repeated collector call")
		}
		<-calls
	}
}

func TestReportPullHTTPOwnerScopeAndOptionalRoute(t *testing.T) {
	disabled, path := reportPullHTTPFixture(t, nil)
	var calls atomic.Int32
	h, enabled := reportPullHTTPFixture(t, func(context.Context, Principal, string, string, string, *ReportPullControl) (ReportPullStatus, error) {
		calls.Add(1)
		return ReportPullStatus{}, ErrUnavailable
	})
	for _, method := range []string{"GET", "POST"} {
		var body any
		if method == "POST" {
			body = json.RawMessage(pullControlJSON)
		}
		status, raw := disabled.request(t, disabled.owner, method, path, body)
		reportPullResponse(t, status, raw, 404, "UNAVAILABLE")
		for _, client := range []*http.Client{h.viewer, h.operator, h.recovery, h.node, h.unknown} {
			status, raw = h.request(t, client, method, enabled, body)
			reportPullResponse(t, status, raw, 403, "DENIED")
		}
		for _, foreign := range []string{
			strings.Replace(enabled, h.f.e.Tenant, id("foreign-tenant"), 1),
			strings.Replace(enabled, id("domain"), id("foreign-domain"), 1),
		} {
			status, raw = h.request(t, h.owner, method, foreign, body)
			reportPullResponse(t, status, raw, 403, "DENIED")
		}
		status, raw = h.request(t, h.owner, method, enabled+"?limit=1", body)
		reportPullResponse(t, status, raw, 400, "INVALID")
		status, raw = h.request(t, h.owner, method, strings.Replace(enabled, id("domain"), "invalid", 1), body)
		reportPullResponse(t, status, raw, 400, "INVALID")
	}
	for _, method := range []string{"PUT", "DELETE", "PATCH"} {
		status, raw := h.request(t, h.owner, method, enabled, json.RawMessage(pullControlJSON))
		reportPullResponse(t, status, raw, 400, "INVALID")
	}
	// Bounded ordinary admission protects the independent large-report lane.
	service := h.handler.(*httpService)
	for i := 0; i < cap(service.slots); i++ {
		service.slots <- struct{}{}
	}
	status, raw := h.request(t, h.owner, "POST", enabled, json.RawMessage(pullControlJSON))
	for i := 0; i < cap(service.slots); i++ {
		<-service.slots
	}
	reportPullResponse(t, status, raw, 429, "BUSY")
	if calls.Load() != 0 {
		t.Fatal("unprivileged or invalid request reached the collector")
	}
}

func TestReportPullHTTPStrictControlDocument(t *testing.T) {
	var calls atomic.Int32
	h, path := reportPullHTTPFixture(t, func(context.Context, Principal, string, string, string, *ReportPullControl) (ReportPullStatus, error) {
		calls.Add(1)
		return ReportPullStatus{}, ErrConflict
	})
	post := func(raw, media string, chunked bool, want int, code string) {
		t.Helper()
		req, err := http.NewRequest("POST", h.server.URL+path, strings.NewReader(raw))
		must(t, err)
		req.Header.Set("X-Outpost-Request", "1")
		req.Header.Set("Origin", "https://management.invalid")
		req.Header.Set("Content-Type", media)
		if chunked {
			req.ContentLength = -1
		}
		res, err := h.owner.Do(req)
		must(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 1025))
		must(t, err)
		if res.Header.Get("Content-Type") != "application/json" || len(data) > 1024 {
			t.Fatal("unsafe error response")
		}
		reportPullResponse(t, res.StatusCode, data, want, code)
	}
	const media = "application/json"
	for _, raw := range []string{
		"", "null", "{}", pullControlJSON + " {}",
		strings.Replace(pullControlJSON, "control-1", "control-2", 1),
		strings.Replace(pullControlJSON, `"action":"collect",`, "", 1),
		strings.Replace(pullControlJSON, `"collect"`, `""`, 1),
		strings.Replace(pullControlJSON, "collect", "COLLECT", 1),
		strings.Replace(pullControlJSON, "collect", "capture", 1),
		strings.Replace(pullControlJSON, "format", "Format", 1),
		strings.Replace(pullControlJSON, "action", "Action", 1),
		strings.Replace(pullControlJSON, "expectedRevision", "expectedrevision", 1),
		strings.Replace(pullControlJSON, `,"expectedRevision":7`, "", 1),
	} {
		post(raw, media, false, 400, "INVALID")
	}
	for _, field := range []string{
		`"action":"enable"`, `"Action":"disable"`, `"ac\u0074ion":"collect"`, `"expectedRevision":7`,
		`"endpoint":"https://other.invalid"`, `"address":"other.invalid"`, `"intervalSeconds":600`,
		`"domain":"other"`, `"node":"other"`, `"tenant":"other"`, `"extra":null`,
	} {
		post(strings.TrimSuffix(pullControlJSON, "}")+","+field+"}", media, false, 400, "INVALID")
	}
	for _, value := range []string{"null", "0", "-1", "7.0", `"7"`, "9007199254740992", "18446744073709551616"} {
		post(strings.Replace(pullControlJSON, ":7}", ":"+value+"}", 1), media, false, 400, "INVALID")
	}
	post(pullControlJSON, "text/plain", false, 400, "INVALID")
	post(pullControlJSON, "", false, 400, "INVALID")
	limit := pullControlJSON + strings.Repeat(" ", 1024-len(pullControlJSON))
	post(limit+" ", media, false, 413, "INVALID")
	post(limit+" ", media, true, 413, "INVALID")
	if calls.Load() != 0 {
		t.Fatal("invalid control reached the collector")
	}
	post(limit, media, false, 409, "CONFLICT")
	post(strings.Replace(pullControlJSON, ":7}", ":9007199254740991}", 1), media, false, 409, "CONFLICT")
	if calls.Load() != 2 {
		t.Fatal("valid boundary requests did not reach the collector once each")
	}
}
