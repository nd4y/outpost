package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

func blockedSample(r Report) Job {
	return Job{Operation: id("measured shortfall"), Domain: r.Domain, Generation: r.Generations[0].Generation,
		Kind: "PEER", Phase: "BLOCKED", UpdatedUnix: r.ObservedUnix - 1, ErrorCode: "CAPACITY_BLOCKED",
		PeerCapacity: &PeerCapacity{Direction: "PUSH", Attempt: 3, DataBytes: "9007199254740993", SpoolBytes: "0", SharedBytes: "47"}}
}

func TestPeerCapacityReportExactSignedBounds(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	r := completeObservationReport(f, 1, 1, now.Unix())
	r.Format, r.ExternalState = PeerCapacityReportFormat, "OBSERVED"
	job := blockedSample(r)
	r.Jobs = []Job{job}
	raw, err := SignReport(r, f.e, f.node, now)
	must(t, err)
	result, err := VerifyReport(raw, f.e, now)
	must(t, err)
	if !reflect.DeepEqual(result.Jobs, r.Jobs) {
		t.Fatal("loss of precision in signed shortfall")
	}
	changed := bytes.Replace(raw, []byte("9007199254740993"), []byte("9007199254740992"), 1)
	if _, err := VerifyReport(changed, f.e, now); !errors.Is(err, ErrDenied) {
		t.Fatal("shortfall not authenticated", err)
	}
	for _, sample := range []PeerCapacity{
		{"PUSH", 1, "1152921504606846976", "1152921504606846976", "2305843009213693952"},
		{"PULL", MaxSafeInteger, "0", "0", "1"},
		{"PULL", 2, "0", "1", "0"},
	} {
		r.Jobs[0].PeerCapacity = &sample
		_, err := SignReport(r, f.e, f.node, now)
		must(t, err)
	}
	for _, invalid := range []string{"", "00", "01", "-1", "+1", "1.0", "1e3", " 1", "1 ", "1_1", "０", "1\n", "18446744073709551616"} {
		for _, field := range []string{"data", "spool", "shared"} {
			x := *job.PeerCapacity
			switch field {
			case "data":
				x.DataBytes = invalid
			case "spool":
				x.SpoolBytes = invalid
			case "shared":
				x.SharedBytes = invalid
			}
			r.Jobs[0].PeerCapacity = &x
			if _, err := SignReport(r, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %q for %s", invalid, field)
			}
		}
	}
	var zero int64
	for name, edit := range map[string]func(*Report){
		"wrong type":    func(p *Report) { p.Jobs[0].Kind = "SOURCE" },
		"running":       func(p *Report) { p.Jobs[0].Phase = "RUNNING" },
		"other refusal": func(p *Report) { p.Jobs[0].ErrorCode = "POLICY_BLOCKED" },
		"unknown time":  func(p *Report) { p.Jobs[0].UpdatedUnix = 0 },
		"old report":    func(p *Report) { p.Format = ExternalReportFormat },
		"old with controls": func(p *Report) {
			p.Format = RestoreControlReportFormat
			v := runningRestoreBlockSample(p.ObservedUnix)
			v.RestoreControl = "AVAILABLE"
			p.Commands = []CommandObservation{v}
		},
		"missing":         func(p *Report) { p.Jobs[0].PeerCapacity = nil },
		"no policy":       func(p *Report) { p.ConfigurationRevision = 0 },
		"completed":       func(p *Report) { p.Jobs[0].CompletedBytes = &zero },
		"total":           func(p *Report) { p.Jobs[0].TotalBytes = &zero },
		"lowercase":       func(p *Report) { p.Jobs[0].PeerCapacity.Direction = "push" },
		"no attempt":      func(p *Report) { p.Jobs[0].PeerCapacity.Attempt = 0 },
		"unsafe attempt":  func(p *Report) { p.Jobs[0].PeerCapacity.Attempt = MaxSafeInteger + 1 },
		"data overflow":   func(p *Report) { p.Jobs[0].PeerCapacity.DataBytes = "1152921504606846977" },
		"spool overflow":  func(p *Report) { p.Jobs[0].PeerCapacity.SpoolBytes = "1152921504606846977" },
		"shared overflow": func(p *Report) { p.Jobs[0].PeerCapacity.SharedBytes = "2305843009213693953" },
		"no deficit":      func(p *Report) { p.Jobs[0].PeerCapacity.DataBytes = "0"; p.Jobs[0].PeerCapacity.SharedBytes = "0" },
	} {
		test := r
		sample := *job.PeerCapacity
		test.Jobs = []Job{job}
		test.Jobs[0].PeerCapacity = &sample
		edit(&test)
		if _, err := SignReport(test, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s signed: %v", name, err)
		}
	}
	// A refusal alone must remain encodable in the older format.
	r.Jobs[0].PeerCapacity = nil
	r.Format = ExternalReportFormat
	old, err := SignReport(r, f.e, f.node, now)
	must(t, err)
	if bytes.Contains(old, []byte("peerCapacity")) {
		t.Fatal("new data leaked into legacy report")
	}
}

func TestPeerCapacityHTTPSPagesAndRevisionChange(t *testing.T) {
	h := newHTTPFixtureWithReportAge(t, false, time.Minute)
	f := h.f
	cfg, _ := discoveryPolicyFixture(t, f)
	now := time.Now().Unix()
	r := discoveryReportFixture(f, cfg, 1, now)
	r.Format = PeerCapacityReportFormat
	v := runningRestoreBlockSample(now)
	v.RestoreControl = "AVAILABLE"
	r.Commands = []CommandObservation{v}
	r.Jobs, r.ExternalCopies = peerDiscoveryAudits(now, 1)
	r.Jobs = append(r.Jobs, blockedSample(r))
	raw, err := SignReport(r, f.e, f.node, time.Now())
	must(t, err)
	status, _ := h.request(t, h.node, "POST", h.base()+"/reports", map[string]any{"document": raw})
	if status != 200 {
		t.Fatal("report admission", status)
	}
	base := h.base() + "/domains/" + r.Domain + "/"
	get := func(path string, dst any) {
		t.Helper()
		code, body := h.request(t, h.viewer, "GET", base+path, nil)
		if code != 200 {
			t.Fatalf("read returned %d", code)
		}
		must(t, json.Unmarshal(body, dst))
	}
	var view ReportView
	get("report", &view)
	if view.Format != "outpost-management-report-view-9" || view.State != "CURRENT" || !reflect.DeepEqual(view.Jobs, r.Jobs) || !reflect.DeepEqual(view.Commands, r.Commands) || len(view.PeerDiscovery) != 2 || len(view.ExternalCopies) != 1 || view.ExternalCopies[0].Audit == nil {
		t.Fatal("mixed report missing scoped observations")
	}
	for kind, version := range map[string]string{"generations": "2", "command-status": "3", "jobs": "2"} {
		cursor := ""
		for i := 0; i < 2; i++ {
			var page struct {
				Format         string
				ReportSequence uint64
				State          string
				Items          []json.RawMessage
				NextCursor     string
			}
			get(kind+"?limit=1"+cursor, &page)
			if page.Format != "outpost-management-"+kind+"-"+version || page.State != "CURRENT" || page.ReportSequence != 1 || len(page.Items) != 1 {
				t.Fatal("bad page version", kind, i)
			}
			if kind != "jobs" {
				break
			}
			var j Job
			must(t, json.Unmarshal(page.Items[0], &j))
			if !reflect.DeepEqual(j, r.Jobs[i]) || (page.NextCursor != "") != (i == 0) {
				t.Fatal("job moved across pages", i)
			}
			cursor = "&cursor=" + page.NextCursor
		}
	}
	cfg.Revision++
	applyDiscoveryPolicy(t, f, cfg)
	status, _ = h.request(t, h.node, "POST", h.base()+"/reports", map[string]any{"document": raw})
	if status != 200 {
		t.Fatal("lost original admission", status)
	}
	var older ReportView
	get("report", &older)
	if older.State != "STALE" || older.DocumentDigest != view.DocumentDigest || older.ObservedUnix != view.ObservedUnix ||
		!reflect.DeepEqual(older.Jobs, view.Jobs) {
		t.Fatal("policy change hid or refreshed a refusal")
	}
}

func TestPeerCapacityReportPermitsOnlyObservedRestore(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	input, _, _, report := restoreControlSetup(t, h.f)
	report.Format = PeerCapacityReportFormat
	report.Jobs = append(report.Jobs, blockedSample(report))
	acceptCompleteObservationReport(t, h.f, report)
	changed := input
	changed.RestoreOperation = id("not this restore")
	if status, _ := h.request(t, h.operator, "POST", h.base()+"/commands", changed); status != 409 {
		t.Fatal("unobserved restore", status)
	}
	if status, _ := h.request(t, h.operator, "POST", h.base()+"/commands", input); status != 202 {
		t.Fatal("matching restore control lost under v9", status)
	}
}
