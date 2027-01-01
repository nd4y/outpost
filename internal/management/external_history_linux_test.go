package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func historyPolicy(cfg *control.Config) string {
	d := &cfg.Domains[0]
	profile := storage.Profile{Kind: "webdav", Endpoint: "https://target.invalid",
		Namespace: id(d.Trust.Domain + "/" + d.Trust.Repository), MaxObjectBytes: 65536,
		Concurrency: 1, RequestsPerSecond: 1, Attempts: 1, TimeoutMillis: 1000, CredentialScope: "namespace", NoDelete: true}
	target := profile.ID()
	cfg.Targets = []control.Target{{ID: target, Profile: profile}}
	d.ExternalAuditIntervalSeconds, d.ExternalAuditGenerations = 300, 2
	d.Placement.AllowedClasses = append(d.Placement.AllowedClasses, "external")
	d.Placement.Targets = []string{target}
	d.Placement.CloudEdges = []policy.CloudEdge{{Node: cfg.Node, Target: target}}
	return target
}

func historyReport(f *fixture, revision uint64, at int64, target string) Report {
	r := completeObservationReport(f, 1, revision, at)
	r.Format, r.ExternalState = ExternalHistoryReportFormat, "OBSERVED"
	r.Generations[0].CreatedUnix = at - 60
	older := r.Generations[0]
	older.Generation, older.Sequence, older.CreatedUnix = id("older"), 2, at-90
	r.Generations = append(r.Generations, older)
	r.Jobs, r.ExternalCopies = peerDiscoveryAudits(at, 2)
	for i, g := range r.Generations {
		r.Jobs[i].Generation = g.Generation
		c := &r.ExternalCopies[i]
		c.Target, c.Generation, c.ReceiptDigest = target, g.Generation, id("receipt-"+c.Operation)
		c.Audit.ExpiresUnix = at + 120
	}
	return r
}

func TestExternalHistoryReportExactSignedBounds(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	sample := func() Report { return historyReport(f, 1, now.Unix(), id("target")) }
	r := sample()
	r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 4096)
	for i := range r.ExternalCopies {
		c := &r.ExternalCopies[i]
		if i >= 2048 {
			c.Audit = nil
			continue
		}
		c.Generation = id(fmt.Sprintf("generation-%d", i/128))
		c.Target = id(fmt.Sprintf("audited-target-%d", i%128))
		r.Jobs[i].Generation = c.Generation
	}
	raw, err := SignReport(r, f.e, f.node, now)
	must(t, err)
	verified, err := VerifyReport(raw, f.e, now)
	must(t, err)
	if len(raw) > MaxReport || !reflect.DeepEqual(r.ExternalCopies, verified.ExternalCopies) {
		t.Fatal("signed history changed at the copy or audit limit")
	}
	r.ExternalCopies[2048].Audit = r.ExternalCopies[0].Audit
	if err := r.Validate(f.e, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted 2049 audits")
	}
	// The global generation bound is specific to v10. Legacy receipts from
	// different targets can refer to more than sixteen generations.
	r = sample()
	r.Format = ExternalAuditReportFormat
	r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 128)
	for i := range r.ExternalCopies {
		gen := id(fmt.Sprintf("legacy-%d", i))
		r.ExternalCopies[i].Generation, r.Jobs[i].Generation = gen, gen
	}
	_, err = SignReport(r, f.e, f.node, now)
	must(t, err)
	for name, edit := range map[string]func(*Report){
		"one target each": func(r *Report) { r.ExternalCopies[1].Target = id("another") },
		"one result":      func(r *Report) { r.ExternalCopies[0].Audit = nil },
		"duplicate pair across operations": func(r *Report) {
			r.Jobs[1].Generation, r.ExternalCopies[1].Generation = r.Jobs[0].Generation, r.Jobs[0].Generation
		},
		"revision":          func(r *Report) { r.ConfigurationRevision = 0 },
		"wrong job":         func(r *Report) { r.ExternalCopies[0].Operation = id("other") },
		"wrong generation":  func(r *Report) { r.ExternalCopies[0].Generation = id("other") },
		"unfinished":        func(r *Report) { r.Jobs[1].Phase = "RUNNING" },
		"missing receipt":   func(r *Report) { r.ExternalCopies[1].ReceiptDigest = "" },
		"predates readback": func(r *Report) { r.ExternalCopies[1].VerifiedUnix = r.ObservedUnix },
		"after upload":      func(r *Report) { r.Jobs[0].UpdatedUnix = r.ObservedUnix - 40 },
		"legacy v6":         func(r *Report) { r.Format = ExternalAuditReportFormat },
		"legacy v9": func(r *Report) {
			r.Jobs = append(r.Jobs, blockedSample(*r))
			r.Format = PeerCapacityReportFormat
		},
		"129 targets": func(r *Report) {
			r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 130)
			r.ExternalCopies[129].Target = r.ExternalCopies[0].Target
			r.ExternalCopies[129].Generation, r.Jobs[129].Generation = id("extra"), id("extra")
		},
		"17 generations across targets": func(r *Report) {
			r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 17)
			for i := range r.ExternalCopies {
				gen := id(fmt.Sprintf("distinct-%d", i))
				r.ExternalCopies[i].Generation, r.Jobs[i].Generation = gen, gen
			}
			r.ExternalCopies[1].Target = r.ExternalCopies[0].Target
		},
	} {
		test := sample()
		edit(&test)
		if _, err := SignReport(test, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s signed: %v", name, err)
		}
	}
}

func TestExternalHistoryReportReplayAndPages(t *testing.T) {
	h := newHTTPFixtureWithReportAge(t, false, time.Minute)
	q, opts, client := reporterFixture(t, h)
	defer func() {
		if q != nil {
			q.Close()
		}
	}()
	f, ctx := h.f, t.Context()
	cfg := configFixture(t, f)
	target := historyPolicy(&cfg)
	applyDiscoveryPolicy(t, f, cfg)
	r := historyReport(f, cfg.Revision, time.Now().Unix(), target)
	snap := Snapshot{EnrollmentRevision: r.EnrollmentRevision, ConfigurationRevision: r.ConfigurationRevision,
		ObservedUnix: r.ObservedUnix, InventoryState: r.InventoryState, Generations: r.Generations,
		ExternalState: r.ExternalState, ExternalCopies: r.ExternalCopies, Space: r.Space, Jobs: r.Jobs}
	raw, err := q.Enqueue(ctx, snap)
	must(t, err)
	checked, err := VerifyReport(raw, f.e, time.Now())
	must(t, err)
	if checked.Format != ExternalHistoryReportFormat || checked.Sequence != 1 {
		t.Fatal("writer failed to select history")
	}
	changed := bytes.Replace(raw, []byte(r.ExternalCopies[1].ReceiptDigest), []byte(id("changed")), 1)
	if _, err := VerifyReport(changed, f.e, time.Now()); !errors.Is(err, ErrDenied) {
		t.Fatal("second receipt was not authenticated", err)
	}
	first, err := f.r.PublishReport(ctx, f.e.Node, f.e.Tenant, f.e.Node, raw)
	must(t, err)
	must(t, q.Close())
	q, err = OpenReporter(opts)
	must(t, err)
	pending, err := q.Pending(ctx)
	must(t, err)
	if !bytes.Equal(raw, pending) {
		t.Fatal("reopening replaced signed bytes")
	}
	base := h.base() + "/domains/" + r.Domain + "/"
	get := func(route string, dst any) {
		t.Helper()
		status, body := h.request(t, h.viewer, "GET", base+route, nil)
		if status != 200 {
			t.Fatal(route, status)
		}
		must(t, json.Unmarshal(body, dst))
	}
	var view ReportView
	get("report", &view)
	if view.State != "CURRENT" || view.Format != "outpost-management-report-view-10" ||
		!reflect.DeepEqual(view.ExternalCopies, r.ExternalCopies) {
		t.Fatal("missing or stale history")
	}
	for route, version := range map[string]string{"generations": "2", "jobs": "2", "command-status": "3"} {
		var page struct {
			Format     string
			State      string
			NextCursor string
		}
		get(route+"?limit=1", &page)
		want := "outpost-management-" + route + "-" + version
		if page.Format != want || page.State != "CURRENT" {
			t.Fatal("wrong page format", route)
		}
		if route != "command-status" {
			var next struct{ Format string }
			if page.NextCursor == "" {
				t.Fatal("missing next page")
			}
			get(route+"?limit=1&cursor="+page.NextCursor, &next)
			if next.Format != want {
				t.Fatal("format changed on next page")
			}
		}
	}
	cfg.Revision++
	cfg.Domains[0].ExternalAuditGenerations = 1
	applyDiscoveryPolicy(t, f, cfg)
	ack, err := q.Deliver(ctx, client)
	must(t, err)
	if ack != first || ack != reportReceipt(raw, r.ObservedUnix) {
		t.Fatal("lost original receipt after policy change")
	}
	// Another queued report may arrive for the first time under an old policy.
	next, err := q.Enqueue(ctx, snap)
	must(t, err)
	_, err = q.Deliver(ctx, client)
	must(t, err)
	var stale ReportView
	get("report", &stale)
	if stale.State != "STALE" || stale.DocumentDigest != storage.Hash(next) ||
		stale.ObservedUnix != r.ObservedUnix || !reflect.DeepEqual(stale.ExternalCopies, r.ExternalCopies) {
		t.Fatal("old report was lost or refreshed")
	}
	snap.ExternalCopies[1].Audit = nil
	raw, err = q.Enqueue(ctx, snap)
	must(t, err)
	checked, err = VerifyReport(raw, f.e, time.Now())
	must(t, err)
	if checked.Format != ExternalAuditReportFormat {
		t.Fatal("single result failed to fall back to v6")
	}
}

func TestExternalHistoryGenerationCoverage(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	cfg := configFixture(t, f)
	target := historyPolicy(&cfg)
	applyDiscoveryPolicy(t, f, cfg)
	ctx, at := t.Context(), time.Now().Unix()
	r := historyReport(f, cfg.Revision, at, target)
	load := func(want string) {
		t.Helper()
		raw := acceptCompleteObservationReport(t, f, r)
		view, err := f.r.Report(ctx, f.p, f.e.Tenant, f.e.Node, r.Domain, time.Minute)
		must(t, err)
		if view.State != want || view.DocumentDigest != storage.Hash(raw) || !reflect.DeepEqual(view.ExternalCopies, r.ExternalCopies) {
			t.Fatal("wrong history projection", view.State, want)
		}
		r.Sequence++
	}
	check := func(i int, state string, verified int64) {
		t.Helper()
		selected := r.ExternalCopies[i].Generation
		result, err := f.r.GenerationCoverage(ctx, f.p, f.e.Tenant, f.e.Node, r.Domain, selected, time.Minute)
		must(t, err)
		if result.Assigned != 2 || len(result.Items) != 2 || result.Items[1].Target != target ||
			result.Items[1].State != state || result.Items[1].VerifiedUnix != verified {
			t.Fatal("wrong generation, target or age", result)
		}
	}
	// History uses sequence, skipping incomplete, damaged and foreign rows.
	for i, status := range []string{"INCOMPLETE", "CORRUPT", "COMPLETE"} {
		g := r.Generations[0]
		g.Sequence, g.Status, g.Generation = uint64(i+4), status, id(status)
		if i == 2 {
			g.Target = id("another node")
		}
		r.Generations = append(r.Generations, g)
	}
	first, second := r.ExternalCopies[0].Audit, r.ExternalCopies[1].Audit
	first.State, first.ObservedUnix = "MISSING", first.FinishedUnix
	load("CURRENT")
	f.reopen(t)
	check(0, "MISSING", first.ObservedUnix)
	check(1, "COMPLETE", second.ObservedUnix)
	second.ExpiresUnix = at
	load("CURRENT")
	check(1, "HISTORICAL", r.ExternalCopies[1].VerifiedUnix)
	second.ExpiresUnix = at + 120
	second.ObservedUnix = cfg.NotBefore - 1
	r.ExternalCopies[1].VerifiedUnix = cfg.NotBefore - 10
	load("STALE")
	check(1, "HISTORICAL", cfg.NotBefore-10)
	check(0, "MISSING", first.ObservedUnix)
	second.ObservedUnix = at - 15
	r.Generations[2].Status = "COMPLETE"
	load("STALE")
	check(1, "HISTORICAL", cfg.NotBefore-10)
	check(0, "MISSING", first.ObservedUnix)
	r.Generations[2].Status = "CORRUPT"
	second.ExpiresUnix = at + 301
	load("STALE")
	check(1, "HISTORICAL", cfg.NotBefore-10)
	second.ExpiresUnix = at + 120
	r.InventoryState = "UNKNOWN"
	load("STALE")
	check(1, "UNKNOWN", 0)
	r.InventoryState = "OBSERVED"
	for i := range r.ExternalCopies {
		r.ExternalCopies[i].Target = id("not assigned")
	}
	raw, err := SignReport(r, f.e, f.node, time.Now())
	must(t, err)
	if _, err := f.r.PublishReport(ctx, f.e.Node, f.e.Tenant, f.e.Node, raw); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted target outside the matching policy", err)
	}
	// A locally newer report may arrive before the signed policy. When
	// that revision is installed, re-evaluate even the already stored bytes.
	cfg.Revision++
	r.ConfigurationRevision = cfg.Revision
	load("STALE")
	applyDiscoveryPolicy(t, f, cfg)
	view, err := f.r.Report(ctx, f.p, f.e.Tenant, f.e.Node, r.Domain, time.Minute)
	must(t, err)
	if view.State != "STALE" {
		t.Fatal("unassigned history became current")
	}
	check(1, "UNKNOWN", 0)
}

func TestExternalHistoryReportRestoreScope(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	f, ctx := h.f, t.Context()
	cfg, pause, node := commandFixture(t, f)
	cfg.Revision++
	target := historyPolicy(&cfg)
	applyDiscoveryPolicy(t, f, cfg)
	pause.ExpectedRevision = cfg.Revision
	original := pause
	original.Kind, original.Operation = "restore", id("original restore")
	original.Generation, original.Preset = id("captured-generation"), id("preset")
	_, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, original)
	must(t, err)
	queue, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 16)
	must(t, err)
	if len(queue) != 1 {
		t.Fatal("missing original restore")
	}
	pause.RestoreOperation, pause.RestoreEnvelopeDigest = original.Operation, storage.Hash(queue[0].Document)
	r := historyReport(f, cfg.Revision, time.Now().Unix(), target)
	r.Jobs = append(r.Jobs, blockedSample(r))
	r.Commands = []CommandObservation{{
		Operation: original.Operation, EnvelopeDigest: pause.RestoreEnvelopeDigest, Kind: "restore",
		Generation: original.Generation, Phase: "RUNNING", StartedUnix: r.ObservedUnix, Attempts: 1,
		CleanupPending: true, RestoreControl: "AVAILABLE",
	}}
	// All optional sections may coexist in one signed document.
	r.PeerDiscoveryState = "UNAVAILABLE"
	raw, err := SignReport(r, f.e, f.node, time.Now())
	must(t, err)
	_, err = VerifyReport(raw, f.e, time.Now())
	must(t, err)
	// This fixture has no discovery rules. Only the matching view is admissible.
	if _, err := f.r.PublishReport(ctx, f.e.Node, f.e.Tenant, f.e.Node, raw); !errors.Is(err, ErrInvalid) {
		t.Fatal("discovery without a configured rule", err)
	}
	r.PeerDiscoveryState = ""
	acceptCompleteObservationReport(t, f, r)
	changed := pause
	changed.RestoreOperation = id("unobserved restore")
	if status, _ := h.request(t, h.operator, "POST", h.base()+"/commands", changed); status != 409 {
		t.Fatal("unobserved restore control", status)
	}
	changed = pause
	changed.RestoreEnvelopeDigest = id("different envelope")
	if status, _ := h.request(t, h.operator, "POST", h.base()+"/commands", changed); status != 409 {
		t.Fatal("wrong restore envelope", status)
	}
	if status, _ := h.request(t, h.operator, "POST", h.base()+"/commands", pause); status != 202 {
		t.Fatal("matching restore control lost under v10", status)
	}
}
