package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func applyDiscoveryPolicy(t *testing.T, f *fixture, cfg control.Config) {
	t.Helper()
	input := configurationMutation(t, f, cfg, fmt.Sprintf("discovery-%d", cfg.Revision), cfg.Revision-1)
	input.PreviewDigest = storage.Hash(input.Document)
	_, err := f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
}

func discoveryPolicyFixture(t *testing.T, f *fixture) (control.Config, Enrollment) {
	t.Helper()
	second := DomainAdmission{id("second-domain"), id("second-repository"), 1}
	f.e.Domains = append(f.e.Domains, second)
	f.enroll(t)
	cfg := configFixture(t, f)
	peer := func(endpoint string) Enrollment {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		p := f.e
		p.Node, p.PublicKey = identity(pub), pub
		raw, err := SignEnrollment(p, f.owner)
		must(t, err)
		_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("discovery-peer-"+p.Node), "INITIAL_ENROLLMENT", raw, 0)
		must(t, err)
		cfg.Nodes = append(cfg.Nodes, policy.Node{ID: p.Node, Class: p.Class, Endpoint: endpoint})
		return p
	}
	a, b := peer("https://a.invalid"), peer("https://b.invalid")
	d := &cfg.Domains[0]
	d.Placement.Holders = []string{cfg.Node, a.Node, b.Node}
	d.Placement.Edges = []policy.Edge{
		{From: cfg.Node, To: a.Node, Mode: "push"},
		{From: b.Node, To: cfg.Node, Mode: "pull"},
		{From: a.Node, To: cfg.Node, Mode: "push"},
		{From: cfg.Node, To: b.Node, Mode: "push"},
	}
	// Keep an edge with no rule, a remote executor and a second domain.
	cfg.Replication = []control.Replication{
		{Domain: d.Trust.Domain, From: cfg.Node, To: a.Node, Mode: "push", Epoch: 1, PeerRevision: 1},
		{Domain: d.Trust.Domain, From: b.Node, To: cfg.Node, Mode: "pull", Epoch: 1, PeerRevision: 1},
		{Domain: d.Trust.Domain, From: a.Node, To: cfg.Node, Mode: "push", Epoch: 1, PeerRevision: 1},
		{Domain: second.Domain, From: cfg.Node, To: a.Node, Mode: "push", Epoch: 1, PeerRevision: 1},
	}
	other := *d
	other.Trust.Domain, other.Trust.Repository, other.Placement.Domain = second.Domain, second.Repository, second.Domain
	cfg.Domains = append(cfg.Domains, other)
	applyDiscoveryPolicy(t, f, cfg)
	return cfg, b
}

func discoveryReportFixture(f *fixture, cfg control.Config, sequence uint64, at int64) Report {
	r := completeObservationReport(f, sequence, cfg.Revision, at)
	r.Format, r.ExternalState, r.PeerDiscoveryState = PeerDiscoveryReportFormat, "OBSERVED", "OBSERVED"
	trust := cfg.Domains[0].Trust
	r.PeerDiscovery = []PeerDiscoveryObservation{
		{RuleID: cfg.Replication[0].ID(trust), Phase: "DISCOVERED", CheckedUnix: at - 5, Generations: 4},
		{RuleID: cfg.Replication[1].ID(trust), Phase: "RETRY_WAIT", CheckedUnix: at - 3, ErrorCode: "DEADLINE"},
	}
	sortDiscoveryRows(r.PeerDiscovery)
	return r
}

func sortDiscoveryRows(rows []PeerDiscoveryObservation) {
	slices.SortFunc(rows, func(a, b PeerDiscoveryObservation) int { return strings.Compare(a.RuleID, b.RuleID) })
}

func TestManagementPeerDiscoveryHTTPSBindsCompleteRuleSet(t *testing.T) {
	h := newHTTPFixtureWithReportAge(t, false, 5*time.Second)
	f := h.f
	cfg, _ := discoveryPolicyFixture(t, f)
	r := discoveryReportFixture(f, cfg, 1, time.Now().Unix()-20)
	post := func(report Report, want int) []byte {
		t.Helper()
		doc, err := SignReport(report, f.e, f.node, time.Now())
		must(t, err)
		status, raw := h.request(t, h.node, "POST", h.base()+"/reports", map[string]any{"document": doc})
		if status != want {
			t.Fatalf("publication status %d, want %d", status, want)
		}
		return raw
	}
	ack := post(r, 200)
	path := h.base() + "/domains/" + r.Domain + "/report"
	read := func() ReportView {
		t.Helper()
		status, raw := h.request(t, h.viewer, "GET", path, nil)
		if status != 200 || bytes.Contains(raw, []byte("https://")) || bytes.Contains(raw, []byte("endpoint")) {
			t.Fatal("scoped read failed or exposed addresses", status)
		}
		var view ReportView
		must(t, json.Unmarshal(raw, &view))
		return view
	}
	v := read()
	if v.Format != "outpost-management-report-view-7" || v.State != "STALE" || v.ObservedUnix != r.ObservedUnix ||
		v.PeerDiscoveryState != "OBSERVED" || len(v.PeerDiscovery) != 2 || len(v.Jobs) != 0 {
		t.Fatal("a stale discovery was refreshed, lost or turned into a job")
	}
	for i, row := range v.PeerDiscovery {
		want := cfg.Replication[0]
		if row.RuleID == cfg.Replication[1].ID(cfg.Domains[0].Trust) {
			want = cfg.Replication[1]
		}
		if row.PeerDiscoveryObservation != r.PeerDiscovery[i] || row.Peer != want.Peer() || row.Mode != want.Mode {
			t.Fatal("route was not derived from the exact policy rule")
		}
	}
	if status, _ := h.request(t, h.viewer, "GET", h.base()+"/domains/"+id("outside")+"/report", nil); status != 403 {
		t.Fatal("ungranted domain visible", status)
	}
	bad := r
	bad.Sequence++
	bad.PeerDiscovery = r.PeerDiscovery[:1]
	post(bad, 400)
	for _, unknown := range []string{
		id("unknown-rule"), cfg.Replication[2].ID(cfg.Domains[0].Trust), cfg.Replication[3].ID(cfg.Domains[1].Trust),
	} {
		bad.PeerDiscovery = slices.Clone(r.PeerDiscovery)
		bad.PeerDiscovery[0].RuleID = unknown
		sortDiscoveryRows(bad.PeerDiscovery)
		post(bad, 400)
	}
	if _, err := f.r.store.Read(reportFile(reportKey(r.Node, r.Domain), 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid rule set touched the inactive slot", err)
	}
	if !bytes.Equal(ack, post(r, 200)) || read().DocumentDigest != v.DocumentDigest {
		t.Fatal("rejected publication displaced the original report")
	}
	r.Sequence++
	r.PeerDiscoveryState, r.PeerDiscovery = "UNAVAILABLE", nil
	post(r, 200)
	if got := read(); got.PeerDiscoveryState != "UNAVAILABLE" || got.PeerDiscovery != nil || len(got.Generations) != 1 {
		t.Fatal("a missing journal became an empty observation")
	}
}

func TestManagementPeerDiscoveryDeliveryAcrossPolicyChanges(t *testing.T) {
	f := newFixture(t)
	cfg, _ := discoveryPolicyFixture(t, f)
	ctx := t.Context()
	report := discoveryReportFixture(f, cfg, 1, time.Now().Unix())
	raw := acceptCompleteObservationReport(t, f, report)
	cfg.Revision++
	cfg.Replication = cfg.Replication[2:]
	applyDiscoveryPolicy(t, f, cfg)
	f.reopen(t)
	before, err := f.r.store.Read("registry.json")
	must(t, err)
	ack, err := f.r.PublishReport(ctx, report.Node, report.Tenant, report.Node, raw)
	must(t, err)
	after, err := f.r.store.Read("registry.json")
	must(t, err)
	if ack != reportReceipt(raw, report.ObservedUnix) || !bytes.Equal(before, after) {
		t.Fatal("policy change broke exact receipt replay")
	}
	requireHiddenDiscovery(t, f, report, raw)
	report.Sequence++
	raw = acceptCompleteObservationReport(t, f, report)
	requireHiddenDiscovery(t, f, report, raw)
	// The same domain still has placement edges and a remote executor.
	// Neither licenses a v7 report from this node under the new revision.
	report.ConfigurationRevision = cfg.Revision
	report.Sequence++
	doc, err := SignReport(report, f.e, f.node, time.Now())
	must(t, err)
	if _, err = f.r.PublishReport(ctx, report.Node, report.Tenant, report.Node, doc); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted discovery without a local executor rule", err)
	}
}

func TestManagementPeerDiscoveryUnboundReplay(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	r := completeObservationReport(f, 1, 1, time.Now().Unix())
	r.Format, r.ExternalState, r.PeerDiscoveryState = PeerDiscoveryReportFormat, "OBSERVED", "OBSERVED"
	r.PeerDiscovery = []PeerDiscoveryObservation{{RuleID: id("unbound"), Phase: "PENDING"}}
	doc := acceptCompleteObservationReport(t, f, r)
	requireHiddenDiscovery(t, f, r, doc)
	// This newly available revision has no discovery rules. It cannot
	// authorize old rows or invalidate a reply already durably earned.
	applyDiscoveryPolicy(t, f, configFixture(t, f))
	f.reopen(t)
	requireHiddenDiscovery(t, f, r, doc)
	ack, err := f.r.PublishReport(t.Context(), r.Node, r.Tenant, r.Node, doc)
	must(t, err)
	if ack != reportReceipt(doc, r.ObservedUnix) {
		t.Fatal("late configuration changed the original receipt")
	}
	r.Sequence++
	next, err := SignReport(r, f.e, f.node, time.Now())
	must(t, err)
	if _, err := f.r.PublishReport(t.Context(), r.Node, r.Tenant, r.Node, next); !errors.Is(err, ErrInvalid) {
		t.Fatal("new report bypassed rule validation", err)
	}
}

func requireHiddenDiscovery(t *testing.T, f *fixture, report Report, raw []byte) {
	t.Helper()
	v, err := f.r.Report(t.Context(), f.p, report.Tenant, report.Node, report.Domain, time.Minute)
	must(t, err)
	if v.Format != "outpost-management-report-view-7" || v.PeerDiscoveryState != "UNAVAILABLE" || v.PeerDiscovery != nil ||
		v.Sequence != report.Sequence || v.DocumentDigest != storage.Hash(raw) || v.ObservedUnix != report.ObservedUnix ||
		!slices.Equal(v.Generations, report.Generations) {
		t.Fatal("unbound routes exposed or unrelated observations lost")
	}
}

func TestManagementPeerDiscoveryHidesAllRoutesOnLostAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		cfg, _ := discoveryPolicyFixture(t, f)
		applyDomainDeadline(t, f, &cfg, time.Now().Unix()+10, "expire-discovery")
		report := discoveryReportFixture(f, cfg, 1, time.Now().Unix())
		raw := acceptCompleteObservationReport(t, f, report)
		time.Sleep(10 * time.Second)
		requireHiddenDiscovery(t, f, report, raw)
	})
	f := newFixture(t)
	cfg, peer := discoveryPolicyFixture(t, f)
	report := discoveryReportFixture(f, cfg, 1, time.Now().Unix())
	raw := acceptCompleteObservationReport(t, f, report)
	peer.Revision++
	peer.Revoked = true
	revoke, err := SignEnrollment(peer, f.owner)
	must(t, err)
	lost := errors.New("interrupted peer revocation")
	f.r.Fault = func(point string) error {
		if point == "management-enrollment-intent-durable" {
			return lost
		}
		return nil
	}
	apply := func() error {
		_, err := f.r.ApplyEnrollment(t.Context(), f.p, id("revoke-peer"), "REVOKE", revoke, 1)
		return err
	}
	if err := apply(); !errors.Is(err, lost) {
		t.Fatal("revocation fixture failed", err)
	}
	f.reopen(t)
	requireHiddenDiscovery(t, f, report, raw)
	must(t, apply())
	report.Sequence++
	raw = acceptCompleteObservationReport(t, f, report)
	requireHiddenDiscovery(t, f, report, raw)
}

func TestManagementPeerDiscoveryReportPagesAndExternalAudit(t *testing.T) {
	h := newHTTPFixtureWithReportAge(t, false, time.Minute)
	f := h.f
	cfg, _ := discoveryPolicyFixture(t, f)
	now := time.Now().Unix()
	for i, format := range []string{ReportFormat, CommandReportFormat, RecoveryReportFormat, CatalogReportFormat,
		ExternalReportFormat, ExternalAuditReportFormat, PeerDiscoveryReportFormat, RestoreControlReportFormat} {
		version := i + 1
		r := completeObservationReport(f, uint64(version), cfg.Revision, now)
		r.Format = format
		if version >= 7 {
			r = discoveryReportFixture(f, cfg, r.Sequence, now)
			r.Format = format
		}
		g := r.Generations[0]
		g.Generation, g.Sequence = id("another-generation"), 4
		r.Generations = append(r.Generations, g)
		if version >= 2 {
			for _, gen := range r.Generations {
				r.Commands = append(r.Commands, CommandObservation{
					Operation: id("scrub-" + gen.Generation), EnvelopeDigest: id("envelope-" + gen.Generation),
					Generation: gen.Generation, Kind: "scrub", Phase: "QUEUED", StartedUnix: now,
				})
			}
		}
		if version == 8 {
			// Even the first page, which only contains a scrub, must use v3.
			r.Commands[1].Kind, r.Commands[1].RestoreControl = "restore", "AVAILABLE"
		}
		if version >= 5 {
			r.ExternalState = "OBSERVED"
		}
		if version >= 6 {
			r.Jobs = []Job{{Operation: id("upload"), Domain: r.Domain, Generation: g.Generation, Kind: "UPLOAD", Phase: "COMPLETE", UpdatedUnix: now}}
			r.ExternalCopies = []ExternalCopy{{
				Operation: id("upload"), Target: id("target"), Generation: g.Generation, State: "OBSERVED_COMPLETE",
				Verification: "full-target-readback", VerifiedUnix: now - 20, ReceiptDigest: id("receipt"),
				Audit: &ExternalAuditObservation{State: "VERIFIED_CIPHERTEXT", ObservedUnix: now - 10, FinishedUnix: now - 9, ExpiresUnix: now + 60},
			}}
		}
		raw := acceptCompleteObservationReport(t, f, r)
		base := h.base() + "/domains/" + r.Domain + "/"
		status, body := h.request(t, h.viewer, "GET", base+"report", nil)
		var view ReportView
		must(t, json.Unmarshal(body, &view))
		if status != 200 || view.Format != fmt.Sprintf("outpost-management-report-view-%d", version) ||
			version < 7 && bytes.Contains(body, []byte("peerDiscovery")) {
			t.Fatal("wrong report version or discovery attached to legacy view", version)
		}
		if version >= 6 {
			verified, err := VerifyReport(raw, f.e, time.Now())
			must(t, err)
			ext := externalCoverage{}
			window := coverageAuditWindow{notBefore: now - 60, deadline: now + 120, interval: 120}
			ext.observe(verified, storage.Hash(raw), g.Generation, now, window, func(target string) bool { return target == id("target") })
			item := ext[id("target")]
			if len(view.ExternalCopies) != 1 || view.ExternalCopies[0].Audit == nil ||
				item.State != "COMPLETE" || item.VerifiedUnix != now-10 || item.ExpiresUnix != now+60 {
				t.Fatal("external audit lost or refreshed", version)
			}
		}
		for _, kind := range []string{"generations", "command-status"} {
			want := "outpost-management-" + kind + "-1"
			if kind == "generations" && version >= 4 || kind == "command-status" && version >= 3 {
				want = "outpost-management-" + kind + "-2"
			}
			if kind == "command-status" && version == 8 {
				want = "outpost-management-command-status-3"
			}
			path := base + kind + "?limit=1"
			cursor := ""
			for page := 0; page < 2; page++ {
				status, body := h.request(t, h.viewer, "GET", path+cursor, nil)
				var result struct {
					Format         string            `json:"format"`
					ReportSequence uint64            `json:"reportSequence"`
					Items          []json.RawMessage `json:"items"`
					NextCursor     string            `json:"nextCursor"`
				}
				must(t, json.Unmarshal(body, &result))
				if status != 200 || result.Format != want || result.ReportSequence != r.Sequence || result.Items == nil {
					t.Fatal("wrong page format or report sequence", version, kind, page)
				}
				if version == 1 && kind == "command-status" {
					if len(result.Items) != 0 || result.NextCursor != "" {
						t.Fatal("legacy report acquired commands")
					}
					break
				}
				if len(result.Items) != 1 || (page == 0) != (result.NextCursor != "") {
					t.Fatal("wrong page length or cursor", version, kind, page)
				}
				if kind == "command-status" && version == 8 {
					var item CommandObservation
					must(t, json.Unmarshal(result.Items[0], &item))
					if item.Operation != r.Commands[page].Operation || item.RestoreControl != r.Commands[page].RestoreControl {
						t.Fatal("restore control moved to another command")
					}
				}
				cursor = "&cursor=" + result.NextCursor
			}
		}
	}
}
