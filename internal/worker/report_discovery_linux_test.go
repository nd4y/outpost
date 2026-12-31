package worker

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// Each independent read uses its own local reporter so no pending report is
// acknowledged or replaced just to observe a later discovery result.
func signedDiscoveryReport(t *testing.T, f *fixture, index int, target string) management.Report {
	t.Helper()
	ctx := t.Context()
	w := f.nodes[index]
	grant := workerEnrollment(t, f, index)
	domain := f.domain.Trust.Domain
	snapshot, err := w.ManagementSnapshot(ctx, grant, domain)
	must(t, err)
	reporter, err := w.OpenReporter(ctx, storage.Hash([]byte(target)), domain, grant, true)
	must(t, err)
	defer reporter.Close()
	encoded, err := reporter.Enqueue(ctx, snapshot)
	must(t, err)
	enrollment, err := management.VerifyEnrollment(grant, w.owner)
	must(t, err)
	report, err := management.VerifyReport(encoded, enrollment, time.Now())
	must(t, err)
	if report.ExternalState != "OBSERVED" || report.PeerDiscoveryState != snapshot.PeerDiscoveryState ||
		!slices.Equal(report.PeerDiscovery, snapshot.PeerDiscovery) || (snapshot.PeerDiscovery == nil) != (report.PeerDiscovery == nil) {
		t.Fatal("signed report changed discovery or external state")
	}
	return report
}

func TestWorkerPeerDiscoveryScopedRulesAndLegacyReport(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	w := f.nodes[0]
	f.cfg.Nodes[0].Endpoint = "https://local.invalid"
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	push, pull := f.rules()
	pull.To = w.node
	passive := pull
	passive.Mode = "push"
	f.domain.Placement.Edges = append(f.domain.Placement.Edges,
		policy.Edge{From: pull.From, To: pull.To, Mode: pull.Mode},
		policy.Edge{From: passive.From, To: passive.To, Mode: passive.Mode})
	other := f.domain
	other.Trust.Domain = storage.Hash([]byte("other domain"))
	other.Placement.Domain = other.Trust.Domain
	other.Trust.Repository = storage.Hash([]byte("other repository"))
	foreign := push
	foreign.Domain = other.Trust.Domain
	cfg := f.cfg
	cfg.Node = w.node
	cfg.Domains = []control.Domain{f.domain, other}
	cfg.Replication = []control.Replication{push, pull, passive, foreign}
	trust := f.domain.Trust
	first, second := push.ID(trust), pull.ID(trust)
	if first < second {
		cfg.Replication[0], cfg.Replication[1] = pull, push
	} else {
		first, second = second, first
	}
	install := func() {
		t.Helper()
		raw, err := control.Sign(cfg, f.owner)
		must(t, err)
		must(t, w.Accept(ctx, raw))
		must(t, w.admit(ctx, cfg))
	}
	install()
	checked := time.Now().Add(-time.Minute).Unix()
	status := DiscoveryStatus{Format: discoveryFormat, Revision: cfg.Revision, Routes: map[string]DiscoveryRoute{
		first:                          {Phase: "PENDING"},
		second:                         {Phase: "BLOCKED", Generations: 256, CheckedUnix: checked, ErrorCode: "CAPACITY_BLOCKED"},
		foreign.ID(other.Trust):        {Phase: "DISCOVERED", CheckedUnix: checked},
		passive.ID(trust):              {Phase: "DISCOVERED", CheckedUnix: checked},
		storage.Hash([]byte("upload")): {Phase: "BLOCKED", CheckedUnix: checked, ErrorCode: "TARGET_AUTH"},
	}}
	writeDiscovery := func() {
		t.Helper()
		raw, err := json.Marshal(status)
		must(t, err)
		must(t, w.state.WithLock(ctx, func() error { return w.state.Write("discovery.json", raw) }))
	}
	writeDiscovery()
	report := signedDiscoveryReport(t, f, 0, "scoped")
	want := []management.PeerDiscoveryObservation{
		{RuleID: first, Phase: "PENDING"},
		{RuleID: second, Phase: "BLOCKED", Generations: 256, CheckedUnix: checked, ErrorCode: "CAPACITY_BLOCKED"},
	}
	if report.Format != management.PeerDiscoveryReportFormat || report.PeerDiscoveryState != "OBSERVED" ||
		!slices.Equal(report.PeerDiscovery, want) || len(report.Jobs) != 0 {
		t.Fatal("wrong rule scope, order or observation", report.PeerDiscovery)
	}
	delete(status.Routes, second)
	writeDiscovery()
	snapshot, err := w.ManagementSnapshot(ctx, workerEnrollment(t, f, 0), trust.Domain)
	must(t, err)
	if snapshot.PeerDiscoveryState != "UNAVAILABLE" || snapshot.PeerDiscovery != nil {
		t.Fatal("partial route set reported")
	}

	// Placement still permits both active edges, but the only signed rules
	// left are another executor's and this executor's other domain.
	cfg.Revision++
	cfg.Replication = []control.Replication{passive, foreign}
	install()
	report = signedDiscoveryReport(t, f, 0, "legacy")
	if report.Format != management.ExternalReportFormat || report.PeerDiscoveryState != "" || report.PeerDiscovery != nil {
		t.Fatal("placement, foreign domain or non-executor enabled discovery reporting")
	}
}

func TestWorkerPeerDiscoveryUnavailableJournalAndRevision(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	w := f.nodes[0]
	push, _ := f.rules()
	cfg := f.replicationConfig(t, 0, 1, push)
	must(t, w.admit(ctx, cfg))
	report := signedDiscoveryReport(t, f, 0, "missing")
	if report.Format != management.PeerDiscoveryReportFormat || report.PeerDiscoveryState != "UNAVAILABLE" ||
		report.PeerDiscovery != nil || len(report.Generations) != 1 {
		t.Fatal("missing journal hid inventory or invented a scan")
	}
	v := domainJobView(t, w, cfg)
	must(t, w.recordDiscovery(ctx, v, push, 1, nil))
	v.cancel()
	cfg = f.replicationConfig(t, 0, 2, push)
	must(t, w.admit(ctx, cfg))
	grant := workerEnrollment(t, f, 0)
	unavailable := func(reason string) {
		t.Helper()
		snapshot, err := w.ManagementSnapshot(ctx, grant, push.Domain)
		must(t, err)
		if snapshot.PeerDiscoveryState != "UNAVAILABLE" || snapshot.PeerDiscovery != nil ||
			snapshot.ConfigurationRevision != cfg.Revision || snapshot.ExternalState != "OBSERVED" {
			t.Fatal("wrong discovery fallback", reason)
		}
	}
	unavailable("previous revision with unchanged rule")
	write := func(raw []byte) {
		t.Helper()
		must(t, w.state.WithLock(ctx, func() error { return w.state.Write("discovery.json", raw) }))
	}
	status := DiscoveryStatus{Format: discoveryFormat, Revision: cfg.Revision, Routes: map[string]DiscoveryRoute{
		push.ID(f.domain.Trust): {Phase: "RETRY_WAIT", CheckedUnix: time.Now().Unix(), ErrorCode: "TARGET_AUTH"},
	}}
	raw, err := json.Marshal(status)
	must(t, err)
	write(raw)
	unavailable("upload error code on peer rule")
	write([]byte("{"))
	unavailable("malformed journal")
}

func TestWorkerPeerDiscoveryRecoversWithEmptyQueue(t *testing.T) {
	f := newFixture(t)
	_, pull := f.rules()
	id := pull.ID(f.domain.Trust)
	probe := newBridgeResumeProbe(pull, id)
	f.endpoint(t, probe.wrap)
	f.replicationConfig(t, 1, 1, pull)
	f.replicationConfig(t, 2, 1, pull)
	// Neither the bridge nor the follower has a generation to transfer.
	// Only the discovery journal can distinguish an outage from an empty peer.
	bridge, follower := f.nodes[1], f.nodes[2]
	start(t, bridge)
	start(t, follower)
	select {
	case <-probe.retried:
	case <-time.After(time.Minute):
		t.Fatal("no retry after bridge outage")
	}
	check := func(phase, code string) {
		t.Helper()
		report := signedDiscoveryReport(t, f, 2, phase)
		if report.Format != management.PeerDiscoveryReportFormat || report.PeerDiscoveryState != "OBSERVED" ||
			len(report.Jobs) != 0 || len(report.Generations) != 0 || len(report.PeerDiscovery) != 1 {
			t.Fatal("empty queue lost discovery evidence", phase)
		}
		row := report.PeerDiscovery[0]
		if row.RuleID != id || row.Phase != phase || row.ErrorCode != code || row.Generations != 0 ||
			row.CheckedUnix <= 0 || row.CheckedUnix > report.ObservedUnix {
			t.Fatal("wrong discovery result", row)
		}
	}
	check("RETRY_WAIT", "RETRY_REQUIRED")
	close(probe.open)
	waitFor(t, time.Minute, func() bool {
		state, err := follower.DiscoveryStatus(t.Context())
		must(t, err)
		return state.Routes[id].Phase == "DISCOVERED"
	})
	select {
	case <-probe.inventory:
	case <-time.After(time.Second):
		t.Fatal("discovery reported recovery without a successful inventory request")
	}
	check("DISCOVERED", "")
}
