package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
)

func TestWorkerTelemetryDiscoveryRequiresCompleteScope(t *testing.T) {
	const observed = 1800000000
	now := time.Unix(observed+1, 0)
	domain := storage.Hash([]byte("discovery"))
	trust := generation.Trust{Domain: domain, Repository: storage.Hash([]byte("repo")), Epoch: 1}
	cfg := control.Config{Node: storage.Hash([]byte("reader")), Revision: 7, NotBefore: observed - 600, ExpiresUnix: observed + 600,
		Domains: []control.Domain{{Trust: trust}}}
	var rows []management.PeerDiscoveryObservation
	for i := range 3 {
		rule := control.Replication{Domain: domain, From: fmt.Sprintf("%064x", i+1), To: cfg.Node, Mode: "pull", Epoch: 1, PeerRevision: 1}
		cfg.Replication = append(cfg.Replication, rule)
		rows = append(rows, management.PeerDiscoveryObservation{RuleID: rule.ID(trust), Phase: "DISCOVERED", CheckedUnix: observed})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].RuleID < rows[j].RuleID })
	rows[0].Phase, rows[0].ErrorCode = "RETRY_WAIT", "RETRY_REQUIRED"
	rows[1].CheckedUnix = observed - 300
	rows[2].Phase, rows[2].ErrorCode = "BLOCKED", "POLICY_BLOCKED"
	s := management.Snapshot{ObservedUnix: observed, ConfigurationRevision: cfg.Revision, PeerDiscoveryState: "OBSERVED", PeerDiscovery: rows}
	oldest, unavailable := discoveryValues(cfg, domain, s, now)
	if oldest == nil || *oldest != observed-300 || unavailable == nil || *unavailable != 2 {
		t.Fatal("expected the oldest check across all routes and both unavailable phases")
	}
	unknown := func(label string, c control.Config, sample management.Snapshot) {
		t.Helper()
		if a, b := discoveryValues(c, domain, sample, now); a != nil || b != nil {
			t.Fatal("partial discovery scope presented as measured", label)
		}
	}
	for _, state := range []string{"", "UNAVAILABLE", "UNKNOWN"} {
		bad := s
		bad.PeerDiscoveryState = state
		unknown("unobserved", cfg, bad)
	}
	for _, subset := range [][]management.PeerDiscoveryObservation{nil, rows[:2], {rows[0], rows[0], rows[2]}, {rows[1], rows[0], rows[2]}} {
		bad := s
		bad.PeerDiscovery = subset
		unknown("missing, duplicate or unordered route", cfg, bad)
	}
	for _, row := range []management.PeerDiscoveryObservation{
		{Phase: "PENDING"}, {Phase: "DISCOVERED"}, {Phase: "DISCOVERED", CheckedUnix: observed + 1},
		{Phase: "DISCOVERED", CheckedUnix: observed, ErrorCode: "RETRY_REQUIRED"},
		{Phase: "BLOCKED", CheckedUnix: observed, ErrorCode: "CANCELED"},
		{Phase: "RETRY_WAIT", CheckedUnix: observed, ErrorCode: "TARGET_AUTH"},
		{Phase: "DISCOVERED", CheckedUnix: observed, Generations: -1},
	} {
		bad := s
		bad.PeerDiscovery = slices.Clone(rows)
		row.RuleID = rows[1].RuleID
		bad.PeerDiscovery[1] = row
		unknown("invalid evidence or pending scan", cfg, bad)
	}
	bad := cfg
	bad.Revision++
	unknown("superseded policy", bad, s)
	bad = cfg
	bad.Domains = []control.Domain{{Trust: trust, OfflineUntilUnix: now.Unix()}}
	unknown("expired domain", bad, s)
	bad = cfg
	bad.Replication = slices.Clone(cfg.Replication)
	bad.Replication[2].From = storage.Hash([]byte("replacement"))
	unknown("other rule with the same route count", bad, s)
	bad.Replication[2].To = storage.Hash([]byte("other executor"))
	unknown("another executor", bad, s)
}

func TestWorkerTelemetryDiscoveryEmptyQueueRecoversWithoutRepoll(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	_, pull := f.rules()
	id := pull.ID(f.domain.Trust)
	probe := newBridgeResumeProbe(pull, id)
	var calls atomic.Int32
	f.endpoint(t, func(next http.Handler) http.Handler {
		h := probe.wrap(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			h.ServeHTTP(w, r)
		})
	})
	f.replicationConfig(t, 1, 1, pull)
	f.replicationConfig(t, 2, 1, pull)
	bridge, follower := f.nodes[1], f.nodes[2]
	start(t, bridge)
	enrollment := workerEnrollment(t, f, 2)
	for _, phase := range []string{"RETRY_WAIT", "DISCOVERED"} {
		want := int64(1)
		if phase == "DISCOVERED" {
			close(probe.open)
			want = 0
		}
		stop := start(t, follower)
		waitFor(t, time.Minute, func() bool {
			status, err := follower.DiscoveryStatus(ctx)
			must(t, err)
			return status.Routes[id].Phase == phase
		})
		// Freeze the actual scan journal. Any further HTTP request during the
		// sample could only have come from the reporting path.
		stop()
		before := calls.Load()
		s, err := follower.ManagementSnapshot(ctx, enrollment, pull.Domain)
		must(t, err)
		if len(s.Jobs) != 0 || len(s.Generations) != 0 || len(s.PeerDiscovery) != 1 ||
			s.PeerDiscovery[0].RuleID != id || s.PeerDiscovery[0].Phase != phase || before == 0 {
			t.Fatal("expected an observed scan and no work", phase)
		}
		p := telemetryProfile(f, storage.Hash([]byte(phase)), "https://127.0.0.1:1")
		p.ObservePeerDiscovery = true
		q, err := follower.OpenTelemetry(ctx, p, enrollment, true)
		must(t, err)
		var frame []byte
		step, err := follower.TelemetryOnce(ctx, p, q, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
			if m.Signal == "metrics" {
				frame = m.Body
			}
			return telemetry.Outcome{State: "ACCEPTED"}
		}))
		must(t, err)
		must(t, q.Close())
		if step.Sample != "SAMPLED" || len(frame) == 0 || calls.Load() != before ||
			bytes.Contains(frame, []byte(id)) || bytes.Contains(frame, []byte(bridge.node)) || bytes.Contains(frame, []byte("RETRY_REQUIRED")) {
			t.Fatal("missing or unscoped telemetry, or an extra inventory request", phase)
		}
		checkDiscoveryFrame(t, frame, s.PeerDiscovery[0].CheckedUnix, want)
	}
}

func checkDiscoveryFrame(t *testing.T, raw []byte, checked, unavailable int64) {
	t.Helper()
	var frame struct {
		ResourceMetrics []struct {
			ScopeMetrics []struct {
				Metrics []struct {
					Name  string
					Gauge struct {
						DataPoints []struct {
							AsInt      string
							Attributes []struct{ Key string }
						}
					}
				}
			}
		}
	}
	must(t, json.Unmarshal(raw, &frame))
	if len(frame.ResourceMetrics) != 1 || len(frame.ResourceMetrics[0].ScopeMetrics) != 1 {
		t.Fatal("expected one scoped OTLP resource")
	}
	values := map[string]string{}
	for _, metric := range frame.ResourceMetrics[0].ScopeMetrics[0].Metrics {
		if !strings.HasPrefix(metric.Name, "outpost_peer_discovery_") {
			continue
		}
		points := metric.Gauge.DataPoints
		if len(points) != 1 || len(points[0].Attributes) != 2 || points[0].Attributes[0].Key != "outpost.node" ||
			points[0].Attributes[1].Key != "outpost.domain" || values[metric.Name] != "" {
			t.Fatal("discovery must have a single node/domain point")
		}
		values[metric.Name] = points[0].AsInt
	}
	for name, want := range map[string]int64{telemetry.PeerDiscoveryOldestCheck: checked, telemetry.PeerDiscoveryUnavailableRoutes: unavailable} {
		key := "outpost_" + name
		if checked == 0 {
			if values[key] != "" || values[key+"_known"] != "0" {
				t.Fatal("unknown route evidence reported as measured", key)
			}
		} else if values[key] != fmt.Sprint(want) || values[key+"_known"] != "1" {
			t.Fatal("wrong scan time or unavailable route count", key)
		}
	}
}

func TestWorkerTelemetryDiscoveryProfilePreservesPendingFrame(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	ctx := t.Context()
	w := f.nodes[0]
	must(t, w.admit(ctx, f.config(t, 0, nil)))
	p := telemetryProfile(f, f.nodes[1].node, "https://127.0.0.1:1")
	path := filepath.Join(f.base, "discovery-profile.json")
	for _, enabled := range []bool{false, true} {
		p.ObservePeerDiscovery = enabled
		raw, err := json.Marshal(p)
		must(t, err)
		must(t, os.WriteFile(path, raw, 0600))
		loaded, err := LoadTelemetryProfile(path)
		must(t, err)
		if loaded != p || bytes.Contains(raw, []byte("observePeerDiscovery")) != enabled {
			t.Fatal("sampling option changed the legacy profile or failed to round trip")
		}
	}
	grant := workerEnrollment(t, f, 0)
	q, err := w.OpenTelemetry(ctx, p, grant, true)
	must(t, err)
	var held []byte
	step, err := w.TelemetryOnce(ctx, p, q, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
		if m.Signal == "metrics" {
			held = m.Body
		}
		return telemetry.Outcome{State: "BLOCKED", Code: "PERMANENT_REJECTION"}
	}))
	must(t, err)
	if len(held) == 0 || step.Queue.Pending != 1 {
		t.Fatal("lost discovery observation")
	}
	checkDiscoveryFrame(t, held, 0, 0)
	must(t, q.Close())
	p.ObservePeerDiscovery = false
	q, err = w.OpenTelemetry(ctx, p, nil, false)
	must(t, err)
	defer q.Close()
	after, err := q.Status(ctx)
	must(t, err)
	if after != step.Queue {
		t.Fatal("sampling toggle changed a pending frame")
	}
	snapshot, err := w.ManagementSnapshot(ctx, grant, p.Domain)
	must(t, err)
	r, err := TelemetryRecord(snapshot, w.node)
	must(t, err)
	for _, m := range r.Metrics {
		if m.Name == telemetry.PeerDiscoveryOldestCheck || m.Name == telemetry.PeerDiscoveryUnavailableRoutes {
			t.Fatal("legacy projection enabled discovery")
		}
	}
}

func TestWorkerTelemetryDiscoveryFrameBounds(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	wide, one, routes := int64(math.MaxInt64), int64(1), int64(128)
	now := wide / 1_000_000_000
	lag := now / 2
	w := Worker{node: node}
	s := management.Snapshot{ObservedUnix: now, ConfigurationRevision: 1, ExternalState: "OBSERVED", InventoryState: "OBSERVED"}
	for i := range 128 {
		id := fmt.Sprintf("%064x", i+1)
		s.ExternalCopies = append(s.ExternalCopies, management.ExternalCopy{Target: id, Operation: id})
	}
	for _, tc := range []struct {
		discovery, publication, attempts bool
		external, metrics                int
	}{
		{false, false, false, 6, 68},
		{true, false, false, 5, 62},
		{true, true, false, 5, 64},
		{true, true, true, 2, 66},
	} {
		p := TelemetryProfile{ObservePeerDiscovery: tc.discovery, ObserveLocalPublication: tc.publication, ObservePeerAttempts: tc.attempts}
		r, err := telemetryRecord(s, node, true)
		must(t, err)
		appendRestoreFailureMetrics(&r, s)
		r.Metrics = append(r.Metrics, latestCompleteSnapshotMetric(s, node))
		if tc.publication {
			r.Metrics = append(r.Metrics, w.localPublicationMetrics(t.Context(), domain, s)...)
		}
		if tc.discovery {
			w.appendPeerDiscoveryMetrics(t.Context(), domain, s, &r)
		}
		if tc.attempts {
			r.Metrics = append(r.Metrics, telemetry.Metric{Name: "peer_attempt_routes_in_scope"}, telemetry.Metric{Name: "peer_attempt_routes_selected"})
			for i := range peerMetricPage {
				r.Metrics = append(r.Metrics, peerAttemptGauges(fmt.Sprintf("%064x", i+1000), "push", nil)...)
			}
		}
		size := p.externalMetricPage(tc.attempts)
		// Choose a full page regardless of the observation timestamp.
		count := len(s.ExternalCopies) / size * size
		page := s
		page.ExternalCopies = s.ExternalCopies[:count]
		w.addExternalHTTPPage(t.Context(), domain, 1, page, &r, size)
		if size != tc.external || len(r.Metrics) != tc.metrics || len(r.Metrics) > telemetry.MaxRecords {
			t.Fatal("unexpected telemetry page size", tc, size, len(r.Metrics))
		}
		// Fill every measurement, including usually small counters, with
		// its widest encodable value. Every one also needs a known marker.
		created := now - lag
		for i := range r.Metrics {
			m := &r.Metrics[i]
			switch m.Name {
			case "latest_complete_snapshot_timestamp_seconds":
				m.Value = &created
			case "latest_complete_replication_lag_seconds":
				m.Value = &lag
			case "latest_complete_publication_timestamp_seconds", "peer_push_attempt_observed_timestamp_seconds", telemetry.PeerDiscoveryOldestCheck:
				m.Value = &now
			case telemetry.PeerDiscoveryUnavailableRoutes:
				m.Value = &routes
			case "external_audit_result", "peer_push_attempt_complete", "peer_push_attempt_measurement_complete":
				m.Value = &one
			default:
				m.Value = &wide
			}
		}
		messages, err := telemetry.Encode(node, domain, r)
		must(t, err)
		if len(messages) != 2 || messages[0].Signal != "metrics" || len(messages[0].Body) > telemetry.MaxFrame ||
			bytes.Count(messages[0].Body, []byte(`"name":"outpost_`)) != 2*len(r.Metrics) {
			t.Fatal("partial or oversized OTLP page", tc)
		}
		t.Logf("%d measurements in %d bytes", len(r.Metrics), len(messages[0].Body))
	}
}
