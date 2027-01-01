package telemetry

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerDiscoveryMetricValidation(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	negative, zero, one := int64(-1), int64(0), int64(1)
	now, future, limit, over := int64(10), int64(11), int64(128), int64(129)
	stamp := Metric{Name: PeerDiscoveryOldestCheck, Value: &now}
	count := Metric{Name: PeerDiscoveryUnavailableRoutes, Value: &zero}
	unknownStamp := Metric{Name: PeerDiscoveryOldestCheck}
	unknownCount := Metric{Name: PeerDiscoveryUnavailableRoutes}
	check := func(want error, metrics ...Metric) {
		t.Helper()
		r := Record{ObservedUnix: now, Metrics: metrics}
		if err := r.Validate(); err != want {
			t.Fatalf("validation got %v, want %v", err, want)
		}
		messages, err := Encode(node, domain, r)
		if err != want || want == nil && len(messages) != 1 || want != nil && len(messages) != 0 {
			t.Fatalf("encoding returned %d messages and %v, want %v", len(messages), err, want)
		}
	}
	check(nil, stamp, count)
	check(nil, unknownCount, unknownStamp)
	check(nil, Metric{Name: PeerDiscoveryUnavailableRoutes, Value: &limit}, Metric{Name: PeerDiscoveryOldestCheck, Value: &one})
	check(nil, stamp, Metric{Name: publicationTimestamp}, count, Metric{Name: replicationLag})
	check(ErrInvalid, stamp, unknownCount)
	check(ErrInvalid, unknownStamp, count)
	for _, m := range []Metric{stamp, count, unknownStamp, unknownCount} {
		check(ErrInvalid, m)
		check(ErrInvalid, stamp, count, m)
		m.Target = node
		check(ErrInvalid, stamp, count, m)
	}
	for _, bad := range []*int64{&negative, &zero, &future} {
		check(ErrInvalid, Metric{Name: PeerDiscoveryOldestCheck, Value: bad}, count)
	}
	for _, bad := range []*int64{&negative, &over} {
		check(ErrInvalid, stamp, Metric{Name: PeerDiscoveryUnavailableRoutes, Value: bad})
	}
	for _, name := range []string{stamp.Name + "_known", count.Name + "_known", "peer_discovery_route", "peer_discovery_error_code"} {
		check(ErrInvalid, stamp, count, Metric{Name: name, Value: &one})
	}
}

// Compare the entire OTLP body, including every attribute and gauge. Queue
// replay also requires the original observation time and exact message digest.
func checkDiscoveryFrame(t *testing.T, r Record, gauges ...string) {
	t.Helper()
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	messages, err := Encode(node, domain, r)
	if err != nil || len(messages) != 1 || messages[0].Signal != "metrics" {
		t.Fatal("expected one metrics frame", err)
	}
	var points []string
	for _, gauge := range gauges {
		name, value, ok := strings.Cut(gauge, "=")
		if !ok {
			t.Fatal("invalid expected gauge", gauge)
		}
		points = append(points, fmt.Sprintf(`{"gauge":{"dataPoints":[{"asInt":"%s","attributes":[`+
			`{"key":"outpost.node","value":{"stringValue":"%s"}},{"key":"outpost.domain","value":{"stringValue":"%s"}}],`+
			`"timeUnixNano":"10000000000"}]},"name":"outpost_%s"}`, value, node, domain, name))
	}
	want := []byte(`{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"outpost"}}]},` +
		`"scopeMetrics":[{"metrics":[` + strings.Join(points, ",") + `],"scope":{"name":"outpost.telemetry","version":"outpost-telemetry-1"}}]}]}`)
	if !bytes.Equal(messages[0].Body, want) || messages[0].Digest != storage.Hash(want) {
		t.Fatal("unexpected OTLP fields, values, labels or digest")
	}
}

func TestPeerDiscoveryLegacyFrame(t *testing.T) {
	raw := []byte(`{"observedUnix":10,"metrics":[{"name":"jobs_queued","value":2}]}`)
	var r Record
	if err := storage.Decode(raw, &r, MaxFrame); err != nil {
		t.Fatal(err)
	}
	checkDiscoveryFrame(t, r, "jobs_queued=2", "jobs_queued_known=1")
}

func TestPeerDiscoveryOTLPUnknownAndZero(t *testing.T) {
	r := Record{ObservedUnix: 10, Metrics: []Metric{
		{Name: PeerDiscoveryOldestCheck},
		{Name: PeerDiscoveryUnavailableRoutes},
	}}
	checkDiscoveryFrame(t, r, "peer_discovery_oldest_check_timestamp_seconds_known=0", "peer_discovery_unavailable_routes_known=0")
	oldest, zero := int64(8), int64(0)
	r.Metrics[0].Value, r.Metrics[1].Value = &oldest, &zero
	checkDiscoveryFrame(t, r, "peer_discovery_oldest_check_timestamp_seconds=8", "peer_discovery_oldest_check_timestamp_seconds_known=1",
		"peer_discovery_unavailable_routes=0", "peer_discovery_unavailable_routes_known=1")
}

func TestPeerDiscoveryOTLPFrameBounds(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	wide := int64(math.MaxInt64)
	observed := wide / 1_000_000_000
	created := observed / 2
	r := Record{ObservedUnix: observed}
	add := func(name, target string, value int64) {
		r.Metrics = append(r.Metrics, Metric{Name: name, Target: target, Value: &value})
	}
	// Match the maximum widths of the worker's existing external page.
	for _, name := range []string{
		"report_observed_timestamp_seconds", "configuration_revision",
		"jobs_queued", "jobs_running", "jobs_retry_wait", "jobs_blocked",
		"space_physical_bytes", "space_free_bytes", "space_accounted_bytes", "space_reserved_bytes",
		"inventory_available", "complete_generations", "latest_generation_sequence", "damaged_local_generations",
		"restore_command_failures_retained", "restore_last_failure_timestamp_seconds",
		"external_http_targets_in_scope", "external_http_targets_selected",
	} {
		add(name, "", wide)
	}
	add("copy_verified_timestamp_seconds", node, wide)
	add(snapshotTimestamp, "", created)
	add(PeerDiscoveryOldestCheck, "", observed)
	add(PeerDiscoveryUnavailableRoutes, "", 128)
	external := func(i int) {
		target := fmt.Sprintf("%064x", i)
		for _, name := range []string{
			"external_http_attempt_requests", "external_http_attempt_request_body_bytes", "external_http_attempt_response_body_bytes",
			"external_http_attempt_replayed_body_bytes", "external_http_attempt_observed_timestamp_seconds",
			"external_audit_observed_timestamp_seconds", "external_audit_expires_timestamp_seconds",
		} {
			add(name, target, wide)
		}
		add("external_audit_result", target, 4)
	}
	for i := 1; i <= 5; i++ {
		external(i)
	}
	before := len(r.Metrics)
	add(publicationTimestamp, "", observed)
	add(replicationLag, "", observed-created)
	messages, err := Encode(node, domain, r)
	if err != nil || len(messages) != 1 || len(messages[0].Body) > MaxFrame ||
		bytes.Count(messages[0].Body, []byte(`"name":"outpost_`)) != 2*len(r.Metrics) {
		t.Fatal("discovery and publication did not fit a complete five-target frame", err)
	}
	r.Metrics = r.Metrics[:before]
	external(6)
	if err := r.Validate(); err != nil {
		t.Fatal("expected a valid record before OTLP encoding", err)
	}
	if messages, err := Encode(node, domain, r); err != ErrCapacity || len(messages) != 0 {
		t.Fatal("oversized discovery frame returned a partial message", err)
	}
}
