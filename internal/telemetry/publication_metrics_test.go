package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

func TestPublicationMetricValidation(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	negative, zero, one, nine, ten, future := int64(-1), int64(0), int64(1), int64(9), int64(10), int64(11)
	check := func(want error, metrics ...Metric) {
		t.Helper()
		r := Record{ObservedUnix: ten, Metrics: metrics}
		if err := r.Validate(); err != want {
			t.Fatalf("validation returned %v, want %v", err, want)
		}
		messages, err := Encode(node, domain, r)
		if err != want || (want == nil && len(messages) != 1) || (want != nil && len(messages) != 0) {
			t.Fatalf("unexpected encoding outcome: %d messages, %v", len(messages), err)
		}
	}
	snapshot := Metric{Name: snapshotTimestamp, Value: &one}
	published := Metric{Name: publicationTimestamp, Value: &ten}
	lag := Metric{Name: replicationLag, Value: &nine}
	unknownTime, unknownLag := Metric{Name: publicationTimestamp}, Metric{Name: replicationLag}
	check(nil, snapshot) // retained legacy observation
	check(nil, Metric{Name: snapshotTimestamp})
	check(nil, unknownTime, unknownLag)
	check(nil, snapshot, unknownTime, unknownLag)
	check(nil, lag, snapshot, published)
	check(nil, published, lag)
	check(nil, Metric{Name: publicationTimestamp, Value: &one}, Metric{Name: replicationLag, Value: &zero})
	for _, single := range []Metric{published, lag, unknownTime, unknownLag} {
		check(ErrInvalid, single)
	}
	check(ErrInvalid, published, unknownLag)
	check(ErrInvalid, unknownTime, lag)
	check(ErrInvalid, published, lag, published)
	check(ErrInvalid, lag, published, unknownLag)
	check(ErrInvalid, published, lag, Metric{Name: snapshotTimestamp})
	check(ErrInvalid, published, lag, Metric{Name: snapshotTimestamp, Value: &nine})
	check(ErrInvalid, published, Metric{Name: replicationLag, Target: node, Value: &nine})
	check(ErrInvalid, unknownLag, Metric{Name: publicationTimestamp, Target: node})
	check(ErrInvalid, Metric{Name: publicationTimestamp + "_known", Value: &one})
	for _, bad := range []*int64{&negative, &zero, &nine, &future} {
		check(ErrInvalid, Metric{Name: publicationTimestamp, Value: bad}, lag)
	}
	for _, bad := range []*int64{&negative, &ten, &future} {
		check(ErrInvalid, published, Metric{Name: replicationLag, Value: bad})
	}
}

func TestPublicationMetricEncoding(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	zero, ten := int64(0), int64(10)
	for _, known := range []bool{false, true} {
		r := Record{ObservedUnix: 10, Metrics: []Metric{
			{Name: "latest_complete_publication_timestamp_seconds"},
			{Name: "latest_complete_replication_lag_seconds"},
		}}
		stamp := "outpost_latest_complete_publication_timestamp_seconds"
		lag := "outpost_latest_complete_replication_lag_seconds"
		want := map[string]string{stamp + "_known": "0", lag + "_known": "0"}
		if known {
			r.Metrics[0].Value, r.Metrics[1].Value = &ten, &zero
			want = map[string]string{stamp: "10", stamp + "_known": "1", lag: "0", lag + "_known": "1"}
		}
		raw, err := json.Marshal(r)
		var restored Record
		if err != nil || storage.Decode(raw, &restored, MaxFrame) != nil || !reflect.DeepEqual(r, restored) {
			t.Fatal("publication record changed during round trip")
		}
		messages, err := Encode(node, domain, restored)
		if err != nil || len(messages) != 1 || messages[0].Signal != "metrics" || messages[0].Digest != storage.Hash(messages[0].Body) {
			t.Fatal("invalid publication message", err)
		}
		var payload struct {
			ResourceMetrics []struct {
				ScopeMetrics []struct {
					Metrics []struct {
						Name  string
						Gauge struct {
							DataPoints []struct {
								Attributes          []attribute
								AsInt, TimeUnixNano string
							}
						}
					}
				}
			}
		}
		if err := json.Unmarshal(messages[0].Body, &payload); err != nil || len(payload.ResourceMetrics) != 1 || len(payload.ResourceMetrics[0].ScopeMetrics) != 1 {
			t.Fatal("invalid publication envelope")
		}
		labels := []attribute{attr("outpost.node", node), attr("outpost.domain", domain)}
		for _, m := range payload.ResourceMetrics[0].ScopeMetrics[0].Metrics {
			value, ok := want[m.Name]
			if !ok || len(m.Gauge.DataPoints) != 1 {
				t.Fatal("unexpected gauge", m.Name)
			}
			point := m.Gauge.DataPoints[0]
			if point.AsInt != value || point.TimeUnixNano != "10000000000" || !reflect.DeepEqual(point.Attributes, labels) {
				t.Fatal("incorrect value, observation time or labels", m.Name)
			}
			delete(want, m.Name)
		}
		if len(want) != 0 {
			t.Fatal("missing publication gauges", want)
		}
	}
}

func TestPublicationMetricFrameBounds(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	wide, one := int64(math.MaxInt64), int64(1)
	observed := wide / 1_000_000_000
	lag := observed / 2
	created := observed - lag
	// Use the widest accepted value even for counters usually much smaller.
	// Every measurement is known so the wire body contains both gauges.
	page := func(external, routes int, publication bool) Record {
		r := Record{ObservedUnix: observed}
		add := func(name, target string, value *int64) {
			r.Metrics = append(r.Metrics, Metric{Name: name, Target: target, Value: value})
		}
		for _, name := range []string{
			"report_observed_timestamp_seconds", "configuration_revision",
			"jobs_queued", "jobs_running", "jobs_retry_wait", "jobs_blocked",
			"space_physical_bytes", "space_free_bytes", "space_accounted_bytes", "space_reserved_bytes",
			"inventory_available", "complete_generations", "latest_generation_sequence", "damaged_local_generations",
			"restore_command_failures_retained", "restore_last_failure_timestamp_seconds",
			"external_http_targets_in_scope", "external_http_targets_selected",
		} {
			add(name, "", &wide)
		}
		add("copy_verified_timestamp_seconds", node, &wide)
		add(snapshotTimestamp, "", &created)
		if publication {
			add(publicationTimestamp, "", &observed)
			add(replicationLag, "", &lag)
		}
		for i := range external {
			target := fmt.Sprintf("%064x", i+1)
			for _, name := range []string{
				"external_http_attempt_requests", "external_http_attempt_request_body_bytes", "external_http_attempt_response_body_bytes",
				"external_http_attempt_replayed_body_bytes", "external_http_attempt_observed_timestamp_seconds",
				"external_audit_observed_timestamp_seconds", "external_audit_expires_timestamp_seconds",
			} {
				add(name, target, &wide)
			}
			add("external_audit_result", target, &one)
		}
		if routes > 0 {
			add("peer_attempt_routes_in_scope", "", &wide)
			add("peer_attempt_routes_selected", "", &wide)
		}
		for i := range routes {
			route := fmt.Sprintf("%064x", external+i+1)
			for _, field := range peerFields {
				value := &wide
				switch field {
				case "complete", "measurement_complete":
					value = &one
				case "observed_timestamp_seconds":
					value = &observed
				}
				add("peer_push_attempt_"+field, route, value)
			}
		}
		return r
	}
	for _, r := range []Record{page(6, 0, false), page(5, 0, true), page(2, 2, true)} {
		messages, err := Encode(node, domain, r)
		if err != nil || len(messages) != 1 || len(messages[0].Body) > MaxFrame ||
			bytes.Count(messages[0].Body, []byte(`"name":"outpost_`)) != 2*len(r.Metrics) {
			t.Fatal("worker page did not fit one complete metrics frame", len(r.Metrics), err)
		}
		t.Logf("%d measurements in %d bytes", len(r.Metrics), len(messages[0].Body))
	}
	large := page(6, 0, true)
	if err := large.Validate(); err != nil {
		t.Fatal("expected a valid record before OTLP encoding", err)
	}
	if messages, err := Encode(node, domain, large); err != ErrCapacity || len(messages) != 0 {
		t.Fatal("oversized publication frame returned a partial request", err)
	}
}
