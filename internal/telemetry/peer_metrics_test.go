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

var peerFields = []string{
	"body_bytes", "retry_body_bytes", "requests", "retries", "accepted_bytes", "already_present_bytes",
	"objects", "elapsed_nanoseconds", "completed_bytes_per_second", "complete", "measurement_complete", "observed_timestamp_seconds",
}

func TestPeerAttemptMetricValidation(t *testing.T) {
	route := storage.Hash([]byte("route"))
	other := storage.Hash([]byte("other"))
	zero, one, two, negative := int64(0), int64(1), int64(2), int64(-1)
	check := func(want error, metrics ...Metric) {
		t.Helper()
		if err := (Record{ObservedUnix: one, Metrics: metrics}).Validate(); err != want {
			t.Fatalf("metrics %v: got %v, want %v", metrics, err, want)
		}
	}
	for _, name := range []string{"peer_attempt_routes_in_scope", "peer_attempt_routes_selected"} {
		check(nil, Metric{Name: name, Value: &zero})
		check(nil, Metric{Name: name, Value: &two})
		check(ErrInvalid, Metric{Name: name, Value: &negative})
		check(ErrInvalid, Metric{Name: name, Target: route})
	}
	for _, prefix := range []string{"peer_push_attempt_", "peer_pull_attempt_"} {
		for _, field := range peerFields {
			name := prefix + field
			m := Metric{Name: name, Target: route, Value: &one}
			check(nil, m, Metric{Name: name, Target: other})
			check(ErrInvalid, m, m)
			check(ErrInvalid, Metric{Name: name})
			check(ErrInvalid, Metric{Name: name, Target: "peer.example"})
			check(ErrInvalid, Metric{Name: name, Target: route, Value: &negative})
			switch field {
			case "elapsed_nanoseconds", "observed_timestamp_seconds":
				check(ErrInvalid, Metric{Name: name, Target: route, Value: &zero})
			default:
				check(nil, Metric{Name: name, Target: route, Value: &zero})
			}
			switch field {
			case "complete", "measurement_complete", "observed_timestamp_seconds":
				check(ErrInvalid, Metric{Name: name, Target: route, Value: &two})
			default:
				check(nil, Metric{Name: name, Target: route, Value: &two})
			}
		}
		check(ErrInvalid, Metric{Name: prefix + "objects_known", Target: route})
		check(ErrInvalid, Metric{Name: prefix + "route", Target: route})
	}
	check(ErrInvalid, Metric{Name: "peer_send_attempt_body_bytes", Target: route})
	check(ErrInvalid, Metric{Name: "peer_attempt_routes_other"})
}

func TestPeerAttemptOTLPUnknownAndZero(t *testing.T) {
	node, domain, route := storage.Hash([]byte("node")), storage.Hash([]byte("domain")), storage.Hash([]byte("route"))
	zero := int64(0)
	messages, err := Encode(node, domain, Record{ObservedUnix: 10, Metrics: []Metric{
		{Name: "peer_push_attempt_complete", Target: route},
		{Name: "peer_pull_attempt_complete", Target: route, Value: &zero},
	}})
	if err != nil || len(messages) != 1 || messages[0].Signal != "metrics" {
		t.Fatal("expected one peer metrics request", err)
	}

	var req struct {
		ResourceMetrics []struct {
			ScopeMetrics []struct {
				Metrics []struct {
					Name  string
					Gauge struct {
						DataPoints []struct {
							Attributes   []attribute
							TimeUnixNano string
							AsInt        string
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(messages[0].Body, &req); err != nil || len(req.ResourceMetrics) != 1 || len(req.ResourceMetrics[0].ScopeMetrics) != 1 {
		t.Fatal("invalid metric envelope", err)
	}
	want := map[string]string{
		"outpost_peer_push_attempt_complete_known": "0",
		"outpost_peer_pull_attempt_complete":       "0",
		"outpost_peer_pull_attempt_complete_known": "1",
	}
	labels := []attribute{attr("outpost.node", node), attr("outpost.domain", domain), attr("outpost.target", route)}
	for _, m := range req.ResourceMetrics[0].ScopeMetrics[0].Metrics {
		v, ok := want[m.Name]
		if !ok || len(m.Gauge.DataPoints) != 1 {
			t.Fatal("unexpected gauge", m.Name)
		}
		p := m.Gauge.DataPoints[0]
		if p.AsInt != v || p.TimeUnixNano != "10000000000" || !reflect.DeepEqual(p.Attributes, labels) {
			t.Fatal("wrong value, timestamp or route", m.Name, p)
		}
		delete(want, m.Name)
	}
	if len(want) != 0 {
		t.Fatal("missing peer gauges", want)
	}
}

func TestPeerAttemptOTLPFrameBounds(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	limit := int64(math.MaxInt64)
	observed := limit / 1_000_000_000
	one := int64(1)
	page := func(external, routes int) Record {
		r := Record{ObservedUnix: observed}
		add := func(name, target string, value *int64) {
			r.Metrics = append(r.Metrics, Metric{Name: name, Target: target, Value: value})
		}
		// Maximum encoded widths, with no unknown values to reduce the frame.
		for _, name := range []string{
			"report_observed_timestamp_seconds", "configuration_revision",
			"jobs_queued", "jobs_running", "jobs_retry_wait", "jobs_blocked",
			"space_physical_bytes", "space_free_bytes", "space_accounted_bytes", "space_reserved_bytes",
			"inventory_available", "complete_generations", "latest_generation_sequence", "damaged_local_generations",
			"restore_command_failures_retained", "restore_last_failure_timestamp_seconds",
			"external_http_targets_in_scope", "external_http_targets_selected",
			"peer_attempt_routes_in_scope", "peer_attempt_routes_selected",
		} {
			add(name, "", &limit)
		}
		add("latest_complete_snapshot_timestamp_seconds", "", &observed)
		add("copy_verified_timestamp_seconds", node, &observed)
		for i := range external {
			target := fmt.Sprintf("%064x", i+1)
			for _, name := range []string{
				"external_http_attempt_requests", "external_http_attempt_request_body_bytes", "external_http_attempt_response_body_bytes",
				"external_http_attempt_replayed_body_bytes", "external_http_attempt_observed_timestamp_seconds",
				"external_audit_observed_timestamp_seconds", "external_audit_expires_timestamp_seconds",
			} {
				add(name, target, &limit)
			}
			add("external_audit_result", target, &one)
		}
		for i := range routes {
			route := fmt.Sprintf("%064x", external+i+1)
			for _, field := range peerFields {
				value := &limit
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
	r := page(2, 2)
	messages, err := Encode(node, domain, r)
	if err != nil || len(r.Metrics) != 62 || len(messages) != 1 || len(messages[0].Body) > MaxFrame ||
		bytes.Count(messages[0].Body, []byte(`"name":"outpost_`)) != 2*len(r.Metrics) {
		t.Fatal("bounded combined page failed", err)
	}
	large := page(6, 3)
	if err := large.Validate(); err != nil {
		t.Fatal("oversized OTLP fixture must fit the record limit", err)
	}
	if messages, err := Encode(node, domain, large); err != ErrCapacity || len(messages) != 0 {
		t.Fatal("oversized metric page must fail without a partial request", err)
	}
}
