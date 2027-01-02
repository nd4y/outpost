package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
	"github.com/nd4y/outpost/internal/upload"
)

func TestWorkerTelemetryLatestCompleteSnapshotAge(t *testing.T) {
	const observed = 1800000000
	const name = "latest_complete_snapshot_timestamp_seconds"
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	latest := management.Generation{Generation: storage.Hash([]byte("second")), Target: node, Sequence: 2,
		Status: "COMPLETE", CreatedUnix: observed - 86400, Verification: "CIPHERTEXT", VerifiedUnix: observed}
	older := management.Generation{Generation: storage.Hash([]byte("first")), Target: node, Sequence: 1,
		Status: "COMPLETE", CreatedUnix: observed - 60, Verification: "NONE"}
	pending := management.Generation{Generation: storage.Hash([]byte("third")), Target: node, Sequence: 3,
		Status: "INCOMPLETE", CreatedUnix: observed - 3}
	broken := management.Generation{Generation: storage.Hash([]byte("fourth")), Target: node, Sequence: 4,
		Status: "CORRUPT", MetadataState: "UNAVAILABLE"}
	s := management.Snapshot{ObservedUnix: observed, InventoryState: "OBSERVED",
		Generations: []management.Generation{latest, broken, older, pending}}
	record, err := TelemetryRecord(s, node)
	must(t, err)
	verified := false
	for _, m := range record.Metrics {
		if m.Name == name {
			t.Fatal("snapshot metric enabled by default")
		}
		if m.Name == "copy_verified_timestamp_seconds" && m.Value != nil && *m.Value == observed {
			verified = true
		}
	}
	if !verified {
		t.Fatal("missing fresh scrub of an old snapshot")
	}
	check := func(label string, snapshot management.Snapshot, want int64) {
		t.Helper()
		m := latestCompleteSnapshotMetric(snapshot, node)
		if m.Name != name || m.Target != "" || (m.Value == nil) != (want == 0) || m.Value != nil && *m.Value != want {
			t.Fatal(label, "wrong local snapshot observation", m)
		}
		messages, err := telemetry.Encode(node, domain, telemetry.Record{ObservedUnix: snapshot.ObservedUnix, Metrics: []telemetry.Metric{m}})
		must(t, err)
		if len(messages) != 1 || messages[0].Signal != "metrics" {
			t.Fatal(label, "missing metrics frame")
		}
		body := messages[0].Body
		if bytes.Contains(body, []byte("outpost.target")) || !bytes.Contains(body, []byte(`"name":"outpost_`+name+`_known"`)) ||
			bytes.Contains(body, []byte(`"name":"outpost_`+name+`"`)) != (want != 0) {
			t.Fatal(label, "incorrect gauge scope or presence")
		}
		if want == 0 {
			if bytes.Count(body, []byte(`"asInt":`)) != 1 || !bytes.Contains(body, []byte(`"asInt":"0"`)) {
				t.Fatal(label, "unknown snapshot exported as a measurement")
			}
		} else if !bytes.Contains(body, []byte(fmt.Sprintf(`"asInt":"%d"`, want))) || !bytes.Contains(body, []byte(`"asInt":"1"`)) {
			t.Fatal(label, "wrong snapshot time or known flag")
		}
	}
	check("highest complete sequence", s, latest.CreatedUnix)
	s.ObservedUnix++
	check("resampled", s, latest.CreatedUnix)
	pending.Status, pending.CreatedUnix = "COMPLETE", s.ObservedUnix
	s.Generations = []management.Generation{latest, pending}
	check("newly complete", s, pending.CreatedUnix)
	for _, state := range []string{"", "UNKNOWN", "UNAVAILABLE", "STALE"} {
		other := s
		other.InventoryState = state
		check(state, other, 0)
	}
	s.Generations = nil
	check("missing inventory", s, 0)
	s.Generations = []management.Generation{}
	check("empty inventory", s, 0)
	s.Generations = []management.Generation{broken}
	check("no complete copies", s, 0)
	for _, tc := range []struct {
		label  string
		change func(*management.Generation)
	}{
		{"foreign target", func(g *management.Generation) { g.Target = domain }},
		{"absent id", func(g *management.Generation) { g.Generation = "" }},
		{"missing sequence", func(g *management.Generation) { g.Sequence = 0 }},
		{"duplicate sequence", func(g *management.Generation) { g.Sequence = older.Sequence }},
		{"duplicate id", func(g *management.Generation) { g.Generation = older.Generation }},
		{"missing metadata", func(g *management.Generation) { g.MetadataState = "UNAVAILABLE" }},
		{"unknown state", func(g *management.Generation) { g.Status = "UNAVAILABLE" }},
		{"missing timestamp", func(g *management.Generation) { g.CreatedUnix = 0 }},
		{"negative timestamp", func(g *management.Generation) { g.CreatedUnix = -1 }},
		{"future timestamp", func(g *management.Generation) { g.CreatedUnix = s.ObservedUnix + 1 }},
	} {
		candidate := latest
		tc.change(&candidate)
		s.Generations = []management.Generation{older, candidate}
		check(tc.label, s, 0)
	}
	zero, future := int64(0), int64(observed+1)
	for _, bad := range []telemetry.Metric{{Name: name, Target: node}, {Name: name, Value: &zero}, {Name: name, Value: &future}} {
		badRecord := telemetry.Record{ObservedUnix: observed, Metrics: []telemetry.Metric{bad}}
		if !errors.Is(badRecord.Validate(), telemetry.ErrInvalid) {
			t.Fatal("invalid snapshot gauge admitted", bad)
		}
	}
}

func TestWorkerTelemetrySnapshotProfilePreservesQueueOnReopen(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	ctx := context.Background()
	w := f.nodes[0]
	must(t, w.admit(ctx, f.config(t, 0, nil)))
	p := telemetryProfile(f, f.nodes[1].node, "https://127.0.0.1:1")
	legacy, err := json.Marshal(p)
	must(t, err)
	if bytes.Contains(legacy, []byte("observeLatestCompleteSnapshot")) {
		t.Fatal("existing profile changed")
	}
	enrollment := workerEnrollment(t, f, 0)
	s, err := w.ManagementSnapshot(ctx, enrollment, p.Domain)
	must(t, err)
	if len(s.Generations) != 1 || s.Generations[0].Status != "COMPLETE" || s.Generations[0].CreatedUnix <= 0 {
		t.Fatal("missing complete fixture")
	}
	q, err := w.OpenTelemetry(ctx, p, enrollment, true)
	must(t, err)
	must(t, q.Enqueue(ctx, 1, telemetry.Record{ObservedUnix: s.ObservedUnix, Metrics: []telemetry.Metric{
		{Name: "report_observed_timestamp_seconds", Value: &s.ObservedUnix},
	}}))
	held, err := q.Status(ctx)
	must(t, err)
	must(t, q.Close())

	p.ObserveLatestCompleteSnapshot = true
	raw, err := json.Marshal(p)
	must(t, err)
	profile := filepath.Join(f.base, "snapshot-profile.json")
	must(t, os.WriteFile(profile, raw, 0600))
	loaded, err := LoadTelemetryProfile(profile)
	must(t, err)
	if loaded != p || !bytes.Contains(raw, []byte(`"observeLatestCompleteSnapshot":true`)) {
		t.Fatal("snapshot profile did not round trip")
	}
	q, err = w.OpenTelemetry(ctx, loaded, nil, false)
	must(t, err)
	reopened, err := q.Status(ctx)
	must(t, err)
	if reopened != held {
		t.Fatal("existing pending frame changed on opt-in")
	}
	step, err := w.TelemetryOnce(ctx, loaded, q, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
		if m.Digest != held.Digest || bytes.Contains(m.Body, []byte("latest_complete_snapshot")) {
			t.Fatal("old observation changed or was bypassed")
		}
		return telemetry.Outcome{State: "ACCEPTED"}
	}))
	must(t, err)
	must(t, q.Close())
	if step.Sample != "SAMPLED" || step.Queue.Pending != 1 || step.Queue.Accepted != 1 {
		t.Fatal("new observation not retained behind the existing frame", step)
	}
	p.ObserveLatestCompleteSnapshot = false
	q, err = w.OpenTelemetry(ctx, p, nil, false)
	must(t, err)
	defer q.Close()
	sent := 0
	for range 2 {
		_, err = q.Deliver(ctx, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
			if m.Signal == "metrics" {
				sent++
				if m.Digest != step.Queue.Digest || !bytes.Contains(m.Body, []byte(`"name":"outpost_latest_complete_snapshot_timestamp_seconds"`)) ||
					!bytes.Contains(m.Body, []byte(fmt.Sprintf(`"asInt":"%d"`, s.Generations[0].CreatedUnix))) {
					t.Fatal("held snapshot changed after disabling sampling")
				}
			}
			return telemetry.Outcome{State: "ACCEPTED"}
		}))
		must(t, err)
	}
	end, err := q.Status(ctx)
	must(t, err)
	if sent != 1 || end.Pending != 0 || end.Accepted != 3 {
		t.Fatal("incomplete queue drain", end)
	}
}

func TestWorkerTelemetrySnapshotFitsFullExternalPage(t *testing.T) {
	node, domain := storage.Hash([]byte("node")), storage.Hash([]byte("domain"))
	const observed = 1800000000
	maxValue := int64(math.MaxInt64)
	s := management.Snapshot{ObservedUnix: observed, ConfigurationRevision: management.MaxSafeInteger,
		InventoryState: "OBSERVED", Space: management.Space{State: "OBSERVED", PhysicalBytes: &maxValue,
			FreeBytes: &maxValue, AccountedBytes: &maxValue, ReservedBytes: &maxValue},
		Generations: []management.Generation{{Generation: storage.Hash([]byte("complete")), Sequence: management.MaxSafeInteger,
			Target: node, Status: "COMPLETE", CreatedUnix: observed - 1, Verification: "CIPHERTEXT", VerifiedUnix: observed}},
		RestoreCommandsObserved: true, Commands: []management.CommandObservation{{Kind: "restore", Phase: "FAILED", FinishedUnix: observed}}}
	r, err := telemetryRecord(s, node, true)
	must(t, err)
	appendRestoreFailureMetrics(&r, s)
	inScope, selected := int64(128), int64(maxExternalHTTPMetricTargets)
	r.Metrics = append(r.Metrics, latestCompleteSnapshotMetric(s, node),
		telemetry.Metric{Name: "external_http_targets_in_scope", Value: &inScope},
		telemetry.Metric{Name: "external_http_targets_selected", Value: &selected})
	for i := range maxExternalHTTPMetricTargets {
		target := fmt.Sprintf("%064x", i+1)
		addExternalHTTPAttemptMetrics(&r, target, upload.HTTPAttempt{FinishedMillis: observed * 1000, Counts: &storage.HTTPBodyCounts{
			Requests: maxValue, RequestBytes: maxValue, ResponseBytes: maxValue, RepeatedRequestBytes: maxValue}})
		addExternalAuditMetrics(&r, target, &management.ExternalAuditObservation{State: "MISSING", ObservedUnix: observed - 2,
			FinishedUnix: observed - 1, ExpiresUnix: observed + 1})
	}
	for _, m := range r.Metrics {
		if m.Value == nil {
			t.Fatal("frame size fixture missed measurement", m.Name)
		}
	}
	messages, err := telemetry.Encode(node, domain, r)
	must(t, err)
	if len(messages) != 2 || messages[0].Signal != "metrics" || len(messages[0].Body) >= telemetry.MaxFrame ||
		bytes.Count(messages[0].Body, []byte(`"name":"outpost_`)) != 2*len(r.Metrics) {
		t.Fatal("full page lost measurements or exceeded the metrics frame limit")
	}
}
