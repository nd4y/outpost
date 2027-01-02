package worker

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/telemetry"
)

func TestPeerAttemptOTLPAfterPushPullAndRevocation(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 60000
	f.endpoint(t, nil)
	sender, relay, receiver := f.nodes[0], f.nodes[1], f.nodes[2]
	sender.observePeerAttempts = true
	receiver.observePeerAttempts = true
	push, pull := f.jobs()
	senderConfig := f.config(t, 0, []control.Job{push})
	f.config(t, 1, []control.Job{push, pull})
	receiverConfig := f.config(t, 2, []control.Job{pull})
	stopRelay := start(t, relay)
	defer stopRelay()

	transfer := func(w *Worker, job control.Job) peerAttempt {
		t.Helper()
		stop := start(t, w)
		defer stop()
		waitFor(t, 75*time.Second, func() bool { return complete(w, job.Operation) })
		// The receipt writer runs independently of the completed job.
		route := attemptRoute(f.domain.Trust, job)
		pub := w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
		var a peerAttempt
		wait(t, func() bool {
			s, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
			if err != nil {
				return false
			}
			defer s.Close()
			a, err = readPeerAttempt(s, route, pub)
			return err == nil && a.Complete && a.Operation == job.Operation
		})
		if a.Direction != job.Kind || a.Incomplete || a.BodyBytes <= 0 || a.Objects <= 0 || a.AcceptedBytes <= 0 || a.ElapsedNanos <= 0 {
			t.Fatal("expected a complete signed measurement", a)
		}
		return a
	}
	sent := transfer(sender, push)
	received := transfer(receiver, pull)
	if sent.Route == received.Route {
		t.Fatal("different peer routes shared an observation")
	}
	ctx := t.Context()
	check := func(index int, cfg control.Config, a peerAttempt) {
		t.Helper()
		original := f.nodes[index]
		reader, err := Open(Options{
			Directory: original.dir, Node: original.node, Owner: f.owner.Public().(ed25519.PublicKey),
			Certificate: original.cert, Roots: f.ca.pool, ObservePeerAttempts: true,
		})
		must(t, err)
		defer reader.Close()
		domain := f.domain.Trust.Domain
		enrollment := workerEnrollment(t, f, index)
		snapshot, err := reader.ManagementSnapshot(ctx, enrollment, domain)
		must(t, err)
		if snapshot.ConfigurationRevision != a.Revision || len(snapshot.Jobs) != 1 ||
			snapshot.Jobs[0].Operation != a.Operation || snapshot.Jobs[0].Phase != "COMPLETE" {
			t.Fatal("missing terminal peer job after reopen", snapshot.Jobs)
		}
		prefix := "peer_" + a.Direction + "_attempt_"
		metrics := func() map[string]*int64 {
			t.Helper()
			r := telemetry.Record{ObservedUnix: snapshot.ObservedUnix}
			if !reader.addPeerAttemptMetrics(ctx, domain, 1, snapshot, &r) {
				t.Fatal("authorized route disappeared")
			}
			messages, err := telemetry.Encode(reader.node, domain, r)
			must(t, err)
			if len(messages) != 1 || messages[0].Signal != "metrics" || !bytes.Contains(messages[0].Body, []byte(a.Route)) ||
				bytes.Contains(messages[0].Body, []byte(a.Operation)) || bytes.Contains(messages[0].Body, []byte(f.generation)) {
				t.Fatal("unexpected peer metric labels")
			}
			values := make(map[string]*int64)
			for _, m := range r.Metrics {
				if m.Name == "peer_attempt_routes_in_scope" || m.Name == "peer_attempt_routes_selected" {
					if m.Target != "" || m.Value == nil || *m.Value != 1 {
						t.Fatal("wrong peer route count", m.Name)
					}
					continue
				}
				if m.Target != a.Route || !strings.HasPrefix(m.Name, prefix) {
					t.Fatal("metric escaped its route or direction", m.Name)
				}
				values[strings.TrimPrefix(m.Name, prefix)] = m.Value
			}
			if len(values) != 12 || len(r.Metrics) != 14 {
				t.Fatal("missing peer metrics")
			}
			return values
		}
		actual := metrics()
		for field, want := range map[string]int64{
			"body_bytes": a.BodyBytes, "retry_body_bytes": a.RetryBodyBytes, "requests": a.Requests,
			"retries": a.Retries, "objects": a.Objects, "accepted_bytes": a.AcceptedBytes,
			"elapsed_nanoseconds": a.ElapsedNanos, "observed_timestamp_seconds": a.FinishedMillis / 1000,
			"complete": 1, "measurement_complete": 1,
		} {
			if v := actual[field]; v == nil || *v != want {
				t.Fatal("peer metric differs from signed receipt", a.Direction, field)
			}
		}
		if got, want := actual["already_present_bytes"], a.AlreadyPresentBytes; (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Fatal("peer presence differs from signed receipt")
		}
		// The fixture is a single 256 KiB source. Calculate the expected
		// integer rate independently of the exporter's wide multiplication.
		wantRate := a.AcceptedBytes * int64(time.Second) / a.ElapsedNanos
		if speed := actual["completed_bytes_per_second"]; speed == nil || *speed <= 0 || *speed != wantRate {
			t.Fatal("wrong peer throughput", a.Direction, wantRate)
		}

		// Invalidate only the observation signature, leaving the job and
		// valid route in place. No numeric sample can be reconstructed from them.
		store, err := statefile.OpenAt(reader.root, peerBodiesDirectory, maxPeerBodyObservation, false)
		must(t, err)
		defer store.Close()
		name := a.Route + ".attempt.json"
		raw, err := store.Read(name)
		must(t, err)
		var saved signedPeerAttempt
		must(t, json.Unmarshal(raw, &saved))
		if len(saved.Signature) != ed25519.SignatureSize {
			t.Fatal("missing signed observation")
		}
		saved.Signature[0] ^= 1
		broken, err := json.Marshal(saved)
		must(t, err)
		must(t, store.Write(name, broken))
		for field, v := range metrics() {
			if v != nil {
				t.Fatal("unverified peer measurement was reported", field)
			}
		}
		must(t, store.Write(name, raw))
		if v := metrics()["body_bytes"]; v == nil || *v != a.BodyBytes {
			t.Fatal("valid signed observation was not recovered")
		}

		cfg.Revision++
		cfg.Jobs = nil
		cfg.Domains[0].Placement.Edges = nil
		next, err := control.Sign(cfg, f.owner)
		must(t, err)
		must(t, reader.Accept(ctx, next))
		must(t, reader.admit(ctx, cfg))
		current, err := reader.ManagementSnapshot(ctx, enrollment, domain)
		must(t, err)
		for _, s := range []management.Snapshot{snapshot, current} {
			r := telemetry.Record{ObservedUnix: s.ObservedUnix}
			if reader.addPeerAttemptMetrics(ctx, domain, 1, s, &r) || len(r.Metrics) != 0 {
				t.Fatal("revoked route exposed by snapshot revision", s.ConfigurationRevision)
			}
		}
	}
	check(0, senderConfig, sent)
	check(2, receiverConfig, received)
}
