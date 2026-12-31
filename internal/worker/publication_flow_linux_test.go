package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/telemetry"
)

func TestWorkerLocalPublicationAfterPeerPushAndReopen(t *testing.T) {
	const publishedName = "latest_complete_publication_timestamp_seconds"
	const lagName = "latest_complete_replication_lag_seconds"
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 60000
	ctx := t.Context()
	push, _ := f.jobs()
	domain := push.Domain
	original := f.nodes[1]
	open := func() *Worker {
		t.Helper()
		w, err := Open(Options{
			Directory: original.dir, Node: original.node, Owner: original.owner,
			Certificate: original.cert, Roots: original.roots, ObserveLocalPublication: true,
		})
		must(t, err)
		return w
	}
	enrollment := workerEnrollment(t, f, 1)
	var created, published, afterPublish int64
	func() {
		receiver := open()
		defer receiver.Close()
		f.nodes[1] = receiver
		defer func() { f.nodes[1] = original }()
		server := f.endpoint(t, nil)
		defer server.Close()
		f.config(t, 0, []control.Job{push})
		f.config(t, 1, []control.Job{push})

		// Record a separate upper bound at the durable publication callback.
		// Never block the replica lock on the test reader.
		ready := make(chan int64, 1)
		receiver.OnReplicaPublished = func(id string) {
			if id == push.Generation {
				select {
				case ready <- time.Now().Unix():
				default:
				}
			}
		}
		stopReceiver := start(t, receiver)
		defer stopReceiver()
		// Give the source snapshot and its later publication distinct seconds.
		afterSeal := time.Now().Unix()
		wait(t, func() bool { return time.Now().Unix() > afterSeal })
		beforePush := time.Now().Unix()
		stopSender := start(t, f.nodes[0])
		defer stopSender()
		waitFor(t, 75*time.Second, func() bool { return complete(f.nodes[0], push.Operation) })
		select {
		case afterPublish = <-ready:
		default:
			t.Fatal("sender completed before the receiving holder published the generation")
		}

		snapshot, err := receiver.ManagementSnapshot(ctx, enrollment, domain)
		must(t, err)
		if len(snapshot.Generations) != 1 {
			t.Fatal("expected one received generation")
		}
		g := snapshot.Generations[0]
		created = g.CreatedUnix
		if g.Generation != push.Generation || g.Target != receiver.node || g.Status != "COMPLETE" ||
			created <= 0 || created >= beforePush {
			t.Fatal("missing original snapshot time or complete local copy", g)
		}
		// Publication evidence is recorded off the transfer path.
		wait(t, func() bool {
			values := receiver.localPublicationMetrics(ctx, domain, snapshot)
			if len(values) != 2 {
				t.Fatal("missing publication metrics")
			}
			got := map[string]int64{}
			for _, m := range values {
				if m.Target != "" {
					t.Fatal("local publication gained a target label")
				}
				if m.Value == nil {
					return false
				}
				got[m.Name] = *m.Value
			}
			published = got[publishedName]
			if published < beforePush || published > afterPublish || got[lagName] != published-created {
				t.Fatal("wrong publication time or replication lag", got, created, beforePush, afterPublish)
			}
			return true
		})
	}()

	// An independent telemetry reader must report the original event, even
	// when the next observation falls in a different second.
	wait(t, func() bool { return time.Now().Unix() > afterPublish })
	reader := open()
	defer reader.Close()
	for _, enabled := range []bool{false, true} {
		// Separate targets give each profile a fresh outbox and sampling window.
		_, target := f.ca.node(t)
		p := telemetryProfile(f, target, "https://127.0.0.1:1")
		p.ObserveLocalPublication = enabled
		q, err := reader.OpenTelemetry(ctx, p, enrollment, true)
		must(t, err)
		var body []byte
		step, err := reader.TelemetryOnce(ctx, p, q, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
			if m.Signal == "metrics" {
				body = bytes.Clone(m.Body)
			}
			return telemetry.Outcome{State: "ACCEPTED"}
		}))
		must(t, q.Close())
		must(t, err)
		if step.Sample != "SAMPLED" || step.Queue.Accepted != 1 || len(body) == 0 {
			t.Fatal("missing first OTLP delivery", step)
		}
		if !enabled {
			if bytes.Contains(body, []byte(publishedName)) || bytes.Contains(body, []byte(lagName)) {
				t.Fatal("publication metrics present without telemetry opt-in")
			}
			continue
		}
		var payload struct {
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
		must(t, json.Unmarshal(body, &payload))
		if len(payload.ResourceMetrics) != 1 || len(payload.ResourceMetrics[0].ScopeMetrics) != 1 {
			t.Fatal("wrong OTLP envelope")
		}
		want := map[string]string{
			"outpost_" + publishedName:            strconv.FormatInt(published, 10),
			"outpost_" + lagName:                  strconv.FormatInt(published-created, 10),
			"outpost_" + publishedName + "_known": "1",
			"outpost_" + lagName + "_known":       "1",
		}
		for _, m := range payload.ResourceMetrics[0].ScopeMetrics[0].Metrics {
			if value, ok := want[m.Name]; ok {
				points := m.Gauge.DataPoints
				if len(points) != 1 || points[0].AsInt != value {
					t.Fatal("reopen changed publication evidence", m.Name)
				}
				for _, a := range points[0].Attributes {
					if a.Key == "outpost.target" {
						t.Fatal("local metric exported with target", m.Name)
					}
				}
				delete(want, m.Name)
			}
		}
		if len(want) != 0 {
			t.Fatal("missing OTLP publication gauges after reopening", want)
		}
	}
}
