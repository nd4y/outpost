package worker

import (
	"math"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/telemetry"
)

func TestPeerAttemptFullQueueAndRetryIdentity(t *testing.T) {
	f := newFixture(t)
	push, pull := f.jobs()
	client := new(peer.Client)
	v := &view{cfg: f.cfg}
	if observePeerAttempt(v, client, f.domain.Trust, push, 1) != nil || client.ObjectTraffic != nil {
		t.Fatal("disabled measurement changed a transfer")
	}
	v.peerAttempts = make(chan peerAttempt, 1)
	v.peerObjectBodies = make(chan peerObjectBodyEvent, 1)
	v.peerObjectBodies <- peerObjectBodyEvent{}
	client.ObservePushedObject = peerObjectBodyObserver(v, f.domain.Trust, push.Executor, push.Peer)
	finish := observePeerAttempt(v, client, f.domain.Trust, push, 1)
	if finish == nil || client.ObjectTraffic == nil {
		t.Fatal("traffic meter missing")
	}
	n := 13
	for _, p := range []*int{&n, nil} {
		client.ObservePushedObject(peer.PushedObjectBodyObservation{
			ObservedUnixMillis: time.Now().UnixMilli(), TransportReadBodyBytes: n, AcknowledgedBodyBytes: n,
			AlreadyPresentBodyBytes: p, ElapsedNanos: 1,
		})
	}
	// A simulated ACK with no matching transport evidence must not imply
	// zero traffic. Saturating the old queue does not affect receipt counting.
	finish(true)
	if len(v.peerAttempts) != 1 {
		t.Fatal("missing summary")
	}
	other := new(peer.Client)
	next := observePeerAttempt(v, other, f.domain.Trust, pull, 2)
	next(false)
	a := <-v.peerAttempts
	if a.Objects != 2 || a.AcceptedBytes != 26 || a.AlreadyPresentBytes != nil || !a.Incomplete || a.Attempt != 1 || a.Operation != push.Operation {
		t.Fatal("lost receipts, fabricated presence or displaced a queued result")
	}
	s := peerMetricScope{direction: "push", jobs: map[string]JobState{a.Operation: {Phase: "COMPLETE", Attempts: 2}}}
	if s.matches(a, a.Revision, time.Now().Unix()) {
		t.Fatal("dropped attempt inherited previous counters")
	}
	s.jobs[a.Operation] = JobState{Phase: "COMPLETE", Attempts: 1}
	if !s.matches(a, a.Revision, time.Now().Unix()) || s.matches(a, a.Revision+1, time.Now().Unix()) || s.matches(a, a.Revision, 1) {
		t.Fatal("mismatched scope")
	}
	push.Repair = push.Operation
	if observePeerAttempt(v, new(peer.Client), f.domain.Trust, push, 2) != nil {
		t.Fatal("repair counted as ordinary replication")
	}
}

func TestPeerAttemptUnknownRateAndWideProduct(t *testing.T) {
	for _, tc := range []struct{ bytes, ns, want int64 }{
		{107374182400, 7_000_000_000, 15339168914}, {0, 1, 0}, {math.MaxInt64, 1_000_000_000, math.MaxInt64},
	} {
		r := peerAttemptRate(tc.bytes, tc.ns)
		if r == nil || *r != tc.want {
			t.Fatal("incorrect completed rate", tc)
		}
	}
	if peerAttemptRate(math.MaxInt64, 1) != nil || peerAttemptRate(1, 0) != nil || peerAttemptRate(-1, 1) != nil {
		t.Fatal("invalid speed accepted")
	}
	a := samplePeerAttempt()
	read := func(ms []telemetry.Metric, field string) *int64 {
		t.Helper()
		for _, m := range ms {
			if m.Name == "peer_push_attempt_"+field {
				return m.Value
			}
		}
		t.Fatal("absent metric", field)
		return nil
	}
	for _, m := range peerAttemptGauges(a.Route, "push", nil) {
		if m.Value != nil {
			t.Fatal("missing summary became a value")
		}
	}
	a.Complete = false
	ms := peerAttemptGauges(a.Route, "push", &a)
	if read(ms, "completed_bytes_per_second") != nil || *read(ms, "retry_body_bytes") != a.RetryBodyBytes || *read(ms, "complete") != 0 || *read(ms, "measurement_complete") != 1 {
		t.Fatal("failed transfer lost its body reads or acquired a speed")
	}
	a.Complete = true
	a.Incomplete = true
	ms = peerAttemptGauges(a.Route, "push", &a)
	if read(ms, "body_bytes") != nil || read(ms, "objects") != nil || read(ms, "completed_bytes_per_second") != nil || *read(ms, "measurement_complete") != 0 || *read(ms, "complete") != 1 {
		t.Fatal("measurement and transfer outcomes mixed")
	}
}
