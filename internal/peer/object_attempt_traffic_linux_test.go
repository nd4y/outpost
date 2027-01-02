package peer

import (
	"bytes"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerObjectTrafficRetriesUnderMTLS(t *testing.T) {
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	raw, err := f.b.replica.Catalog(testContext, id)
	must(t, err)
	refs, err := generation.Dependencies(raw, f.trust)
	must(t, err)
	var total int64
	for _, ref := range refs {
		total += int64(ref.Bytes)
	}
	var puts, pulls, replayPut, replayPull atomic.Int64
	server := f.endpoint(t, f.a, f.policy(f.a, f.b, f.c), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.Contains(req.URL.Path, "/objects/") {
				if req.Method == http.MethodPut && puts.Add(1) == 1 {
					// The receiver committed the whole object, but the client
					// needs to retry before receiving its acknowledgement.
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Errorf("initial PUT status: %d", rec.Code)
					}
					replayPut.Store(req.ContentLength)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if req.Method == http.MethodGet && req.Header.Get("Outpost-Mode") == "pull" && pulls.Add(1) == 1 {
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK || rec.Body.Len() < 2 {
						t.Error("no object to truncate")
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					replayPull.Store(int64(rec.Body.Len()))
					w.Header().Set("Content-Length", strconv.Itoa(rec.Body.Len()))
					w.Header().Set("ETag", rec.Header().Get("ETag"))
					_, _ = w.Write(rec.Body.Bytes()[:1])
					return
				}
			}
			next.ServeHTTP(w, req)
		})
	})
	push := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	pull := f.client(t, f.c, f.a, server.URL, f.policy(f.c, f.a))
	push.ObjectTraffic, pull.ObjectTraffic = &ObjectTrafficMeter{}, &ObjectTrafficMeter{}
	var sent, received atomic.Int64
	push.ObservePushedObject = func(sample PushedObjectBodyObservation) { sent.Add(int64(sample.AcknowledgedBodyBytes)) }
	pull.ObservePulledObject = func(sample PulledObjectBodyObservation) { received.Add(int64(sample.ReceivedBodyBytes)) }
	pushed, err := push.Push(testContext, generation.Hash([]byte("metered push")), id, f.b.replica)
	must(t, err)
	pulled, err := pull.Pull(testContext, generation.Hash([]byte("metered pull")), id, f.c.replica)
	must(t, err)
	attempts := int64(len(refs)) + 1
	if len(refs) < 2 || puts.Load() != attempts || pulls.Load() != attempts || replayPut.Load() <= 0 || replayPull.Load() <= 1 {
		t.Fatalf("attempt counts: want %d got PUT %d GET %d", attempts, puts.Load(), pulls.Load())
	}
	wantPush := ObjectTraffic{BodyBytes: total + replayPut.Load(), RetryBodyBytes: replayPut.Load(), Requests: attempts, Retries: 1}
	wantPull := ObjectTraffic{BodyBytes: total + 1, RetryBodyBytes: replayPull.Load(), Requests: attempts, Retries: 1}
	if got := push.ObjectTraffic.Snapshot(); got != wantPush {
		t.Fatalf("PUSH including retry, excluding catalog and readback: got %+v want %+v", got, wantPush)
	}
	if got := pull.ObjectTraffic.Snapshot(); got != wantPull {
		t.Fatalf("PULL including short body: got %+v want %+v", got, wantPull)
	}
	if sent.Load() != total || received.Load() != total || pushed.Counters.ObjectBytesSubmitted != wantPush.BodyBytes ||
		pushed.Counters.ReadbackBytes <= 0 || pulled.Counters.ObjectBytesReceived != total {
		t.Fatal("traffic changed durable samples or journal counters")
	}
}

func TestPeerObjectTrafficReplayAndPartialRead(t *testing.T) {
	payload := []byte("one object")
	req, err := http.NewRequest(http.MethodPut, "https://fixture.invalid/objects", bytes.NewReader(payload))
	must(t, err)
	budget, err := storage.NewHTTPBodyBudget(16 << 20)
	must(t, err)
	budget.PaceRequest(req)
	sample := countPushRequestBody(req)
	var m ObjectTrafficMeter
	m.track(req, false)
	_, err = io.ReadFull(req.Body, make([]byte, 3))
	must(t, err)
	if got := m.Snapshot(); !got.Incomplete || got.BodyBytes != 3 || got.Requests != 1 {
		t.Fatalf("in-flight sample: %+v", got)
	}
	must(t, req.Body.Close())
	unused, err := req.GetBody()
	must(t, err)
	must(t, unused.Close())
	replay, err := req.GetBody()
	must(t, err)
	first := make([]byte, 2)
	_, err = io.ReadFull(replay, first)
	must(t, err)
	rest, err := io.ReadAll(replay)
	must(t, err)
	must(t, replay.Close())
	if !bytes.Equal(append(first, rest...), payload) || req.ContentLength != int64(len(payload)) || sample.completeBytes(3) != 0 {
		t.Fatal("meter changed replay, framing or acknowledgement sampling")
	}
	want := ObjectTraffic{BodyBytes: int64(3 + len(payload)), RetryBodyBytes: int64(len(payload)), Requests: 2, Retries: 1}
	if got := m.Snapshot(); got != want {
		t.Fatalf("replayed reads: got %+v want %+v", got, want)
	}
}

type trafficBlockedRead struct {
	started, release chan struct{}
}

func (r trafficBlockedRead) Read(p []byte) (int, error) {
	close(r.started)
	<-r.release
	p[0] = 1
	return 1, io.EOF
}
func (trafficBlockedRead) Close() error { return nil }

func TestPeerObjectTrafficConcurrentCloseAndOverflow(t *testing.T) {
	var m ObjectTrafficMeter
	body := trafficBlockedRead{make(chan struct{}), make(chan struct{})}
	req := &http.Request{Method: http.MethodPut, Body: body}
	m.track(req, false)
	done := make(chan int, 1)
	go func() { n, _ := req.Body.Read(make([]byte, 1)); done <- n }()
	<-body.started
	must(t, req.Body.Close())
	must(t, req.Body.Close())
	inFlight := m.Snapshot()
	close(body.release)
	if <-done != 1 || !inFlight.Incomplete || m.Snapshot() != (ObjectTraffic{BodyBytes: 1, Requests: 1}) {
		t.Fatal("asynchronous Close hid a pending read")
	}
	m.counts = ObjectTraffic{BodyBytes: math.MaxInt64, Requests: math.MaxInt64}
	m.track(&http.Request{Method: http.MethodGet}, true)
	m.received(1, true)
	if got := m.Snapshot(); !got.Incomplete || got.BodyBytes != math.MaxInt64 || got.Requests != math.MaxInt64 || got.Retries != 1 || got.RetryBodyBytes != 1 {
		t.Fatalf("overflow: %+v", got)
	}
}

func TestPeerObjectTrafficExcludesRepair(t *testing.T) {
	f := newFixture(t)
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = w.Write([]byte("reply"))
		})
	})
	policy := f.policy(f.b, f.a)
	grant := policy.Peers[f.a.id]
	grant.Repair = true
	policy.Peers[f.a.id] = grant
	c := f.client(t, f.b, f.a, server.URL, policy)
	c.repair = generation.Hash([]byte("repair"))
	c.ObjectTraffic = &ObjectTrafficMeter{}
	id := generation.Hash([]byte("fixture"))
	for mode, method := range map[string]string{"push": http.MethodPut, "pull": http.MethodGet} {
		var payload []byte
		if mode == "push" {
			payload = []byte("object")
		}
		_, err := c.request(testContext, id, id, mode, method, "objects/"+id, payload, 16, nil)
		must(t, err)
	}
	if got := c.ObjectTraffic.Snapshot(); got != (ObjectTraffic{}) {
		t.Fatalf("unexpected repair accounting: %+v", got)
	}
}
