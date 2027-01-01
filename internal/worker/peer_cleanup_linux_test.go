package worker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Capture a real lease response while preserving the worker's connection deadlines.
type leaseReleaseResponse struct {
	*httptest.ResponseRecorder
	wire http.ResponseWriter
}

func (r leaseReleaseResponse) Unwrap() http.ResponseWriter { return r.wire }

func TestWorkerPullRetriesOnlyPendingLeaseAfterRestart(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	sender, receiver := f.nodes[0], f.nodes[1]
	f.cfg.Limits.AttemptMillis = 60000
	f.cfg.Nodes = f.cfg.Nodes[:2]
	f.domain.Placement.Holders = f.domain.Placement.Holders[:2]
	f.domain.Placement.Edges = f.domain.Placement.Edges[:1]
	f.domain.Placement.Edges[0].Mode = "pull"
	pull := control.Job{Operation: storage.Hash([]byte("pending-lease")), Kind: "pull", Domain: f.domain.Trust.Domain,
		Generation: f.generation, Peer: sender.node, PeerRevision: 1, Executor: receiver.node}
	lease := "/v1/" + pull.Domain + "/generations/" + pull.Generation + "/lease"
	server, err := sender.HTTPServer()
	must(t, err)
	var restarted, lost, repeatedTransfer, wrongLease atomic.Bool
	var delivered atomic.Int32
	duringPause := make(chan struct{}, 1)
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		retry := restarted.Load()
		if retry {
			// The stopped receiver and the reopened worker share durable controls.
			s, err := receiver.Status(r.Context())
			if err != nil || s.Controls == nil || s.Controls.Domains[pull.Domain] {
				select {
				case duringPause <- struct{}{}:
				default:
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		if r.Method != http.MethodDelete {
			if lost.Load() || retry {
				repeatedTransfer.Store(true)
			}
			server.Handler.ServeHTTP(w, r)
			return
		}
		if r.URL.RequestURI() != lease || r.Header.Get("Outpost-Operation") != pull.Operation || r.Header.Get("Outpost-Mode") != pull.Kind {
			wrongLease.Store(true)
		}
		reply := leaseReleaseResponse{httptest.NewRecorder(), w}
		server.Handler.ServeHTTP(reply, r)
		var ack map[string]string
		if reply.Code == http.StatusOK && json.Unmarshal(reply.Body.Bytes(), &ack) == nil &&
			len(ack) == 2 && ack["state"] == "RELEASED" && ack["generation"] == pull.Generation {
			if !retry {
				// Lose every successful response, including in-request retries.
				lost.Store(true)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			delivered.Add(1)
		}
		w.Header().Set("Content-Type", reply.Header().Get("Content-Type"))
		w.WriteHeader(reply.Code)
		_, _ = w.Write(reply.Body.Bytes())
	}))
	endpoint.TLS = server.TLSConfig
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.cfg.Nodes[0].Endpoint = endpoint.URL
	f.config(t, 0, []control.Job{pull})
	_, command := workerCommandFixture(t, f, 1, []control.Job{pull})
	controlDomain := func(w *Worker, kind string, seq uint64) {
		t.Helper()
		raw := command(kind, "", seq)
		ack, err := w.ExecuteCommand(ctx, raw)
		must(t, err)
		if verifyWorkerAck(t, w, raw, ack).State != "COMPLETE" {
			t.Fatalf("domain %s was not confirmed", kind)
		}
	}
	read := func(w *Worker) (JobState, peer.Result) {
		t.Helper()
		s, err := w.Status(ctx)
		must(t, err)
		j := s.Jobs[pull.Operation]
		if j.Phase != "COMPLETE" || j.Attempts == 0 || j.UpdatedUnix <= 0 || j.Binding != binding(pull) {
			t.Fatal("pull did not remain complete")
		}
		var proof peer.Result
		must(t, json.Unmarshal(j.Receipt, &proof))
		if stableRepairReceipt(j, pull.Operation) == proof.CleanupPending {
			t.Fatal("repair baseline did not distinguish pending and released transfer holds")
		}
		j.Receipt = nil // Compare the decoded result separately from the other job fields.
		return j, proof
	}
	stopSender := start(t, sender)
	defer stopSender()
	wait(t, func() bool {
		sender.mu.Lock()
		defer sender.mu.Unlock()
		return sender.active != nil
	})
	stopReceiver := start(t, receiver)
	waitFor(t, 75*time.Second, func() bool { return complete(receiver, pull.Operation) })
	stopReceiver()
	job, proof := read(receiver)
	if !lost.Load() || !proof.CleanupPending || proof.Receipt.Generation != pull.Generation ||
		proof.Receipt.Operation != pull.Operation || proof.Receipt.Target != receiver.node ||
		proof.Receipt.ObservedUnix <= 0 || proof.Counters.ObjectBytesReceived <= 0 {
		t.Fatal("lost release response did not leave a verified pull pending cleanup")
	}

	controlDomain(receiver, "pause", 1)
	reopened, err := Open(Options{Directory: receiver.dir, Node: receiver.node, Owner: receiver.owner, Certificate: receiver.cert, Roots: receiver.roots})
	must(t, err)
	defer reopened.Close()
	restarted.Store(true)
	stop := start(t, reopened)
	defer stop()
	wait(t, func() bool {
		reopened.mu.Lock()
		defer reopened.mu.Unlock()
		return reopened.active != nil && reopened.active.paused(pull.Domain, "")
	})
	// Span multiple scheduling ticks and a change of Unix second, so rewriting
	// either completion timestamp cannot pass by coinciding with the transfer.
	select {
	case <-duringPause:
		t.Fatal("worker contacted the peer while paused")
	case <-time.After(1200 * time.Millisecond):
	}
	if current, pending := read(reopened); !reflect.DeepEqual(current, job) || !reflect.DeepEqual(pending, proof) {
		t.Fatal("restart or pause changed the completed pull")
	}
	controlDomain(reopened, "resume", 2)
	wait(t, func() bool {
		current, result := read(reopened)
		pending := result.CleanupPending
		result.CleanupPending = true
		if !reflect.DeepEqual(current, job) || !reflect.DeepEqual(result, proof) {
			t.Fatal("cleanup changed the transfer state, counters or receipt")
		}
		return !pending
	})
	stop()
	if len(duringPause) != 0 || wrongLease.Load() || repeatedTransfer.Load() || delivered.Load() != 1 {
		t.Fatal("expected only the original lease release after resume")
	}
}
