package worker

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerJobRetryDelay(t *testing.T) {
	for _, test := range []struct {
		attempt      uint64
		peer, upload time.Duration
	}{
		{1, 2 * time.Second, 2 * time.Second},
		{4, 16 * time.Second, 16 * time.Second},
		{5, 32 * time.Second, 32 * time.Second},
		{6, 32 * time.Second, 64 * time.Second},
		{^uint64(0), 32 * time.Second, 64 * time.Second},
	} {
		for kind, want := range map[string]time.Duration{"push": test.peer, "pull": test.peer, "upload": test.upload} {
			if got := jobRetryDelay(kind, test.attempt); got != want {
				t.Fatalf("%s attempt %d retry delay %v, want %v", kind, test.attempt, got, want)
			}
		}
	}
}

func TestWorkerPeerPushResumesAfterReceiverPause(t *testing.T) {
	ctx := t.Context()
	pauseAt := uint64(1)
	if os.Getenv("OUTPOST_PEER_RETRY_6") == "1" {
		// Exercise the cap with real attempts and the unmodified durable clock.
		pauseAt = 6
	}
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 60000
	sender, receiver := f.nodes[0], f.nodes[1]
	push, _ := f.rules()
	job := push.Job(f.domain.Trust, f.generation)
	catalog := "/v1/" + job.Domain + "/generations/" + job.Generation + "/catalog"
	var watch atomic.Bool
	first := make(chan time.Time, 1)
	server := f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == catalog && r.Header.Get("Outpost-Operation") == job.Operation && watch.CompareAndSwap(true, false) {
				first <- time.Now()
			}
			next.ServeHTTP(w, r)
		})
	})
	f.cfg.Replication = []control.Replication{push}
	_, makeCommand := workerCommandFixture(t, f, 1, nil)
	f.replicationConfig(t, 0, 1, push)
	apply := func(kind string, sequence uint64) {
		t.Helper()
		cmd := makeCommand(kind, "", sequence)
		raw, err := receiver.ExecuteCommand(ctx, cmd)
		must(t, err)
		if ack := verifyWorkerAck(t, receiver, cmd, raw); ack.State != "COMPLETE" {
			t.Fatal("receiver control failed", ack)
		}
	}
	apply("pause", 1)
	start(t, receiver)
	waitForHold := func(paused bool) {
		t.Helper()
		waitFor(t, 30*time.Second, func() bool {
			receiver.mu.Lock()
			defer receiver.mu.Unlock()
			v := receiver.active
			return v != nil && v.ctx.Err() == nil && v.paused(job.Domain, job.Operation) == paused
		})
	}
	waitForHold(true)

	// The hold is retryable only for the delegated peer and exact operation.
	probe := func(node *Worker, operation string, code int, retry string) {
		t.Helper()
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: f.ca.pool, Certificates: []tls.Certificate{node.cert},
		}}}
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, server.URL+catalog, nil)
		must(t, err)
		req.Header.Set("Outpost-Operation", operation)
		req.Header.Set("Outpost-Mode", "push")
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != code || res.Header.Get("Retry-After") != retry {
			t.Fatal("wrong pause or authorization response", res.StatusCode, res.Header.Get("Retry-After"))
		}
	}
	probe(f.nodes[2], job.Operation, http.StatusForbidden, "")
	probe(sender, storage.Hash([]byte("other operation")), http.StatusForbidden, "")
	probe(sender, job.Operation, http.StatusServiceUnavailable, "1")

	stopSender := start(t, sender)
	var queued JobState
	waitFor(t, 2*time.Minute, func() bool {
		status, err := sender.Status(ctx)
		must(t, err)
		queued = status.Jobs[job.Operation]
		if queued.Phase == "BLOCKED" || queued.Phase == "COMPLETE" || queued.Attempts > pauseAt {
			t.Fatal("paused receiver did not retain a retryable transfer", queued)
		}
		return queued.Phase == "RETRY_WAIT" && queued.Attempts == pauseAt
	})
	stopSender()
	// UpdatedUnix has second precision, NextMillis has millisecond precision.
	delay := queued.NextMillis - queued.UpdatedUnix*1000
	want := jobRetryDelay("push", pauseAt).Milliseconds()
	if queued.ErrorCode != "RETRY_REQUIRED" || len(queued.Receipt) != 0 || queued.Binding != binding(job) ||
		delay < want || delay >= want+1000 {
		t.Fatal("invalid durable retry state", queued)
	}
	receiver.mu.Lock()
	replica := receiver.active.domains[job.Domain].replica
	receiver.mu.Unlock()
	entries, err := replica.Inventory(ctx)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("paused receiver published a generation")
	}

	// Reopen with the cached policy. Only the receiver gets a resume command.
	reopened, err := Open(Options{Directory: sender.dir, Node: sender.node, Owner: sender.owner, Certificate: sender.cert, Roots: sender.roots})
	must(t, err)
	t.Cleanup(func() { reopened.Close() })
	status, err := reopened.Status(ctx)
	must(t, err)
	if !reflect.DeepEqual(status.Jobs[job.Operation], queued) {
		t.Fatal("restart changed the pending transfer")
	}
	resumed := time.Now()
	apply("resume", 2)
	waitForHold(false)
	watch.Store(true)
	start(t, reopened)
	var elapsed time.Duration
	select {
	case at := <-first:
		elapsed = at.Sub(resumed)
	case <-time.After(time.Until(resumed.Add(time.Minute))):
		t.Fatal("automatic PUSH did not start within one minute of receiver resume")
	}
	if elapsed <= 0 || elapsed > time.Minute {
		t.Fatal("invalid PUSH resume interval", elapsed)
	}
	waitFor(t, 90*time.Second, func() bool { return complete(reopened, job.Operation) })
	status, err = reopened.Status(ctx)
	must(t, err)
	done := status.Jobs[job.Operation]
	var result peer.Result
	must(t, json.Unmarshal(done.Receipt, &result))
	if done.Binding != queued.Binding || done.Attempts != queued.Attempts+1 || done.ErrorCode != "" || done.NextMillis != 0 ||
		result.Receipt.Operation != job.Operation || result.Receipt.Generation != job.Generation ||
		result.Receipt.Target != receiver.node || result.Receipt.Verification != "client-full-readback" {
		t.Fatal("resumed PUSH did not verify the queued generation", done)
	}
	t.Logf("OUTPOST_PEER_PUSH_RESUME pausedAttempt=%d resumedAttempt=%d requestNS=%d", queued.Attempts, done.Attempts, elapsed.Nanoseconds())
}
