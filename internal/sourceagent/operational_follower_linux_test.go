package sourceagent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// A completed PULL can still owe the sender a lease DELETE. Observe the
// original readback once, then wait for its release without timing the cleanup
// as more copying or accepting a replacement attempt.
type followerCompletion struct {
	first       time.Time
	updatedUnix int64
	attempts    uint64
	result      peer.Result
}

func followerReadback(want control.Job, done worker.JobState) (peer.Result, error) {
	var result peer.Result
	if done.Phase != "COMPLETE" || !reflect.DeepEqual(done.Job, want) ||
		done.Attempts == 0 || done.UpdatedUnix <= 0 || done.NextMillis != 0 || done.ErrorCode != "" ||
		storage.Decode(done.Receipt, &result, 1<<20) != nil {
		return peer.Result{}, errors.New("invalid completed follower PULL")
	}
	proof := result.Receipt
	if proof.Format != peer.WindowReceiptFormat || proof.Operation != want.Operation || proof.Target != want.Executor ||
		proof.Generation != want.Generation || proof.CatalogDigest != want.Generation ||
		proof.Verification != "local-window-read" || proof.ObservedUnix <= 0 {
		return peer.Result{}, errors.New("missing local readback for follower PULL")
	}
	return result, nil
}

func (c *followerCompletion) observe(want control.Job, done worker.JobState, now time.Time) (bool, error) {
	if done.Phase != "COMPLETE" && c.first.IsZero() {
		return false, nil
	}
	result, err := followerReadback(want, done)
	if err != nil {
		return false, err
	}
	if c.first.IsZero() {
		c.first, c.updatedUnix, c.attempts = now, done.UpdatedUnix, done.Attempts
	} else {
		previous := c.result
		if done.Attempts != c.attempts || done.UpdatedUnix != c.updatedUnix || !previous.CleanupPending && result.CleanupPending {
			return false, errors.New("completed follower PULL restarted")
		}
		previous.CleanupPending = result.CleanupPending
		if !reflect.DeepEqual(previous, result) {
			return false, errors.New("completed follower PULL readback changed")
		}
	}
	c.result = result
	return !result.CleanupPending, nil
}

func TestFollowerCompletionWaitsForLeaseRelease(t *testing.T) {
	job := control.Job{Kind: "pull", Executor: "C", Operation: "pull-from-A", Generation: "version"}
	result := peer.Result{CleanupPending: true, Receipt: peer.Receipt{
		Format: peer.WindowReceiptFormat, Operation: job.Operation, Target: job.Executor,
		Generation: job.Generation, CatalogDigest: job.Generation, Verification: "local-window-read", ObservedUnix: 10,
	}}
	state := func(r peer.Result) worker.JobState {
		raw, err := json.Marshal(r)
		must(t, err)
		return worker.JobState{Job: job, Phase: "COMPLETE", Attempts: 2, UpdatedUnix: 11, Receipt: raw}
	}
	var c followerCompletion
	first := time.Unix(12, 0)
	for _, now := range []time.Time{first, first.Add(time.Second)} {
		ready, err := c.observe(job, state(result), now)
		if err != nil || ready {
			t.Fatal("pending lease did not keep the worker running", err)
		}
	}
	later := first.Add(5 * time.Second)
	result.CleanupPending = false
	malformed := state(result)
	malformed.Receipt = nil
	wrong := result
	wrong.Receipt.Operation = "other"
	var fresh followerCompletion
	if ready, err := fresh.observe(job, state(wrong), first); err == nil || ready || !fresh.first.IsZero() {
		t.Fatal("accepted a receipt for a different operation")
	}
	changed := result
	changed.Receipt.ObservedUnix++
	another := state(result)
	another.Attempts++
	retimed := state(result)
	retimed.UpdatedUnix = later.Unix()
	for _, bad := range []worker.JobState{malformed, state(changed), another, retimed, {Phase: "RUNNING"}} {
		probe := c
		if ready, err := probe.observe(job, bad, later); err == nil || ready {
			t.Fatal("accepted an invalid or replaced completion during cleanup")
		}
	}
	if ready, err := c.observe(job, state(result), later); err != nil || !ready || !c.first.Equal(first) || c.updatedUnix != 11 {
		t.Fatal("lease release lost the original completion time", err)
	}
}

type operationalPull struct {
	elapsed        time.Duration
	beforePullUnix int64
	verifiedUnix   int64
	completeUnix   int64
}

func catchUpOperationalFollower(t *testing.T, ctx context.Context, x *asymmetricFixture, generationID string, expected int) operationalPull {
	t.Helper()
	if expected != 1 && expected != 2 || expected == 2 && x.f.a != nil {
		t.Fatal("unexpected follower stage or source still online")
	}
	trust, follower := x.f.grant.Trust, x.workers[2]
	rule := control.Replication{Domain: trust.Domain, From: x.ids[0], To: x.ids[2], Mode: "pull", Epoch: 1, PeerRevision: 1}
	job := rule.Job(trust, generationID)
	before, err := follower.Status(ctx)
	must(t, err)
	prior, err := follower.DiscoveryStatus(ctx)
	must(t, err)
	if _, exists := before.Jobs[job.Operation]; exists || before.Node != rule.To || len(before.Jobs) != expected-1 ||
		prior.Routes[rule.ID(trust)].Generations != expected-1 {
		t.Fatal("new PULL already admitted or unexpected history on stopped C")
	}
	traffic := x.traffic.snapshot()

	// Attempts is persisted at beginJob. Observing a positive count for this
	// exact operation gives a conservative upper bound even if RUNNING was brief.
	start := time.Now()
	stop := runCaptureWorker(t, ctx, follower)
	defer stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	pull := operationalPull{beforePullUnix: start.Unix()}
	var attempt time.Duration
	var completion followerCompletion
	for {
		state, err := follower.Status(ctx)
		must(t, err)
		observed := time.Now()
		elapsed := observed.Sub(start)
		item, found := state.Jobs[job.Operation]
		if found && (!reflect.DeepEqual(item.Job, job) || item.Phase == "BLOCKED" || item.Phase == "WITHDRAWN") {
			t.Fatal("unexpected follower PULL", item.Phase, item.ErrorCode)
		}
		if attempt == 0 {
			if elapsed > time.Minute {
				t.Fatal("no attempt observed for the new PULL within 60 seconds")
			}
			if item.Attempts > 0 {
				attempt = elapsed
			}
		}
		released, err := completion.observe(job, item, observed)
		must(t, err)
		if released {
			if attempt == 0 {
				t.Fatal("follower completed without an attempt")
			}
			pull.elapsed = completion.first.Sub(start)
			pull.completeUnix = completion.first.Unix()
			// The discovery journal is written separately after admission.
			discovery, err := follower.DiscoveryStatus(ctx)
			must(t, err)
			route := discovery.Routes[rule.ID(trust)]
			if discovery.Revision == 1 && route.Phase == "DISCOVERED" && route.Generations == expected &&
				route.CheckedUnix > 0 && route.ErrorCode == "" {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("follower PULL, lease release or discovery did not complete", ctx.Err(), item.Phase, item.ErrorCode)
		case <-tick.C:
		}
	}
	stop()

	after := x.traffic.snapshot()
	if after.transfers[rule.To] <= traffic.transfers[rule.To] ||
		after.Responses[rule.From+">"+rule.To] <= traffic.Responses[rule.From+">"+rule.To] ||
		after.Responses[x.ids[1]+">"+rule.To] != traffic.Responses[x.ids[1]+">"+rule.To] {
		t.Fatal("missing new PULL data from A or unexpected traffic from B")
	}
	saved, err := follower.Status(ctx)
	must(t, err)
	if saved.Node != rule.To || saved.Revision != 1 || len(saved.Jobs) != expected || len(saved.Rejected) != 0 {
		t.Fatal("unexpected saved follower jobs")
	}
	for op, old := range before.Jobs {
		if old.Phase != "COMPLETE" || !reflect.DeepEqual(old, saved.Jobs[op]) {
			t.Fatal("previous completed PULL changed on restart")
		}
	}
	dir := filepath.Join(worker.DomainDirectory(x.dirs[2], trust), "replica")
	replica, err := generation.Open(dir, trust, false)
	must(t, err)
	defer func() { must(t, replica.Close()) }()
	status, err := replica.Status(ctx)
	must(t, err)
	history, err := replica.Inventory(ctx)
	must(t, err)
	if status.LatestComplete != generationID || status.HighestSequence != uint64(expected) || status.Conflict != nil ||
		len(status.Receiving) != 0 || len(status.Corrupt) != 0 || len(status.Complete) != expected ||
		len(history) != expected || history[expected-1].Generation != generationID {
		t.Fatal("incomplete or unexpected generation history on C")
	}
	for index, entry := range history {
		want := rule.Job(trust, entry.Generation)
		done := saved.Jobs[want.Operation]
		result, err := followerReadback(want, done)
		must(t, err)
		if entry.Sequence != uint64(index+1) || result.CleanupPending {
			t.Fatal("missing generation or lease release for automatic PULL")
		}
		must(t, replica.VerifyComplete(ctx, entry.Generation))
		if entry.Sequence == uint64(expected) && entry.Generation == generationID {
			if done.Attempts != completion.attempts || done.UpdatedUnix != completion.updatedUnix || !reflect.DeepEqual(result, completion.result) {
				t.Fatal("completed follower PULL changed after shutdown")
			}
			// Keep the receipt's supporting read time, not the later local audit.
			pull.verifiedUnix = result.Receipt.ObservedUnix
		}
	}
	t.Logf("OPERATIONAL_FOLLOWER_PASS expected=%d firstAttemptObservedNS=%d completeObservedNS=%d", expected, attempt.Nanoseconds(), pull.elapsed.Nanoseconds())
	return pull
}
