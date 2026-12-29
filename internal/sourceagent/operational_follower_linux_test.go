package sourceagent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/worker"
)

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
		if item.Phase == "COMPLETE" {
			if attempt == 0 {
				t.Fatal("follower completed without an attempt")
			}
			if pull.elapsed == 0 {
				pull.elapsed = elapsed
				pull.completeUnix = observed.Unix()
			}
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
			t.Fatal("follower PULL or discovery did not complete", ctx.Err(), item.Phase, item.ErrorCode)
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
		if entry.Sequence != uint64(index+1) || !reflect.DeepEqual(done.Job, want) || done.Phase != "COMPLETE" ||
			done.Attempts == 0 || done.UpdatedUnix <= 0 || done.NextMillis != 0 || done.ErrorCode != "" {
			t.Fatal("generation does not match a completed automatic PULL")
		}
		var result peer.Result
		must(t, json.Unmarshal(done.Receipt, &result))
		proof := result.Receipt
		if proof.Format != peer.WindowReceiptFormat || proof.Operation != want.Operation || proof.Target != rule.To ||
			proof.Generation != entry.Generation || proof.CatalogDigest != entry.Generation ||
			proof.Verification != "local-window-read" || proof.ObservedUnix <= 0 || result.CleanupPending {
			t.Fatal("missing local readback or lease release for automatic PULL")
		}
		must(t, replica.VerifyComplete(ctx, entry.Generation))
		if entry.Sequence == uint64(expected) && entry.Generation == generationID {
			// Keep the receipt's supporting read time, not the later local audit.
			pull.verifiedUnix = proof.ObservedUnix
		}
	}
	t.Logf("OPERATIONAL_FOLLOWER_PASS expected=%d firstAttemptObservedNS=%d completeObservedNS=%d", expected, attempt.Nanoseconds(), pull.elapsed.Nanoseconds())
	return pull
}
