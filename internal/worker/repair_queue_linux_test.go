package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the signed PUSH route and the real mTLS discovery client. Only the
// remote repair inventory is supplied by the test.
func repairQueueView(t *testing.T, f *fixture, rule control.Replication, needs []generation.RepairNeed, stall *atomic.Bool) (*view, *atomic.Int32) {
	t.Helper()
	trust := f.domain.Trust
	id := rule.ID(trust)
	raw, err := json.Marshal(repairNeedsReply{Format: repairNeedsFormat, Domain: rule.Domain, Repository: trust.Repository, Epoch: trust.Epoch, Rule: id, Needs: needs})
	must(t, err)
	var calls atomic.Int32
	f.endpoint(t, func(_ http.Handler) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Method != http.MethodGet || r.URL.Path != "/v1/"+rule.Domain+"/repair-needs" || r.Header.Get("Outpost-Replication") != id || r.Header.Get("Outpost-Required-Revision") != "1" {
				out.WriteHeader(http.StatusForbidden)
				return
			}
			if stall != nil && stall.Load() {
				<-r.Context().Done()
				return
			}
			out.Header().Set("Content-Type", "application/json")
			_, _ = out.Write(raw)
		})
	})
	w := f.nodes[0]
	f.replicationConfig(t, 0, 1, rule)
	// The caller's config has no signature. Bind the same verified cache
	// entry and per-domain admission used by Worker.start before any HTTP.
	signed, err := w.cache.CurrentNow(t.Context())
	must(t, err)
	v := domainJobView(t, w, signed)
	w.bindRequestPolicy(v)
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, trust), "replica"), trust, false)
	must(t, err)
	t.Cleanup(func() { replica.Close() })
	v.domains = map[string]*domainState{rule.Domain: {replica: replica}}
	return v, &calls
}

func TestRepairQueueProbeRejectsSupersededSignedView(t *testing.T) {
	f := newFixture(t)
	w, ctx := f.nodes[0], t.Context()
	rule, _ := f.rules()
	rule.Repair = true
	needs := []generation.RepairNeed{{Generation: f.generation, Sequence: 1, Token: storage.Hash([]byte("repair"))}}
	v, calls := repairQueueView(t, f, rule, needs, nil)
	probe := func(want int32, allowed bool) {
		t.Helper()
		got, err := w.repairNeeds(ctx, v, rule)
		if allowed {
			if err != nil || !reflect.DeepEqual(got, needs) {
				t.Fatalf("current repair probe: %v", err)
			}
		} else if !errors.Is(err, control.ErrInactive) || len(got) != 0 {
			t.Fatalf("retired repair probe: %v", err)
		}
		if calls.Load() != want {
			t.Fatalf("repair probe reached the peer %d times, want %d", calls.Load(), want)
		}
	}
	probe(1, true)
	// The worker has not refreshed its in-memory view yet. A durable
	// withdrawal alone must already prevent sending the next probe.
	f.replicationConfig(t, 0, 2)
	probe(1, false)
	if v.ctx.Err() != nil {
		t.Fatal("the test must exercise a live old view")
	}
}

func TestRepairQueueLastSlotPreservesReceiptAndPausedJobAcrossRestart(t *testing.T) {
	f := newFixture(t)
	trust, w, ctx := f.domain.Trust, f.nodes[0], t.Context()
	rule, _ := f.rules()
	rule.Repair = true
	entries := []generation.InventoryEntry{
		{Generation: f.generation, Sequence: 1},
		{Generation: storage.Hash([]byte("next")), Sequence: 2},
		{Generation: storage.Hash([]byte("third")), Sequence: 3},
	}
	var needs []generation.RepairNeed
	var repairs []control.Job
	for _, entry := range entries {
		token := storage.Hash([]byte("damage/" + entry.Generation))
		needs = append(needs, generation.RepairNeed{Generation: entry.Generation, Sequence: entry.Sequence, Token: token})
		repairs = append(repairs, rule.RepairJob(trust, entry.Generation, token))
	}
	v, calls := repairQueueView(t, f, rule, needs, nil)
	original := rule.Job(trust, f.generation)
	stamp := time.Now().Add(-time.Minute).Unix()
	receipt, err := json.Marshal(peer.Receipt{Format: peer.Format, Target: rule.To, Generation: f.generation, CatalogDigest: f.generation, Operation: original.Operation, Verification: "target-full-read", ObservedUnix: stamp})
	must(t, err)
	done := JobState{Job: original, Binding: binding(original), Phase: "COMPLETE", Attempts: 1, UpdatedUnix: stamp, Receipt: receipt}
	waiting := JobState{Job: repairs[0], Binding: binding(repairs[0]), Phase: "QUEUED", UpdatedUnix: stamp}
	must(t, w.update(ctx, func(s *Status) error {
		s.Jobs[original.Operation] = done
		s.Jobs[waiting.Job.Operation] = waiting
		s.Controls.Jobs[waiting.Job.Operation] = rule.Domain
		s.Controls.Revision++
		s.Controls.Applied = s.Controls.Revision
		for i := 0; len(s.Jobs) < MaxJobs-1; i++ {
			j := rule.Job(trust, storage.Hash([]byte(strconv.Itoa(i))))
			s.Jobs[j.Operation] = JobState{Job: j, Binding: binding(j), Phase: "QUEUED", UpdatedUnix: stamp}
		}
		return nil
	}))
	before, err := w.Status(ctx)
	must(t, err)
	v.controls = before.Controls
	if err := w.admitDiscovered(ctx, v, rule, entries); !errors.Is(err, ErrCapacity) {
		t.Fatalf("overflow hidden during partial repair admission: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("the capacity result must follow one authorized repair probe")
	}
	again, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, err)
	defer again.Close()
	after, err := again.Status(ctx)
	must(t, err)
	if len(after.Jobs) != MaxJobs || !reflect.DeepEqual(after.Jobs[original.Operation], done) || !reflect.DeepEqual(after.Jobs[waiting.Job.Operation], waiting) || after.observedJob(waiting).Phase != "PAUSED" {
		t.Fatal("repair displaced a receipt or changed a paused job")
	}
	if got := after.Jobs[repairs[1].Operation]; got.Phase != "QUEUED" || got.Attempts != 0 || got.Binding != binding(repairs[1]) || got.UpdatedUnix <= 0 {
		t.Fatal("first new repair did not get the last slot", got)
	}
	delete(after.Jobs, repairs[1].Operation)
	if !reflect.DeepEqual(after.Jobs, before.Jobs) {
		t.Fatal("ordinary jobs or later repairs displaced earlier work")
	}
	raw, err := again.state.Read("worker.json")
	must(t, err)
	must(t, again.admitRepairRoute(ctx, v, []control.Job{original, repairs[0], repairs[1]}))
	if err := again.admitDiscovered(ctx, v, rule, entries); !errors.Is(err, ErrCapacity) {
		t.Fatalf("full queue did not report deferred repairs: %v", err)
	}
	same, err := again.state.Read("worker.json")
	must(t, err)
	if !bytes.Equal(raw, same) {
		t.Fatal("full queue replay rewrote worker state")
	}
}

func TestRepairQueueStalledProbeAdmitsOrdinaryThenResumes(t *testing.T) {
	f := newFixture(t)
	rule, _ := f.rules()
	rule.Repair = true
	w, ctx := f.nodes[0], t.Context()
	var stall atomic.Bool
	stall.Store(true)
	token := storage.Hash([]byte("damage"))
	needs := []generation.RepairNeed{{Generation: f.generation, Sequence: 1, Token: token}, {Generation: storage.Hash([]byte("unavailable")), Sequence: 2, Token: token}}
	v, calls := repairQueueView(t, f, rule, needs, &stall)
	entries, err := w.inventory(ctx, v, rule)
	must(t, err)
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err = w.admitDiscovered(attempt, v, rule, entries)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing repair discovery timeout: %v", err)
	}
	must(t, w.recordDiscovery(ctx, v, rule, len(entries), err))
	status, err := w.DiscoveryStatus(ctx)
	must(t, err)
	if got := status.Routes[rule.ID(f.domain.Trust)]; got.Phase != "RETRY_WAIT" || got.ErrorCode != "DEADLINE" {
		t.Fatal("repair outage hidden", got)
	}
	before, err := w.Status(ctx)
	must(t, err)
	original := rule.Job(f.domain.Trust, f.generation)
	if len(before.Jobs) != 1 || before.Jobs[original.Operation].Phase != "QUEUED" {
		t.Fatal("ordinary work lost to stalled repair probe")
	}
	stall.Store(false)
	must(t, w.admitDiscovered(ctx, v, rule, entries))
	after, err := w.Status(ctx)
	must(t, err)
	repair := rule.RepairJob(f.domain.Trust, f.generation, token)
	if calls.Load() != 2 {
		t.Fatal("the stalled probe and retry must both reach the peer")
	}
	if len(after.Jobs) != 2 || after.Jobs[repair.Operation].Phase != "QUEUED" || !reflect.DeepEqual(after.Jobs[original.Operation], before.Jobs[original.Operation]) {
		t.Fatal("repair rediscovery changed ordinary work or admitted an unavailable generation")
	}
}

func TestRepairQueueConflictAndWithdrawalLeaveBatchIntact(t *testing.T) {
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	w, ctx, trust := f.nodes[0], t.Context(), f.domain.Trust
	rule, _ := f.rules()
	rule.Repair = true
	v := domainJobView(t, w, f.replicationConfig(t, 0, 1, rule))
	first := rule.RepairJob(trust, f.generation, storage.Hash([]byte("first")))
	ordinary := rule.Job(trust, f.generation)
	last := rule.RepairJob(trust, storage.Hash([]byte("second")), storage.Hash([]byte("last")))
	batch := []control.Job{first, ordinary, last}
	reject := func(snapshot *view, want error) {
		t.Helper()
		before, err := w.state.Read("worker.json")
		must(t, err)
		if err := w.admitRepairRoute(ctx, snapshot, batch); !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
		after, err := w.state.Read("worker.json")
		must(t, err)
		if !bytes.Equal(before, after) {
			t.Fatal("late rejection partially admitted a batch")
		}
	}
	// A reply racing an applied hold cannot install work, even if the
	// original view still has an active configuration and deadline.
	pause := func(held bool) {
		t.Helper()
		must(t, w.update(ctx, func(s *Status) error {
			if held {
				s.Controls.Domains[rule.Domain] = true
			} else {
				delete(s.Controls.Domains, rule.Domain)
			}
			s.Controls.Revision++
			s.Controls.Applied = s.Controls.Revision
			return nil
		}))
	}
	pause(true)
	reject(v, ErrDenied)
	paused, err := w.Status(ctx)
	must(t, err)
	v.controls = paused.Controls
	reject(v, ErrDenied)
	pause(false)
	reject(v, ErrDenied)
	resumed, err := w.Status(ctx)
	must(t, err)
	v.controls = resumed.Controls
	must(t, w.update(ctx, func(s *Status) error {
		s.Rejected = map[string]string{last.Operation: "OPERATION_CONFLICT"}
		return nil
	}))
	reject(v, peer.ErrConflict)
	must(t, w.update(ctx, func(s *Status) error {
		s.Rejected = nil
		other := last
		other.PeerRevision++
		s.Jobs[last.Operation] = JobState{Job: other, Binding: binding(other), Phase: "QUEUED", UpdatedUnix: time.Now().Unix()}
		return nil
	}))
	reject(v, peer.ErrConflict)
	must(t, w.update(ctx, func(s *Status) error {
		s.Jobs[last.Operation] = JobState{Job: last, Binding: binding(last), Phase: "WITHDRAWN", Attempts: 2, ErrorCode: "POLICY_WITHDRAWN", UpdatedUnix: time.Now().Unix()}
		return nil
	}))
	reject(v, ErrDenied)
	// A later signed configuration, not discovery, can authorize the job again.
	active := domainJobView(t, w, f.replicationConfig(t, 0, 2, rule))
	must(t, w.admitRepairRoute(ctx, active, batch))
	status, err := w.Status(ctx)
	must(t, err)
	if got := status.Jobs[last.Operation]; len(status.Jobs) != 3 || got.Phase != "QUEUED" || got.Attempts != 2 {
		t.Fatal("authorized readmission lost earlier attempts", got)
	}
	domainJobView(t, w, f.replicationConfig(t, 0, 3))
	reject(active, ErrDenied)
	status, err = w.Status(ctx)
	must(t, err)
	for _, j := range batch {
		if status.Jobs[j.Operation].Phase != "WITHDRAWN" {
			t.Fatal("old discovery revived withdrawn work")
		}
	}
}
