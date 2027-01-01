package worker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func damageWorkerReplica(t *testing.T, f *fixture, index int) generation.RepairNeed {
	t.Helper()
	dir := filepath.Join(DomainDirectory(f.nodes[index].dir, f.domain.Trust), "replica")
	r, e := generation.Open(dir, f.domain.Trust, false)
	must(t, e)
	defer r.Close()
	raw, e := r.Catalog(context.Background(), f.generation)
	must(t, e)
	refs, e := generation.Dependencies(raw, f.domain.Trust)
	must(t, e)
	victim := refs[0]
	name := filepath.Join(dir, "objects", victim.ID)
	bad, e := os.ReadFile(name)
	must(t, e)
	bad[0] ^= 1
	must(t, os.WriteFile(name, bad, 0600))
	if e = r.Complete(context.Background(), f.generation); !errors.Is(e, generation.ErrIncomplete) {
		t.Fatal("corruption not detected", e)
	}
	needs, e := r.RepairNeeds(context.Background())
	must(t, e)
	if len(needs) != 1 {
		t.Fatal("repair need not persisted", needs)
	}
	return needs[0]
}

func TestIntegrityRepairAutonomousPushPullAcrossRestartAndOutboundOnlyRoutes(t *testing.T) {
	exerciseAutonomousRepair(t, damageWorkerReplica, false)
}
func TestCatalogRepairAutonomousPushPullAcrossRestartAndOutboundOnlyRoutes(t *testing.T) {
	exerciseAutonomousRepair(t, damageWorkerCatalog, true)
}
func damageWorkerCatalog(t *testing.T, f *fixture, index int) generation.RepairNeed {
	t.Helper()
	dir := filepath.Join(DomainDirectory(f.nodes[index].dir, f.domain.Trust), "replica")
	r, e := generation.Open(dir, f.domain.Trust, false)
	must(t, e)
	defer r.Close()
	path := filepath.Join(dir, "catalogs", f.generation)
	raw, e := os.ReadFile(path)
	must(t, e)
	raw[0] ^= 1
	must(t, os.WriteFile(path, raw, 0600))
	if _, e = r.Catalog(context.Background(), f.generation); !errors.Is(e, generation.ErrCatalogUnavailable) {
		t.Fatal("catalog damage not detected", e)
	}
	needs, e := r.RepairNeeds(context.Background())
	must(t, e)
	if len(needs) != 1 {
		t.Fatal(needs)
	}
	return needs[0]
}
func TestIntegrityRepairWithSeparateOperationWindow(t *testing.T) {
	exerciseRepairWindow(t, damageWorkerReplica, false, 60000)
}

func TestCatalogRepairWithSeparateOperationWindow(t *testing.T) {
	exerciseRepairWindow(t, damageWorkerCatalog, true, 60000)
}

func exerciseAutonomousRepair(t *testing.T, damage func(*testing.T, *fixture, int) generation.RepairNeed, catalog bool) {
	exerciseRepairWindow(t, damage, catalog, 0)
}

func exerciseRepairWindow(t *testing.T, damage func(*testing.T, *fixture, int) generation.RepairNeed, catalog bool, operationMillis int64) {
	f := newFixture(t)
	// Preserve the per-request deadline and the independent receipt check.
	// Only the signed budget for a sequence of requests and disk commits differs.
	f.cfg.Limits.OperationMillis = operationMillis
	if f.cfg.Limits.AttemptMillis != 5000 {
		t.Fatal("repair fixture requires five-second request limits")
	}
	f.endpoint(t, nil)
	push, pull := f.rules()
	push.Repair = true
	pull.Repair = true
	f.replicationConfig(t, 0, 1, push)
	f.replicationConfig(t, 1, 1, push, pull)
	f.replicationConfig(t, 2, 1, pull)
	stopB := start(t, f.nodes[1])
	stopA := start(t, f.nodes[0])
	stopC := start(t, f.nodes[2])
	originalA, originalC := push.Job(f.domain.Trust, f.generation), pull.Job(f.domain.Trust, f.generation)
	// C discovers the generation after B publishes A's push.
	waitRepairReceipt(t, f.nodes[0], originalA.Operation, "baseline A to B")
	waitRepairReceipt(t, f.nodes[2], originalC.Operation, "baseline B to C")
	beforeA, e := f.nodes[0].Status(context.Background())
	must(t, e)
	beforeC, e := f.nodes[2].Status(context.Background())
	must(t, e)
	stopA()
	stopC()
	stopB()
	bNeed := damage(t, f, 1)
	cNeed := damage(t, f, 2)
	// The relay alone listens. Both endpoints still initiate their own HTTPS
	// connections; no control publication or reverse network route is added.
	stopB = start(t, f.nodes[1])
	defer stopB()
	stopA = start(t, f.nodes[0])
	defer stopA()
	stopC = start(t, f.nodes[2])
	defer stopC()
	repairedA := push.RepairJob(f.domain.Trust, bNeed.Generation, bNeed.Token)
	repairedC := pull.RepairJob(f.domain.Trust, cNeed.Generation, cNeed.Token)
	// C pulls its repair from B after A repairs B's copy.
	waitRepairReceipt(t, f.nodes[0], repairedA.Operation, "repair A to B")
	waitRepairReceipt(t, f.nodes[2], repairedC.Operation, "repair B to C")
	afterA, e := f.nodes[0].Status(context.Background())
	must(t, e)
	afterC, e := f.nodes[2].Status(context.Background())
	must(t, e)
	for _, pair := range [][2]JobState{{beforeA.Jobs[originalA.Operation], afterA.Jobs[originalA.Operation]}, {beforeC.Jobs[originalC.Operation], afterC.Jobs[originalC.Operation]}} {
		a, _ := json.Marshal(pair[0])
		b, _ := json.Marshal(pair[1])
		if !bytes.Equal(a, b) {
			t.Fatalf("automatic repair changed a settled job (kind=%s binding=%t attempts=%t receipt=%t timestamp=%t)", pair[0].Job.Kind, pair[0].Binding != pair[1].Binding, pair[0].Attempts != pair[1].Attempts, !bytes.Equal(pair[0].Receipt, pair[1].Receipt), pair[0].UpdatedUnix != pair[1].UpdatedUnix)
		}
	}
	stopA()
	stopC()
	stopB()
	for _, index := range []int{1, 2} {
		dir := filepath.Join(DomainDirectory(f.nodes[index].dir, f.domain.Trust), "replica")
		r, e := generation.Open(dir, f.domain.Trust, false)
		must(t, e)
		must(t, r.VerifyComplete(context.Background(), f.generation))
		journal, e := r.Integrity(context.Background())
		must(t, e)
		must(t, r.Close())
		repairs, damages := journal.Repairs, journal.Damage
		if catalog {
			repairs, damages = journal.CatalogRepairs, journal.CatalogDamage
		}
		if len(repairs) != 1 || len(damages) != 0 {
			t.Fatal("automatic repair has no durable quarantine", journal)
		}
		out := filepath.Join(f.base, "repaired-recovery-"+f.cfg.Nodes[index].ID)
		_, e = generation.RecoverMaterialized(context.Background(), dir, f.generation, f.domain.Trust, f.dataOwner, generation.RecoverySelection{}, out)
		must(t, e)
		got, e := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
		must(t, e)
		if !bytes.Equal(got, f.content) {
			t.Fatal("automatic repair restore differs")
		}
	}
}

// Each dependent transfer gets its own observation window. Keep the polls
// sparse and bound contention on the same journal the workers are updating.
// A committed transfer can still be releasing a hold. Its outer result
// legitimately changes exactly once when that release is acknowledged.
// Compare the entire original job byte for byte only after this boundary.
func stableRepairReceipt(job JobState, operation string) bool {
	var proof peer.Result
	return job.Phase == "COMPLETE" && job.Job.Operation == operation && job.Job.Generation != "" &&
		json.Unmarshal(job.Receipt, &proof) == nil && !proof.CleanupPending &&
		proof.Receipt.Generation == job.Job.Generation && proof.Receipt.Operation == operation
}

func waitRepairReceipt(t *testing.T, w *Worker, operation, stage string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()

	phase := "UNOBSERVED"
	var last JobState
	unavailable := 0
	for {
		sample, stop := context.WithTimeout(ctx, 25*time.Millisecond)
		status, err := w.Status(sample)
		stop()
		if err != nil {
			unavailable++
		} else {
			job, found := status.Jobs[operation]
			last = job
			phase = "ABSENT"
			if found {
				phase = job.Phase
				if stableRepairReceipt(job, operation) {
					return
				}
				if phase == "COMPLETE" {
					phase = "AWAITING_SETTLED_RECEIPT"
				}
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s receipt missing: last phase=%s attempts=%d code=%q unavailable polls=%d",
				stage, phase, last.Attempts, last.ErrorCode, unavailable)
		case <-poll.C:
		}
	}
}

func TestIntegrityRepairNeedsRequiresExactCurrentPushDelegation(t *testing.T) {
	f := newFixture(t)
	server := f.endpoint(t, nil)
	push, pull := f.rules()
	push.Repair = true
	pull.Repair = true
	f.replicationConfig(t, 0, 1, push)
	f.replicationConfig(t, 1, 1, push, pull)
	stop := start(t, f.nodes[1])
	defer stop()
	wait(t, func() bool { f.nodes[1].mu.Lock(); defer f.nodes[1].mu.Unlock(); return f.nodes[1].active != nil })
	request := func(index int, rule control.Replication, suffix string) int {
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.ca.pool, Certificates: []tls.Certificate{f.nodes[index].cert}}}}
		defer client.CloseIdleConnections()
		req, e := http.NewRequest(http.MethodGet, server.URL+"/v1/"+f.domain.Trust.Domain+"/repair-needs"+suffix, nil)
		must(t, e)
		req.Header.Set("Outpost-Replication", rule.ID(f.domain.Trust))
		req.Header.Set("Outpost-Required-Revision", "1")
		res, e := client.Do(req)
		must(t, e)
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	if code := request(0, push, ""); code != 200 {
		t.Fatal("authorized sender cannot discover repair", code)
	}
	for _, code := range []int{request(2, push, ""), request(2, pull, ""), request(0, push, "?extra=1")} {
		if code != 403 {
			t.Fatal("reverse/foreign/query repair metadata allowed", code)
		}
	}
	noRepair := push
	noRepair.Repair = false
	f.replicationConfig(t, 1, 2, noRepair, pull)
	wait(t, func() bool {
		f.nodes[1].mu.Lock()
		defer f.nodes[1].mu.Unlock()
		return f.nodes[1].active != nil && f.nodes[1].active.cfg.Revision == 2
	})
	if code := request(0, push, ""); code != 403 {
		t.Fatal("withdrawn repair metadata allowed", code)
	}
	if code := request(0, noRepair, ""); code != 403 {
		t.Fatal("ordinary replication granted repair metadata", code)
	}
}
