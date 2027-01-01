package worker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
)

// Both receivers have generation 1 before discovery. Each executor must see
// all three generations at once, so start the follower only after the bridge
// has acknowledged the entire PUSH backlog.
func TestWorkerAutonomousPeerCurrentFirstPushAndPull(t *testing.T) {
	f := newFixture(t)
	ctx, trust := t.Context(), f.domain.Trust
	f.cfg.Limits.Parallel, f.cfg.Limits.AttemptMillis = 1, 60000
	source, bridge, follower := f.nodes[0], f.nodes[1], f.nodes[2]
	dir := func(w *Worker) string { return filepath.Join(DomainDirectory(w.dir, trust), "replica") }
	data := [][]byte{f.content, []byte("retained middle version"), []byte("latest version")}
	ids := []string{f.generation}
	origin, err := generation.Open(dir(source), trust, false)
	must(t, err)
	raw, err := origin.Catalog(ctx, f.generation)
	must(t, err)
	for _, w := range []*Worker{bridge, follower} {
		must(t, os.MkdirAll(dir(w), 0700))
		r, err := generation.Open(dir(w), trust, true)
		must(t, err)
		id, err := r.Receive(ctx, raw, func(ref generation.Object) ([]byte, error) {
			return origin.ReadObject(ctx, f.generation, ref)
		})
		must(t, err)
		must(t, r.VerifyComplete(ctx, id))
		must(t, r.Close())
		if id != f.generation {
			t.Fatal("wrong initial generation")
		}
	}
	store, err := filekit.OpenStore(filepath.Join(f.base, "source-kit"), f.dataOwner, false)
	must(t, err)
	_, file, err := store.LoadVersion(f.version)
	must(t, err)
	input := filepath.Join(f.base, "input")
	previous := f.version
	for _, body := range data[1:] {
		must(t, os.WriteFile(input, body, 0640))
		version, err := store.Backup(ctx, input, filekit.BackupOptions{File: file.File, Previous: previous, Names: file.Names})
		must(t, err)
		id, err := generation.Seal(ctx, store, []string{version.Version}, origin, generation.Catalog{
			Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Sequence: uint64(len(ids) + 1), Parent: ids[len(ids)-1], SnapshotUnix: time.Now().Unix(),
			Policy: 1, KitFormat: generation.KitFormat,
		}, f.writer)
		must(t, err)
		ids = append(ids, id)
		previous = version.Version
	}
	must(t, store.Close())
	must(t, origin.Close())
	must(t, os.Remove(input))
	must(t, os.RemoveAll(filepath.Join(f.base, "source-kit")))

	// A repeated catalog request for generation 1 need not publish anything.
	// Observe the actual durable COMPLETE transitions under each replica lock.
	observe := func(w *Worker) <-chan string {
		published := make(chan string, 3)
		w.OnReplicaPublished = func(id string) {
			select {
			case published <- id:
			default:
			}
		}
		return published
	}
	pushed, pulled := observe(bridge), observe(follower)
	push, pull := f.rules()
	server := f.endpoint(t, nil)
	f.replicationConfig(t, 0, 1, push)
	f.replicationConfig(t, 1, 1, push, pull)
	f.replicationConfig(t, 2, 1, pull)
	stopBridge := start(t, bridge)
	waitFor(t, 90*time.Second, func() bool {
		bridge.mu.Lock()
		defer bridge.mu.Unlock()
		return bridge.active != nil
	})
	transfer := func(executor *Worker, rule control.Replication, published <-chan string) {
		t.Helper()
		stop := start(t, executor)
		waitFor(t, 90*time.Second, func() bool {
			s, err := executor.Status(ctx)
			must(t, err)
			for _, id := range ids {
				job := s.Jobs[rule.Job(trust, id).Operation]
				if job.Phase == "BLOCKED" {
					t.Fatalf("%s blocked: %s", rule.Mode, job.ErrorCode)
				}
				if job.Phase != "COMPLETE" {
					return false
				}
			}
			return true
		})
		stop()
		if len(published) != 2 || <-published != ids[2] || <-published != ids[1] {
			t.Fatalf("%s did not publish generation 3 before 2", rule.Mode)
		}
		discovery, err := executor.DiscoveryStatus(ctx)
		must(t, err)
		if route := discovery.Routes[rule.ID(trust)]; route.Phase != "DISCOVERED" || route.Generations != len(ids) {
			t.Fatalf("%s did not discover complete history", rule.Mode)
		}
		s, err := executor.Status(ctx)
		must(t, err)
		for _, id := range ids {
			op := rule.Job(trust, id).Operation
			var result peer.Result
			must(t, json.Unmarshal(s.Jobs[op].Receipt, &result))
			// A repeated PUSH still reads the remote copy back. Only bytes
			// submitted to (or fetched by) the receiving holder must be zero.
			if id == f.generation && (result.Counters.ObjectBytesSubmitted != 0 || result.Counters.ObjectBytesReceived != 0) {
				t.Fatalf("%s resent objects already present in generation 1", rule.Mode)
			}
			r := result.Receipt
			if r.Target != rule.To || r.Generation != id || r.CatalogDigest != id || r.Operation != op || r.ObservedUnix <= 0 {
				t.Fatalf("%s returned an unrelated receipt", rule.Mode)
			}
			if rule.Mode == "push" {
				target := result.TargetReceipt
				if r.Verification != "client-full-readback" || target == nil || target.Verification != "target-window-read" ||
					target.Target != rule.To || target.Generation != id || target.Operation != op {
					t.Fatal("incomplete PUSH proof")
				}
			} else if r.Verification != "local-window-read" {
				t.Fatal("incomplete PULL proof")
			}
		}
	}
	transfer(source, push, pushed)
	transfer(follower, pull, pulled)
	stopBridge()
	server.Close()

	for i, w := range []*Worker{bridge, follower} {
		r, err := generation.Open(dir(w), trust, false)
		must(t, err)
		state, err := r.Status(ctx)
		must(t, err)
		must(t, r.Close())
		if state.LatestComplete != ids[2] || state.HighestSequence != 3 || len(state.Complete) != 3 {
			t.Fatal("historical catch-up changed the latest generation or lost history")
		}
		for j, id := range ids {
			dst := filepath.Join(f.base, fmt.Sprintf("restore-%d-%d", i, j))
			receipt, err := generation.RecoverMaterialized(ctx, dir(w), id, trust, f.dataOwner, generation.RecoverySelection{}, dst)
			must(t, err)
			got, err := os.ReadFile(filepath.Join(dst, file.Names[0]))
			must(t, err)
			if !receipt.CheckpointMatch || receipt.Sequence != uint64(j+1) || !bytes.Equal(got, data[j]) {
				t.Fatalf("holder %d did not recover generation %d", i+1, j+1)
			}
		}
	}
}
