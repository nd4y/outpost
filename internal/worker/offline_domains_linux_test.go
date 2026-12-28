package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Share the transport and placement but seal an independent second domain.
func secondOfflinePush(t *testing.T, f *fixture) (control.Domain, control.Job) {
	t.Helper()
	ctx := t.Context()
	owner, err := filekit.NewOwner()
	must(t, err)
	d := f.domain
	d.Trust.Domain, d.Placement.Domain = owner.Domain, owner.Domain
	d.Trust.Repository = storage.Hash([]byte("second-offline-repository"))
	writer, signing := key(t)
	d.Trust.Writer = writer
	d.Trust.Maintenance, _ = key(t)
	d.Planner, _ = key(t)
	store, err := filekit.OpenStore(filepath.Join(f.base, "second-kit"), owner, true)
	must(t, err)
	defer store.Close()
	version, err := store.Backup(ctx, filepath.Join(f.base, "input"), filekit.BackupOptions{Names: []string{"second.bin"}})
	must(t, err)
	path := filepath.Join(DomainDirectory(f.nodes[0].dir, d.Trust), "replica")
	must(t, os.MkdirAll(path, 0700))
	replica, err := generation.Open(path, d.Trust, true)
	must(t, err)
	defer replica.Close()
	push, _ := f.jobs()
	push.Operation = storage.Hash([]byte("second-offline-push"))
	push.Domain = d.Trust.Domain
	push.Generation, err = generation.Seal(ctx, store, []string{version.Version}, replica, generation.Catalog{
		Format: generation.Format, Domain: d.Trust.Domain, Repository: d.Trust.Repository,
		Epoch: d.Trust.Epoch, Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat,
	}, signing)
	must(t, err)
	return d, push
}

func TestWorkerOfflineDomainExpiryKeepsQueuedPushAndIndependentRestore(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	source, target := f.nodes[0], f.nodes[1]
	first, _ := f.jobs()
	other, second := secondOfflinePush(t, f)
	// One slot makes the first request a barrier for the second durable job.
	f.cfg.Limits.Parallel = 1
	f.cfg.Limits.AttemptMillis = 60000
	reached, disconnected := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	var firstRequests atomic.Int64
	f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Outpost-Operation") == first.Operation {
				firstRequests.Add(1)
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete") && held.CompareAndSwap(false, true) {
					if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, generation.MaxCatalog)); err != nil {
						http.Error(w, "unexpected body", http.StatusBadRequest)
						return
					}
					close(reached)
					select {
					case <-r.Context().Done():
						close(disconnected)
					case <-ctx.Done():
					}
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	policy := func(w *Worker, revision uint64, until int64) []byte {
		t.Helper()
		cfg := f.cfg
		cfg.Node, cfg.Revision = w.node, revision
		cfg.Domains = []control.Domain{f.domain, other}
		cfg.Domains[0].OfflineUntilUnix = until
		cfg.Jobs = []control.Job{first, second}
		raw, err := control.Sign(cfg, f.owner)
		must(t, err)
		return raw
	}
	// The receiver would accept either operation throughout this test.
	must(t, target.Accept(ctx, policy(target, 1, 0)))
	stopTarget := start(t, target)
	wait(t, func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		return target.active != nil
	})
	original := policy(source, 1, 0)
	must(t, source.Accept(ctx, original))
	stopSource := start(t, source)
	select {
	case <-reached:
	case <-time.After(45 * time.Second):
		t.Fatal("first push did not reach publication")
	}
	stopSource()
	select {
	case <-disconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("first publication remained in flight")
	}
	requests := firstRequests.Load()
	readJobs := func(w *Worker, revision uint64) (JobState, JobState) {
		t.Helper()
		state, err := w.Status(ctx)
		must(t, err)
		a, b := state.Jobs[first.Operation], state.Jobs[second.Operation]
		if state.Revision != revision || len(state.Jobs) != 2 || len(state.Rejected) != 0 ||
			a.Binding != binding(first) || b.Binding != binding(second) {
			t.Fatal("lost or rebound a cached operation")
		}
		return a, b
	}
	pending, queued := readJobs(source, 1)
	if pending.Phase != "QUEUED" || pending.Attempts != 1 || len(pending.Receipt) != 0 ||
		queued.Phase != "QUEUED" || queued.Attempts != 0 || len(queued.Receipt) != 0 {
		t.Fatal("interruption did not leave two resumable jobs")
	}
	openLocal := func() *generation.Replica {
		t.Helper()
		local, err := generation.Open(filepath.Join(DomainDirectory(source.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
		must(t, err)
		return local
	}
	local := openLocal()
	before, err := local.Status(ctx)
	must(t, err)
	must(t, local.Close())
	if before.LatestComplete != first.Generation || len(before.Pins) != 1 {
		t.Fatal("missing source generation or transfer pin")
	}
	for _, pin := range before.Pins {
		if pin.Kind != "generation" || pin.Generation != first.Generation {
			t.Fatal("unrelated pin")
		}
	}

	// Shorten only the first grant while stopped. No fetcher or control service
	// supplies the policy or either job when the worker restarts.
	until := time.Now().Unix() + 1
	cached := policy(source, 2, until)
	must(t, source.Accept(ctx, cached))
	wait(t, func() bool { return time.Now().Unix() >= until })
	reopened, err := Open(Options{
		Directory: source.dir, Node: source.node, Owner: source.owner,
		Certificate: source.cert, Roots: f.ca.pool,
	})
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	stopReopened := start(t, reopened)
	waitFor(t, 90*time.Second, func() bool { return complete(reopened, second.Operation) })
	if !errors.Is(reopened.Accept(ctx, original), control.ErrRollback) ||
		!errors.Is(reopened.Accept(ctx, policy(source, 2, 0)), control.ErrRollback) {
		t.Fatal("stale or conflicting signed policy reopened an expired domain")
	}
	raw, err := reopened.cache.Raw(ctx)
	must(t, err)
	if !bytes.Equal(raw, cached) {
		t.Fatal("cached policy changed during offline restart")
	}
	checkExpiry := func() JobState {
		t.Helper()
		a, b := readJobs(reopened, 2)
		if a.Phase != pending.Phase || a.Attempts != pending.Attempts || len(a.Receipt) != 0 ||
			firstRequests.Load() != requests || b.Phase != "COMPLETE" || b.Attempts != 1 || len(b.Receipt) == 0 {
			t.Fatal("expired domain was retried or prevented the other domain from finishing")
		}
		return b
	}
	finished := checkExpiry()
	local = openLocal()
	defer local.Close()
	after, err := local.Status(ctx)
	must(t, err)
	if after.LatestComplete != first.Generation || !maps.Equal(before.Pins, after.Pins) {
		t.Fatal("expiry changed the source generation or transfer pin")
	}
	kit := filepath.Join(f.base, "expired-domain-kit")
	must(t, local.ExportKit(ctx, first.Generation, f.version, kit))
	readerOwner := f.dataOwner
	readerOwner.SigningKey = nil
	reader, err := filekit.OpenStore(kit, readerOwner, false)
	must(t, err)
	defer reader.Close()
	out := filepath.Join(f.base, "expired-domain-restore")
	_, err = reader.Restore(ctx, f.version, out)
	must(t, err)
	got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(got, f.content) {
		t.Fatal("domain expiry changed the independently restored bytes")
	}
	checkExpiry()

	must(t, reopened.Accept(ctx, policy(source, 3, 0)))
	waitFor(t, 90*time.Second, func() bool { return complete(reopened, first.Operation) })
	stopReopened()
	stopTarget()
	a, b := readJobs(reopened, 3)
	if a.Phase != "COMPLETE" || a.Attempts != pending.Attempts+1 || firstRequests.Load() <= requests ||
		b.Phase != "COMPLETE" || b.Attempts != finished.Attempts || !bytes.Equal(b.Receipt, finished.Receipt) {
		t.Fatal("renewal lost the interrupted job or replayed the independent one")
	}
	for _, job := range []JobState{a, b} {
		var result peer.Result
		must(t, json.Unmarshal(job.Receipt, &result))
		if result.TargetReceipt == nil || result.TargetReceipt.Verification != "target-window-read" ||
			result.Receipt.Verification != "client-full-readback" || result.Counters.ReadbackBytes == 0 || result.CleanupPending {
			t.Fatal("missing end-to-end verification")
		}
		for _, receipt := range []peer.Receipt{result.Receipt, *result.TargetReceipt} {
			if receipt.Operation != job.Job.Operation || receipt.Generation != job.Job.Generation ||
				receipt.CatalogDigest != job.Job.Generation || receipt.Target != target.node {
				t.Fatal("cross-domain receipt mismatch")
			}
		}
	}
	done, err := local.Status(ctx)
	must(t, err)
	if len(done.Pins) != 0 || done.LatestComplete != first.Generation {
		t.Fatal("renewed push did not release its source pin on completion")
	}
}
