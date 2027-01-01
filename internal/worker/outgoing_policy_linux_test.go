package worker

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func seedAcceptedPeerGeneration(t *testing.T, ctx context.Context, f *fixture, receiveView *view) {
	t.Helper()
	trust := f.domain.Trust
	donor, err := generation.Open(filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica"), trust, false)
	must(t, err)
	defer func() { must(t, donor.Close()) }()
	catalog, err := donor.Catalog(ctx, f.generation)
	must(t, err)
	receiverReplica := receiveView.domains[trust.Domain].replica
	id, err := receiverReplica.Receive(ctx, catalog, func(ref generation.Object) ([]byte, error) {
		return donor.ReadObject(ctx, f.generation, ref)
	})
	must(t, err)
	if id != f.generation {
		t.Fatal("receiver seed did not preserve the generation")
	}
}

func TestOutgoingPeerRequestsRecheckDurablePolicyBeforeRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	f := newFixture(t)
	sender, receiver := f.nodes[2], f.nodes[1]
	_, pull := f.rules()
	trust := f.domain.Trust
	job := pull.Job(trust, f.generation)
	f.cfg.Limits.PollSeconds = 3600
	f.cfg.Limits.AttemptMillis = 30000
	updater, err := Open(Options{
		Directory: sender.dir, Node: sender.node, Owner: sender.owner, Certificate: sender.cert, Roots: f.ca.pool,
	})
	must(t, err)
	t.Cleanup(func() { must(t, updater.Close()) })

	var requests atomic.Int32
	var firstInventorySeen, revokeOnLease atomic.Bool
	initialInventory := make(chan struct{})
	committed := make(chan error, 1)
	var replacement []byte
	inventoryPath := "/v1/" + trust.Domain + "/inventory"
	leasePath := "/v1/" + trust.Domain + "/generations/" + f.generation + "/lease"
	f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method == http.MethodPost && r.URL.Path == leasePath &&
				r.Header.Get("Outpost-Operation") == job.Operation && revokeOnLease.CompareAndSwap(true, false) {
				// Commit the replacement before the first retryable response
				// reaches the initiating client. The receiver continues to
				// honor v1 so a leaked retry would reach the wire.
				committed <- updater.Accept(r.Context(), replacement)
				http.Error(w, "retry", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
			if r.Method == http.MethodGet && r.URL.Path == inventoryPath && firstInventorySeen.CompareAndSwap(false, true) {
				close(initialInventory)
			}
		})
	})

	f.replicationConfig(t, 1, 1, pull)
	f.replicationConfig(t, 2, 1, pull)
	startAccepted := func(w *Worker) *view {
		t.Helper()
		cfg, err := w.cache.CurrentNow(ctx)
		must(t, err)
		active, err := w.start(ctx, cfg)
		must(t, err)
		t.Cleanup(func() { must(t, w.stop(active)) })
		return active
	}
	receiveView := startAccepted(receiver)
	sendView := startAccepted(sender)
	select {
	case <-initialInventory:
	case <-ctx.Done():
		t.Fatal("automatic discovery did not read the initial empty receiver")
	}
	if requests.Load() != 1 {
		t.Fatal("empty inventory left unexpected background peer traffic")
	}

	// Seed trusted material only after the actual background inventory
	// response is complete, so no automatic transfer competes with the probe.
	seedAcceptedPeerGeneration(t, ctx, f, receiveView)

	domain, ok := sendView.cfg.DomainByID(trust.Domain)
	if !ok {
		t.Fatal("accepted sender policy did not include the test domain")
	}
	local := sendView.domains[trust.Domain]
	client, err := sender.transferClient(sendView, domain, job, local)
	must(t, err)
	defer client.Close()
	raw, err := sender.discoveryRequest(ctx, sendView, pull, "inventory")
	must(t, err)
	var list inventoryReply
	must(t, storage.Decode(raw, &list, maxInventory))
	if list.Rule != pull.ID(trust) || len(list.Generations) != 1 || list.Generations[0].Generation != f.generation {
		t.Fatal("authorized discovery did not read the expected generation")
	}
	got, err := client.Pull(ctx, job.Operation, job.Generation, local.replica)
	must(t, err)
	if got.Receipt.Generation != job.Generation || got.Receipt.Operation != job.Operation {
		t.Fatal("authorized transfer did not return the expected receipt")
	}

	next := sendView.cfg
	next.Revision++
	next.Replication = nil
	domain.Placement.Edges = nil
	next.Domains = []control.Domain{domain}
	replacement, err = control.Sign(next, f.owner)
	must(t, err)
	before := requests.Load()
	revokeOnLease.Store(true)
	failed, err := client.Pull(ctx, job.Operation, job.Generation, local.replica)
	if err == nil || failed.Receipt != (peer.Receipt{}) || failed.TargetReceipt != nil {
		t.Fatal("withdrawn transfer returned a receipt or did not fail")
	}
	select {
	case err := <-committed:
		must(t, err)
	default:
		t.Fatal("the first lease did not reach the receiver and commit v2")
	}
	if requests.Load() != before+1 {
		t.Fatalf("the old transfer retried on the wire after durable withdrawal: %d requests", requests.Load()-before)
	}
	stored, err := sender.cache.Raw(ctx)
	must(t, err)
	sender.mu.Lock()
	stillFirst := sender.active == sendView && sendView.cfg.Revision == 1
	sender.mu.Unlock()
	if !stillFirst || !bytes.Equal(stored, replacement) || ctx.Err() != nil {
		t.Fatal("stale sender view or durable withdrawal was not established")
	}
	if _, err := client.Pull(ctx, job.Operation, job.Generation, local.replica); err == nil {
		t.Fatal("old client accepted a new attempt after withdrawal")
	}
	if data, err := sender.discoveryRequest(ctx, sendView, pull, "inventory"); err == nil || len(data) != 0 {
		t.Fatal("old discovery route accepted a new request after withdrawal")
	}
	if requests.Load() != before+1 || ctx.Err() != nil {
		t.Fatal("withdrawn transfer or discovery touched the receiver")
	}
}
