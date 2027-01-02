package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/volume"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerReceiptRecoveryUsesCurrentPlacementLeaseAndBudget(t *testing.T) {
	testReceiptRecoveryLease(t, 6*time.Second, 5*time.Second)
}

func TestWorkerReceiptRecoveryWithExtendedPublicationLease(t *testing.T) {
	testReceiptRecoveryLease(t, 45*time.Second, 20*time.Second)
}

func testReceiptRecoveryLease(t *testing.T, lease, request time.Duration) {
	t.Helper()
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = request.Milliseconds()
	server := f.endpoint(t, nil)
	w := f.nodes[1]
	ctx := context.Background()
	owner := f.owner.Public().(ed25519.PublicKey)
	f.cfg.ExpiresUnix = time.Now().Add(lease).Unix()
	a := ingress.Authority{Format: ingress.AuthorityFormat, Tenant: storage.Hash([]byte("tenant")), Profile: storage.Hash([]byte("profile")), Source: f.nodes[0].node, Ingress: w.node, Revision: 1, NotBefore: f.cfg.NotBefore, ExpiresUnix: f.cfg.ExpiresUnix, Trust: f.domain.Trust, MaxBytes: 32 << 20, MaxObjects: 64}
	araw, e := ingress.SignAuthority(a, f.owner)
	must(t, e)
	f.cfg.Ingress = []json.RawMessage{araw}
	f.config(t, 1, nil)
	var interrupted atomic.Bool
	w.Fault = func(point string) error {
		if point == "capture-replica-complete" {
			interrupted.Store(true)
			return errors.New("publication before receipt")
		}
		return nil
	}
	stop := start(t, w)
	wait(t, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.active != nil })
	i := ingress.Intent{Format: ingress.IntentFormat, Operation: storage.Hash([]byte("settlement-operation")), Authority: storage.Hash(araw), Tenant: a.Tenant, Profile: a.Profile, Source: a.Source, Ingress: a.Ingress, Domain: a.Trust.Domain, Repository: a.Trust.Repository, Epoch: 1, Sequence: 1, Policy: 1, SnapshotUnix: time.Now().Unix(), NotBefore: a.NotBefore, ExpiresUnix: a.ExpiresUnix, MaxBytes: a.MaxBytes, MaxObjects: a.MaxObjects}
	iraw, e := ingress.SignIntent(i, araw, owner, f.writer, time.Now())
	must(t, e)
	limits := peer.Limits{Concurrency: 1, Timeout: request, Attempts: 1}
	client, e := ingress.NewClient(server.URL, araw, iraw, owner, f.nodes[0].cert, f.ca.pool, limits)
	must(t, e)
	defer client.Close()
	must(t, client.Begin(ctx))
	s, e := filekit.OpenStreamingStore(filepath.Join(f.base, "settlement-cache"), f.dataOwner, true, client)
	must(t, e)
	defer s.Close()
	version, e := s.Backup(ctx, filepath.Join(f.base, "input"), filekit.BackupOptions{Names: []string{"dataset/data"}})
	must(t, e)
	raw, roots, e := generation.BuildCatalog(ctx, s, []string{version.Version}, generation.Catalog{Format: generation.Format, Domain: i.Domain, Repository: i.Repository, Epoch: i.Epoch, Sequence: i.Sequence, SnapshotUnix: i.SnapshotUnix, Policy: i.Policy}, f.writer)
	must(t, e)
	for id, b := range roots {
		_, e = client.Write(ctx, filekit.Object{ID: id, Bytes: len(b)}, b)
		must(t, e)
	}

	_, _, e = client.FinishStep(ctx, raw)
	stop()
	if e == nil || !interrupted.Load() {
		t.Fatal("expected interruption after a durable replica and before the receipt", e)
	}
	w.Fault = nil
	id := storage.Hash(raw)
	path := filepath.Join(DomainDirectory(w.dir, a.Trust), "ingress/current/state/session.json")
	before, e := os.ReadFile(path)
	must(t, e)
	time.Sleep(time.Until(time.Unix(a.ExpiresUnix, 0)) + 30*time.Millisecond)
	grant := ingress.ReceiptRecovery{Format: ingress.ReceiptRecoveryFormat, ID: storage.Hash([]byte("fresh local recovery")), Authority: storage.Hash(araw), Intent: storage.Hash(iraw), Operation: i.Operation, Source: i.Source, Ingress: i.Ingress, Tenant: i.Tenant, Domain: i.Domain, Repository: i.Repository, Epoch: i.Epoch, Generation: id, NotBefore: time.Now().Unix(), ExpiresUnix: time.Now().Unix() + 300}
	graw, e := ingress.SignReceiptRecovery(grant, araw, iraw, f.owner, time.Now())
	must(t, e)
	item := ingress.ReceiptRecoveryAdmission{Authority: araw, Intent: iraw, Grant: graw}
	if _, e = w.RecoverIngressReceipt(ctx, i.Domain, item); e == nil {
		t.Fatal("expired receiver policy authorized repair")
	}
	after, e := os.ReadFile(path)
	must(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("expired policy changed session")
	}
	f.cfg.Revision, f.cfg.NotBefore, f.cfg.ExpiresUnix = 2, grant.NotBefore, grant.ExpiresUnix
	f.cfg.Ingress = nil
	f.config(t, 1, nil)
	stop = start(t, w)
	wait(t, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.active != nil && w.active.cfg.Revision == 2 })
	if _, e = w.RecoverIngressReceipt(ctx, i.Domain, item); !errors.Is(e, ingress.ErrConflict) {
		t.Fatal("running worker admitted local repair", e)
	}
	stop()
	if _, e = w.RecoverIngressReceipt(ctx, storage.Hash([]byte("other domain")), item); !errors.Is(e, ErrDenied) {
		t.Fatal("wrong domain admitted", e)
	}
	edges := f.domain.Placement.Edges
	f.domain.Placement.Edges = nil
	f.cfg.Revision = 3
	f.config(t, 1, nil)
	if _, e = w.RecoverIngressReceipt(ctx, i.Domain, item); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked current placement admitted", e)
	}
	f.domain.Placement.Edges = edges
	f.cfg.Revision = 4
	f.config(t, 1, nil)
	budgetBefore, e := w.budget.Status(ctx)
	must(t, e)
	receipt, e := w.RecoverIngressReceipt(ctx, i.Domain, item)
	must(t, e)
	if receipt.Generation != id || receipt.VerifiedAt >= a.ExpiresUnix {
		t.Fatal("wrong recovered publication", receipt)
	}
	budgetAfter, e := w.budget.Status(ctx)
	must(t, e)
	if budgetAfter.Revision <= budgetBefore.Revision || len(budgetAfter.Pending) != 0 {
		t.Fatal("repair bypassed budget or left reservation")
	}
	again, e := w.RecoverIngressReceipt(ctx, i.Domain, item)
	must(t, e)
	if again != receipt {
		t.Fatal("repair replay differs")
	}
	out := filepath.Join(f.base, "receiver-repair-restored")
	_, e = generation.RecoverMaterialized(ctx, filepath.Join(DomainDirectory(w.dir, a.Trust), "replica"), id, a.Trust, f.dataOwner, generation.RecoverySelection{}, out)
	must(t, e)
	got, e := os.ReadFile(filepath.Join(out, "dataset/data"))
	must(t, e)
	if !bytes.Equal(got, f.content) {
		t.Fatal("repair changed restored file")
	}
}

func TestWorkerIngressVolumeLossBeforeReceipt(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	trust := f.domain.Trust
	donor, err := generation.Open(filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica"), trust, false)
	must(t, err)
	defer donor.Close()
	raw, err := donor.Catalog(ctx, f.generation)
	must(t, err)
	catalog, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	refs, err := generation.Dependencies(raw, trust)
	must(t, err)

	// Enroll B, keeping A as the source of the already sealed generation.
	receiver := *f
	receiver.nodes = f.nodes[1:]
	boot := boundBootstrapFixture(t, &receiver)
	w, closeFirst, err := boot.Open(true)
	must(t, err)
	closeFirst = sync.OnceFunc(closeFirst)
	t.Cleanup(closeFirst)
	f.nodes[1] = w
	var reopened atomic.Pointer[Worker]
	putStatus := make(chan int, 1)
	server := f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if current := reopened.Load(); current != nil {
				current.ServeHTTP(out, r)
				return
			}
			// A refused subsequent GET must not hide a successful catalog PUT.
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/catalog") {
				response := &bridgeInventoryResponse{ResponseWriter: out}
				next.ServeHTTP(response, r)
				select {
				case putStatus <- response.status:
				default:
					t.Error("unexpected second catalog PUT before restart")
				}
				return
			}
			next.ServeHTTP(out, r)
		})
	})
	a := ingress.Authority{
		Format: ingress.AuthorityFormat, Tenant: storage.Hash([]byte("tenant")), Profile: storage.Hash([]byte("profile")),
		Source: f.nodes[0].node, Ingress: w.node, Revision: 1, NotBefore: f.cfg.NotBefore, ExpiresUnix: f.cfg.ExpiresUnix,
		Trust: trust, MaxBytes: 32 << 20, MaxObjects: 64,
	}
	grant, err := ingress.SignAuthority(a, f.owner)
	must(t, err)
	f.cfg.Ingress = []json.RawMessage{grant}
	// Match the normal ingress fixture's per-request budget on a rotational disk.
	f.cfg.Limits.AttemptMillis = 60000
	f.config(t, 1, nil)
	marker := filepath.Join(boot.Volume.Root, volume.Sentinel)
	saved := filepath.Join(boot.Volume.Root, "saved-marker")
	w.Fault = func(point string) error {
		if point == "capture-replica-complete" {
			// The production volume check, not an injected error, must refuse the receipt.
			return os.Rename(marker, saved)
		}
		return nil
	}
	ready := func(worker *Worker) {
		wait(t, func() bool {
			worker.mu.Lock()
			defer worker.mu.Unlock()
			return worker.active != nil
		})
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- w.Run(runCtx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			t.Error("receiver failed to join")
		}
	})
	ready(w)
	i := ingress.Intent{
		Format: ingress.IntentFormat, Operation: storage.Hash([]byte("volume-loss-before-receipt")), Authority: storage.Hash(grant),
		Tenant: a.Tenant, Profile: a.Profile, Source: a.Source, Ingress: a.Ingress, Domain: trust.Domain, Repository: trust.Repository,
		Epoch: catalog.Epoch, Sequence: catalog.Sequence, Parent: catalog.Parent, Policy: catalog.Policy, SnapshotUnix: catalog.SnapshotUnix,
		NotBefore: a.NotBefore, ExpiresUnix: a.ExpiresUnix, MaxBytes: a.MaxBytes, MaxObjects: a.MaxObjects,
	}
	owner := f.owner.Public().(ed25519.PublicKey)
	intent, err := ingress.SignIntent(i, grant, owner, f.writer, time.Now())
	must(t, err)
	client, err := ingress.NewClient(server.URL, grant, intent, owner, f.nodes[0].cert, f.ca.pool, peer.Limits{Concurrency: 1, Timeout: 60 * time.Second, Attempts: 1})
	must(t, err)
	defer client.Close()
	must(t, client.Begin(ctx))
	for _, ref := range refs {
		data, err := donor.ReadObject(ctx, f.generation, ref)
		must(t, err)
		created, err := client.Write(ctx, filekit.Object{ID: ref.ID, Bytes: ref.Bytes}, data)
		must(t, err)
		if !created {
			t.Fatal("new capture reused an unstaged object")
		}
	}
	progress, receipt, err := client.FinishStep(ctx, raw)
	if !errors.Is(err, ingress.ErrUnavailable) || progress.Complete || receipt != nil {
		t.Fatal("volume loss did not withhold the receipt", err)
	}
	select {
	case code := <-putStatus:
		if code != http.StatusServiceUnavailable {
			t.Fatal("unexpected catalog PUT status", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no catalog PUT response")
	}
	select {
	case err = <-done:
		if !errors.Is(err, volume.ErrUnavailable) {
			t.Fatal("worker did not report volume loss", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("volume loss did not stop the worker")
	}
	if err = client.Begin(ctx); !errors.Is(err, ingress.ErrUnavailable) {
		t.Fatal("receiver accepted replay without the marker", err)
	}
	closeFirst()
	dir := DomainDirectory(boot.Directory, trust)
	path := filepath.Join(dir, "ingress/current/state/session.json")
	before, err := os.ReadFile(path)
	must(t, err)
	var session struct {
		Intent, Catalog json.RawMessage
		Complete        *bool
		Receipt         *ingress.Receipt
		CompletedAt     int64
		Acknowledged    bool
	}
	must(t, json.Unmarshal(before, &session))
	if !bytes.Equal(session.Intent, intent) || !bytes.Equal(session.Catalog, raw) || session.Complete == nil || *session.Complete ||
		session.Receipt != nil || session.CompletedAt != 0 || session.Acknowledged {
		t.Fatal("expected the original pending capture without a receipt")
	}
	if _, closeBad, err := boot.Open(false); !errors.Is(err, volume.ErrUnavailable) {
		if closeBad != nil {
			closeBad()
		}
		t.Fatal("unexpected reopen result without the marker", err)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed reopen changed the pending session")
	}

	must(t, os.Rename(saved, marker))
	current, shutdown, err := boot.Open(false)
	must(t, err)
	t.Cleanup(shutdown)
	reopened.Store(current)
	stop := start(t, current)
	ready(current)
	must(t, client.Begin(ctx))
	progress, receipt, err = client.FinishStep(ctx, raw)
	must(t, err)
	if !progress.Complete || receipt == nil || !client.ValidReceipt(*receipt) || receipt.Generation != f.generation || receipt.Operation != i.Operation {
		t.Fatal("replay did not settle the original capture")
	}
	checkBytes := func(out string) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
		must(t, err)
		if !bytes.Equal(got, f.content) {
			t.Fatal("restored bytes differ from the source")
		}
	}
	out := filepath.Join(f.base, "https-restored")
	_, err = generation.RecoverCatalog(ctx, f.generation, raw, trust, f.dataOwner, generation.RecoverySelection{}, func(ctx context.Context, ref generation.Object) ([]byte, error) {
		return client.Read(ctx, filekit.Object{ID: ref.ID, Bytes: ref.Bytes})
	}, out)
	must(t, err)
	checkBytes(out)
	// A already holds the sealed generation. Persist its verified receipt before ACK.
	checkpoint, err := statefile.Open(filepath.Join(f.base, "source-receipt"), ingress.MaxReceiptDocument, true)
	must(t, err)
	defer checkpoint.Close()
	encoded, err := json.Marshal(receipt)
	must(t, err)
	must(t, checkpoint.Write("receipt.json", encoded))
	ack, err := client.AcknowledgeStep(ctx, *receipt)
	must(t, err)
	if !ack.Clean || ack.Receipt != *receipt {
		t.Fatal("staging was not cleaned for the recovered receipt")
	}
	stop()
	out = filepath.Join(f.base, "offline-restored")
	_, err = generation.RecoverMaterialized(ctx, filepath.Join(dir, "replica"), f.generation, trust, f.dataOwner, generation.RecoverySelection{}, out)
	must(t, err)
	checkBytes(out)
}
