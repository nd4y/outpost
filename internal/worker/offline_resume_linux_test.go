package worker

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
)

func TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	source, target := f.nodes[0], f.nodes[1]
	push, _ := f.jobs()
	f.cfg.Limits.AttemptMillis = 30000

	// Stop the sender after every object was admitted but before publication.
	// During restart, the same endpoint presents another CA-valid identity.
	other, otherID := f.ca.node(t)
	otherTLS, err := control.ServerTLS(other, f.ca.pool, otherID)
	must(t, err)
	receiver, err := target.HTTPServer()
	must(t, err)
	var interrupted, substitute atomic.Bool
	var unknownHandshakes, unknownRequests atomic.Int32
	reached, canceled := make(chan struct{}), make(chan struct{})
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if substitute.Load() {
			unknownRequests.Add(1)
			http.Error(w, "unexpected recipient", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete") &&
			r.Header.Get("Outpost-Operation") == push.Operation && interrupted.CompareAndSwap(false, true) {
			close(reached)
			select {
			case <-r.Context().Done():
				close(canceled)
			case <-time.After(30 * time.Second):
				http.Error(w, "interruption not observed", http.StatusGatewayTimeout)
			}
			return
		}
		receiver.Handler.ServeHTTP(w, r)
	}))
	endpoint.TLS = receiver.TLSConfig.Clone()
	endpoint.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if substitute.Load() {
			unknownHandshakes.Add(1)
			return otherTLS, nil
		}
		return nil, nil
	}
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.cfg.Nodes[1].Endpoint = endpoint.URL
	f.config(t, 1, []control.Job{push})
	stopTarget := start(t, target)
	wait(t, func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		return target.active != nil
	})

	// The sender starts with an empty cache. Only the mTLS control plane
	// supplies its signed job, and that listener stays closed after the cut.
	cfg := f.cfg
	cfg.Node, cfg.Domains, cfg.Jobs = source.node, []control.Domain{f.domain}, []control.Job{push}
	signed, err := control.Sign(cfg, f.owner)
	must(t, err)
	cert, centerID := f.ca.node(t)
	center := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/config/"+source.node ||
			peer.Identity(r.TLS.PeerCertificates[0]) != source.node {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signed)
	}))
	center.TLS, err = control.ServerTLS(cert, f.ca.pool, centerID)
	must(t, err)
	center.StartTLS()
	t.Cleanup(center.Close)
	newFetcher := func() *control.Fetcher {
		t.Helper()
		fetcher, err := control.NewFetcher(center.URL, centerID, source.node, source.cert, f.ca.pool, 5*time.Second)
		must(t, err)
		t.Cleanup(fetcher.Close)
		return fetcher
	}
	source.fetcher = newFetcher()
	stopSource := start(t, source)
	select {
	case <-reached:
	case <-time.After(30 * time.Second):
		t.Fatal("sender never reached the publication boundary")
	}
	center.Close()
	stopSource()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("stopped worker left its publication request active")
	}
	must(t, source.Close())
	substitute.Store(true)

	resumed, err := Open(Options{
		Directory: source.dir, Node: source.node, Certificate: source.cert,
		Owner: source.owner, Roots: source.roots, Fetcher: newFetcher(),
	})
	must(t, err)
	t.Cleanup(func() { _ = resumed.Close() })
	cached, err := resumed.cache.Raw(ctx)
	must(t, err)
	if !bytes.Equal(cached, signed) {
		t.Fatal("restart lost the exact signed configuration")
	}
	job := func() JobState {
		t.Helper()
		s, err := resumed.Status(ctx)
		must(t, err)
		j := s.Jobs[push.Operation]
		if s.Revision != cfg.Revision || len(s.Jobs) != 1 || j.Binding != binding(push) || j.Job.Generation != f.generation {
			t.Fatal("queued operation was lost or rebound")
		}
		return j
	}
	replicaState := func(w *Worker) generation.Status {
		t.Helper()
		r, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
		must(t, err)
		defer r.Close()
		s, err := r.Status(ctx)
		must(t, err)
		return s
	}
	queued := job()
	if queued.Phase != "QUEUED" || queued.Attempts != 1 || len(queued.Receipt) != 0 {
		t.Fatalf("interrupted job: phase=%s attempts=%d", queued.Phase, queued.Attempts)
	}
	sender := replicaState(resumed)
	if sender.LatestComplete != f.generation || len(sender.Pins) != 1 {
		t.Fatal("source generation or its transfer pin lost during restart")
	}
	var pin string
	for id, p := range sender.Pins {
		if p.Kind == "generation" && p.Generation == f.generation {
			pin = id
		}
	}
	staged := replicaState(target)
	if pin == "" || staged.LatestComplete != "" || len(staged.Receiving) != 1 || staged.Receiving[0] != f.generation {
		t.Fatal("missing source protection or prematurely published receiver")
	}

	stopResumed := start(t, resumed)
	wait(t, func() bool { return job().Phase == "RETRY_WAIT" })
	failed := job()
	if unknownHandshakes.Load() == 0 || unknownRequests.Load() != 0 ||
		failed.Attempts <= queued.Attempts || len(failed.Receipt) != 0 {
		t.Fatal("unknown recipient was not refused before HTTP delivery")
	}
	if replicaState(resumed).Pins[pin] != sender.Pins[pin] {
		t.Fatal("failed transfer released the original source pin")
	}
	substitute.Store(false)
	waitFor(t, 30*time.Second, func() bool { return complete(resumed, push.Operation) })
	stopResumed()
	stopTarget()
	endpoint.Close()
	done := job()
	var result peer.Result
	must(t, json.Unmarshal(done.Receipt, &result))
	if done.Phase != "COMPLETE" || done.Attempts <= failed.Attempts || result.TargetReceipt == nil ||
		result.TargetReceipt.Target != target.node || result.TargetReceipt.Verification != "target-window-read" ||
		result.TargetReceipt.Operation != push.Operation || result.TargetReceipt.Generation != f.generation ||
		result.Receipt.Verification != "client-full-readback" || result.Counters.ReadbackBytes == 0 ||
		result.Counters.ObjectBytesSubmitted != 0 || result.CleanupPending || len(replicaState(resumed).Pins) != 0 {
		t.Fatal("retry must verify the original operation, reuse staged objects and release its pin")
	}

	// No worker or control endpoint is running. Export only from the receiver.
	local, err := generation.Open(filepath.Join(DomainDirectory(target.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	defer local.Close()
	kit := filepath.Join(f.base, "offline-kit")
	must(t, local.ExportKit(ctx, f.generation, f.version, kit))
	owner := f.dataOwner
	owner.SigningKey = nil
	reader, err := filekit.OpenStore(kit, owner, false)
	must(t, err)
	defer reader.Close()
	out := filepath.Join(f.base, "offline-restore")
	_, err = reader.Restore(ctx, f.version, out)
	must(t, err)
	got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(got, f.content) {
		t.Fatal("offline receiver restore differs")
	}
}
