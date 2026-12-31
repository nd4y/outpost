package sourceagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestParallelIngressRetainsPrimaryReceiptWhileCompanionPublishes(t *testing.T) {
	x := newAsymmetricFixture(t, nil, make([]byte, 32<<10), false)
	a := x.f.a
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	must(t, a.Next(ctx))
	sealed := errors.New("stop at durable catalog")
	a.Fault = func(point string) error {
		if point == "source-catalog-durable" {
			return sealed
		}
		return nil
	}
	if err := a.Run(ctx); !errors.Is(err, sealed) {
		t.Fatal("capture did not seal", err)
	}
	a.Fault = nil
	state, err := a.load()
	must(t, err)
	job, closeJob, err := a.openJobMode(ctx, state, true, nil)
	must(t, err)
	transfer, err := job.SealedTransfer(ctx)
	closeJob()
	must(t, err)
	if transfer == nil {
		t.Fatal("missing sealed catalog")
	}
	raw := transfer.Catalog
	id := storage.Hash(raw)
	refs, err := generation.Dependencies(raw, a.grant.Trust)
	must(t, err)
	if len(refs) < 2 {
		t.Fatal("need at least two publication steps")
	}

	// Observe the actual workers on dedicated mTLS listeners so that only
	// calls from this publication attempt enter the counters.
	var wire [2]struct {
		calls, pending, readbacks atomic.Int64
		receipt                   atomic.Pointer[ingress.Receipt]
	}
	var endpoint [2]string
	for n, cert := range []tls.Certificate{x.f.destination, x.f.replicaCertificate} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen := &wire[n]
			seen.calls.Add(1)
			rec := httptest.NewRecorder()
			x.workers[n].ServeHTTP(droppedCaptureReply{ResponseRecorder: rec, wire: w}, r)
			if strings.HasSuffix(r.URL.Path, "/catalog") {
				switch {
				case r.Method == http.MethodPut && rec.Code == http.StatusAccepted:
					seen.pending.Add(1)
				case r.Method == http.MethodPut && rec.Code == http.StatusOK:
					var reply struct{ Receipt *ingress.Receipt }
					if json.Unmarshal(rec.Body.Bytes(), &reply) == nil {
						seen.receipt.Store(reply.Receipt)
					}
				case r.Method == http.MethodGet && rec.Code == http.StatusOK && bytes.Equal(rec.Body.Bytes(), raw):
					seen.readbacks.Add(1)
				}
			}
			for key, values := range rec.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}))
		server.TLS, err = peer.AuthenticatedServerTLS(cert, x.f.roots, x.ids[n])
		must(t, err)
		server.StartTLS()
		t.Cleanup(server.Close)
		endpoint[n] = server.URL
	}
	intent, err := a.stateIntent(state)
	must(t, err)
	primary, err := ingress.NewClient(endpoint[0], a.intentAuthority(state), state.Intent, a.b.Local.Owner, a.cert, a.roots, sourceFixtureLimits)
	must(t, err)
	_, prefix := a.capturePaths(state, intent.Operation, intent.Ingress)
	sink, err := a.openParallelSink(intent, prefix, a.companion.Ingress, endpoint[1], a.companionAuthority, primary, sourceFixtureLimits, false, false, nil)
	if err != nil {
		primary.Close()
		t.Fatal(err)
	}
	defer sink.Close()

	// Staged receivers verify one dependency per request. Advance only A's
	// durable cursor, leaving its final step for the pair.
	for range len(refs) - 1 {
		step, r, e := primary.FinishStep(ctx, raw)
		must(t, e)
		if r != nil || step.Complete {
			t.Fatal("primary finished before paired publication")
		}
	}
	first, receipt, err := sink.FinishStep(ctx, raw)
	must(t, err)
	original := wire[0].receipt.Load()
	if !first.Complete || first.Generation != id || first.VerifiedObjects != len(refs) ||
		original == nil || !primary.ValidReceipt(*original) || original.Generation != id ||
		wire[0].calls.Load() != int64(len(refs)+1) || wire[0].readbacks.Load() != 1 ||
		wire[1].pending.Load() != 1 || wire[1].calls.Load() != 1 || receipt != nil {
		t.Fatal("expected a verified primary, HTTP 202 from companion and no pair receipt")
	}
	if _, err := sink.loadReceipt(id); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("companion receipt present before publication", err)
	}
	// A second signed catalog with the same intent and dependencies must
	// neither consume the saved result nor reach either receiver.
	catalog, err := generation.VerifyCatalog(raw, a.grant.Trust)
	must(t, err)
	catalog.Kits[0].Version = storage.Hash([]byte("other version"))
	other, err := generation.SignCatalog(catalog, a.writer)
	must(t, err)
	calls := wire[0].calls.Load()
	if _, r, e := sink.FinishStep(ctx, other); !errors.Is(e, ErrInvalid) || r != nil || wire[0].calls.Load() != calls || wire[1].calls.Load() != 1 {
		t.Fatal("changed catalog was not refused locally", e)
	}

	first.ReadBytes, first.WrittenBytes = 0, 0
	for step := 2; step <= len(refs); step++ {
		progress, r, e := sink.FinishStep(ctx, raw)
		must(t, e)
		if progress != first || wire[0].calls.Load() != calls || (r != nil) != (step == len(refs)) {
			t.Fatal("replayed primary work or returned an incorrect completion boundary", step)
		}
		receipt = r
	}
	saved, err := sink.loadReceipt(id)
	must(t, err)
	companion := wire[1].receipt.Load()
	if receipt == nil || *receipt != *original || companion == nil || saved != *companion || saved.Generation != id ||
		wire[1].calls.Load() != int64(len(refs)+1) || wire[1].pending.Load() != int64(len(refs)-1) || wire[1].readbacks.Load() != 1 {
		t.Fatal("the pair did not preserve both verified receiver receipts")
	}
}
