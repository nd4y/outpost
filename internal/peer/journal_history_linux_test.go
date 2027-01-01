package peer

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

const (
	historyPeers      = 6
	historyLegacyJobs = 1024
)

// Each generation has one distinct lease on the same holder for each peer.
func historyServe(f *fixture, holder *node, i int) Binding {
	id := generation.Hash([]byte(fmt.Sprintf("history generation %d", i/historyPeers)))
	return Binding{
		Operation: generation.Hash([]byte(fmt.Sprintf("history serve %d", i))),
		Kind:      "serve", Domain: f.trust.Domain, Repository: f.trust.Repository, Epoch: f.trust.Epoch,
		Generation: id, Expected: id, Executor: holder.id,
		Peer: generation.Hash([]byte(fmt.Sprintf("history peer %d", i%historyPeers))),
	}
}

// Commit the legacy prefix once. All subsequent changes go through the public
// journal or transfer API, including the first operation beyond that prefix.
func seedServeHistory(t *testing.T, f *fixture, holder *node, count int, phase string) {
	t.Helper()
	s, err := holder.journal.load()
	must(t, err)
	for i := range count {
		b := historyServe(f, holder, i)
		s.Jobs[jobKey(b)] = Job{Binding: b, Attempt: 1, Phase: phase, UpdatedUnix: 1_700_000_000 + int64(i)}
	}
	if len(s.Jobs) != count {
		t.Fatal("duplicate fixture operation")
	}
	must(t, holder.journal.save(s))
}

func reopenPeerHistory(t *testing.T, f *fixture, n *node) {
	t.Helper()
	must(t, n.journal.Close())
	j, err := OpenJournal(filepath.Join(n.dir, "journal"), n.id, f.trust, false)
	must(t, err)
	n.journal = j
}

func TestPeerJournalServeHistoryAcrossSixPeers(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	const generations = 180
	seedServeHistory(t, f, f.b, historyLegacyJobs, "RELEASED")
	j := f.b.journal
	for i := historyLegacyJobs; i < historyPeers*generations; i++ {
		b := historyServe(f, f.b, i)
		job, err := j.Begin(ctx, b)
		must(t, err)
		if job.Binding != b || job.Attempt != 1 || job.Phase != "PENDING" {
			t.Fatal("new serve reused an earlier lease")
		}
		must(t, j.Update(ctx, b, "TRANSFERRING", nil, Counters{}))
		must(t, j.Update(ctx, b, "RELEASED", nil, Counters{}))
	}
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	// Read all peers at both ends and around the split inside generation 171.
	for _, seq := range []int{1, 170, 171, 172, generations} {
		for peer := range historyPeers {
			b := historyServe(f, f.b, (seq-1)*historyPeers+peer)
			job, err := j.Read(ctx, b)
			must(t, err)
			if job.Binding != b || job.Phase != "RELEASED" || job.Attempt != 1 {
				t.Fatalf("lost release for generation %d peer %d", seq, peer)
			}
		}
	}
	first := historyServe(f, f.b, 0)
	changed := first
	changed.Generation = historyServe(f, f.b, historyPeers).Generation
	changed.Expected = changed.Generation
	if _, err := j.Begin(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("old operation rebound to another generation")
	}
	if _, err := j.Read(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("read accepted a changed binding")
	}
	if err := j.Update(ctx, changed, "TRANSFERRING", nil, Counters{}); !errors.Is(err, ErrConflict) {
		t.Fatal("update accepted a changed binding")
	}
	replayed, err := j.Begin(ctx, first)
	must(t, err)
	if replayed.Binding != first || replayed.Phase != "RELEASED" || replayed.Attempt != 2 {
		t.Fatal("exact replay lost its prior release or attempt count")
	}
	reopenPeerHistory(t, f, f.b)
	saved, err := f.b.journal.Read(ctx, first)
	must(t, err)
	if saved != replayed {
		t.Fatal("exact replay did not survive reopen")
	}
}

func TestPeerJournalActiveCapacityResumesAfterRelease(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	seedServeHistory(t, f, f.b, historyLegacyJobs, "TRANSFERRING")
	first, next := historyServe(f, f.b, 0), historyServe(f, f.b, historyLegacyJobs)
	j := f.b.journal
	if _, err := j.Begin(ctx, next); !errors.Is(err, ErrUnavailable) {
		t.Fatal("active limit did not block a new operation")
	}
	if _, err := j.Read(ctx, next); !errors.Is(err, ErrUnavailable) {
		t.Fatal("rejected operation made durable")
	}
	must(t, j.Update(ctx, first, "RELEASED", nil, Counters{}))
	job, err := j.Begin(ctx, next)
	must(t, err)
	if job.Binding != next || job.Phase != "PENDING" || job.Attempt != 1 {
		t.Fatal("released slot not available to the original request")
	}
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	if err := j.Update(ctx, first, "TRANSFERRING", nil, Counters{}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reactivation bypassed the active limit")
	}
	saved, err := j.Read(ctx, next)
	must(t, err)
	released, err := j.Read(ctx, first)
	must(t, err)
	if saved != job || released.Phase != "RELEASED" || released.Attempt != 1 {
		t.Fatal("refusal changed the accepted operation or old release")
	}
}

func TestPeerJournalPagedPullRetainsReceiptAndReleasesPin(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("paged journal pull"))
	other := generation.Hash([]byte("independent restore"))
	must(t, f.b.replica.Pin(ctx, other, id, "restore"))
	seedServeHistory(t, f, f.b, historyLegacyJobs, "RELEASED")
	seedServeHistory(t, f, f.a, historyLegacyJobs-1, "PENDING")
	// The real POST crosses the holder's legacy boundary. Leave its lease
	// outstanding while the completed recipient journal also changes format.
	server := f.endpoint(t, f.b, f.policy(f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	client := f.client(t, f.a, f.b, server.URL, f.policy(f.a, f.b))
	client.limits.Attempts = 1
	local := client.binding(op, id, "pull")
	remote := local
	remote.Kind, remote.Peer, remote.Executor = "serve", f.a.id, f.b.id
	result, err := client.Pull(ctx, op, id, f.a.replica)
	must(t, err)
	if !result.CleanupPending || result.Counters.ObjectBytesReceived <= 0 || !validReceipt(result.Receipt, local) {
		t.Fatal("expected a verified transfer with only the lease release pending")
	}
	client.Close()
	server.Close()
	_, err = f.a.journal.Begin(ctx, historyServe(f, f.a, historyLegacyJobs))
	must(t, err)
	reopenPeerHistory(t, f, f.a)
	reopenPeerHistory(t, f, f.b)
	check := func(held bool, phase string) {
		t.Helper()
		job, err := f.a.journal.Read(ctx, local)
		must(t, err)
		serve, err := f.b.journal.Read(ctx, remote)
		must(t, err)
		status, err := f.b.replica.Status(ctx)
		must(t, err)
		pin, present := status.Pins[leasePin(remote)]
		if job.Phase != "COMPLETE" || job.Attempt != 1 || job.LastReceipt == nil ||
			*job.LastReceipt != result.Receipt || job.Counters != result.Counters ||
			serve.Phase != phase || serve.Attempt != 1 || present != held ||
			held && (pin.Kind != "generation" || pin.Generation != id) ||
			status.Pins[other] != (generation.Pin{Generation: id, Kind: "restore"}) {
			t.Fatal("journal transition or cleanup changed the proof or wrong hold")
		}
	}
	check(true, "TRANSFERRING")
	server = f.endpoint(t, f.b, f.policy(f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete || !strings.HasSuffix(r.URL.Path, "/lease") || r.Header.Get("Outpost-Operation") != op {
				t.Error("cleanup repeated or changed the transfer")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	client = f.client(t, f.a, f.b, server.URL, f.policy(f.a, f.b))
	must(t, client.RetryCleanup(ctx, op, id, "pull", "", f.a.replica, result))
	client.Close()
	server.Close()
	reopenPeerHistory(t, f, f.a)
	reopenPeerHistory(t, f, f.b)
	check(false, "RELEASED")
	must(t, f.a.replica.VerifyComplete(ctx, id))
}

func TestPeerJournalFullHTTPReplayPreservesReleasedLeaseAndReceipt(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	raw, err := f.b.replica.Catalog(ctx, id)
	must(t, err)
	seedServeHistory(t, f, f.b, historyLegacyJobs-1, "PENDING")
	j := f.b.journal
	server := f.endpoint(t, f.b, f.policy(f.b, f.a), nil)
	client := f.client(t, f.a, f.b, server.URL, f.policy(f.a, f.b))
	serve := Binding{Operation: generation.Hash([]byte("repeat lease")), Kind: "serve",
		Domain: f.trust.Domain, Repository: f.trust.Repository, Epoch: f.trust.Epoch,
		Generation: id, Expected: id, Peer: f.a.id, Executor: f.b.id}
	receive := serve
	receive.Operation, receive.Kind = generation.Hash([]byte("repeat catalog")), "receive"

	// Use the authenticated transport directly. Client.request retries and
	// maps several different HTTP statuses to ErrUnavailable.
	request := func(b Binding, method, resource string, body []byte, want int) {
		t.Helper()
		url := server.URL + "/v1/" + b.Domain + "/generations/" + id + "/" + resource
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		must(t, err)
		mode := "pull"
		if b.Kind == "receive" {
			mode = "push"
		}
		req.Header.Set("Outpost-Operation", b.Operation)
		req.Header.Set("Outpost-Mode", mode)
		resp, err := client.http.Do(req)
		must(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, resource, resp.StatusCode, want)
		}
	}
	read := func(b Binding) Job {
		t.Helper()
		job, err := j.Read(ctx, b)
		must(t, err)
		return job
	}
	status := func() generation.Status {
		t.Helper()
		s, err := f.b.replica.Status(ctx)
		must(t, err)
		return s
	}

	// Offer the holder's own signed catalog. POST complete verifies the
	// existing objects and writes a real receive receipt without another upload.
	request(serve, http.MethodPost, "lease", nil, http.StatusOK)
	request(serve, http.MethodDelete, "lease", nil, http.StatusOK)
	request(receive, http.MethodPut, "catalog", raw, http.StatusOK)
	request(receive, http.MethodPost, "complete", nil, http.StatusOK)
	_, err = j.Begin(ctx, historyServe(f, f.b, historyLegacyJobs-1))
	must(t, err)
	released, completed, before := read(serve), read(receive), status()
	if released.Phase != "RELEASED" || released.Attempt != 1 || len(before.Pins) != 0 ||
		completed.Phase != "COMPLETE" || completed.Attempt != 1 || completed.LastReceipt == nil ||
		!validReceipt(*completed.LastReceipt, receive) {
		t.Fatal("expected a released lease and a verified receive receipt")
	}

	request(serve, http.MethodPost, "lease", nil, http.StatusServiceUnavailable)
	if after := status(); len(after.Pins) != 0 || after.Revision != before.Revision || read(serve) != released {
		t.Fatal("refused POST changed the attempt or touched the holder pin")
	}
	refuseCatalog := func() {
		t.Helper()
		request(receive, http.MethodPut, "catalog", raw, http.StatusServiceUnavailable)
		if !reflect.DeepEqual(read(receive), completed) {
			t.Fatal("refused catalog replay changed the completed job")
		}
	}
	refuseCatalog()

	must(t, j.Update(ctx, historyServe(f, f.b, 0), "RELEASED", nil, Counters{}))
	request(serve, http.MethodPost, "lease", nil, http.StatusOK)
	held, active := status(), read(serve)
	if len(held.Pins) != 1 || held.Pins[leasePin(serve)] != (generation.Pin{Generation: id, Kind: "generation"}) ||
		active.Phase != "TRANSFERRING" || active.Attempt != 2 {
		t.Fatal("released slot did not admit exactly one lease replay")
	}
	refuseCatalog()
	request(serve, http.MethodDelete, "lease", nil, http.StatusOK)
	if job := read(serve); job.Phase != "RELEASED" || job.Attempt != 2 || len(status().Pins) != 0 {
		t.Fatal("DELETE did not release the replayed lease")
	}
	request(receive, http.MethodPut, "catalog", raw, http.StatusOK)
	request(receive, http.MethodPost, "complete", nil, http.StatusOK)
	if job := read(receive); job.Phase != "COMPLETE" || job.Attempt != 2 || job.LastReceipt == nil ||
		!validReceipt(*job.LastReceipt, receive) {
		t.Fatal("receive replay did not complete in the freed slot")
	}
	must(t, f.b.replica.VerifyComplete(ctx, id))
}
