package worker

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestBootstrapLinkBudgetPacesSharedS3AndWebDAVBodyTraffic(t *testing.T) {
	f := newFixture(t)
	b := boundBootstrapFixture(t, f)
	// Only the second phase uses this key. Hold each authenticated PUT after
	// receipt of its body but before the server creates the part.
	probe := bytes.Repeat([]byte{0x3a}, 4<<10)
	probeKey := "part-" + storage.Hash(probe)
	entered := [2]chan context.Context{make(chan context.Context), make(chan context.Context)}
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	hold := func(i int) teststore.Hook {
		return func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
			if key != probeKey {
				return false
			}
			select {
			case entered[i] <- r.Context():
			case <-release:
				return true
			case <-r.Context().Done():
				return true
			}
			select {
			case <-release:
				return false
			case <-r.Context().Done():
				return true
			}
		}
	}
	servers := []*teststore.Server{
		teststore.New(t, teststore.Options{Kind: "s3", Namespace: storage.Hash([]byte("link-s3")), BeforePartWrite: hold(0)}),
		teststore.New(t, teststore.Options{Kind: "webdav", Namespace: storage.Hash([]byte("link-dav")), BeforePartWrite: hold(1)}),
		teststore.New(t, teststore.Options{Kind: "webdav", Namespace: storage.Hash([]byte("other-link"))}),
	}
	profiles := externalBudgetFixture(t, f, &b, servers...)
	targets := []string{profiles[0].ID(), profiles[1].ID()}
	b.ExternalRequestBudgets = []ExternalRequestBudget{
		{Targets: targets, Concurrency: 2, RequestsPerSecond: 1000},
		{Targets: []string{profiles[2].ID()}, Concurrency: 1, RequestsPerSecond: 1000},
	}
	b.ExternalLinkBudgets = []ExternalLinkBudget{{Targets: targets, BodyBytesPerSecond: 128 << 10}}
	if _, _, err := b.Open(true); !errors.Is(err, ErrDenied) {
		t.Fatal("incomplete link partition reached runtime admission", err)
	}
	b.ExternalLinkBudgets = append(b.ExternalLinkBudgets, ExternalLinkBudget{Targets: []string{profiles[2].ID()}, BodyBytesPerSecond: 1 << 30})
	groups, err := b.bodyBudgets()
	must(t, err)
	if groups[targets[0]] != groups[targets[1]] || groups[targets[0]] == groups[profiles[2].ID()] {
		t.Fatal("link partitions did not share and isolate the expected budgets")
	}
	clients := openExternalBudgetClients(t, f, b, profiles)
	data := bytes.Repeat([]byte{0x39}, 64<<10)
	key := "part-" + storage.Hash(data)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	type result struct {
		index   int
		elapsed time.Duration
		counts  storage.HTTPBodyCounts
		err     error
	}
	done := make(chan result, len(clients))
	started := time.Now()
	for i, client := range clients {
		go func() {
			scoped, meter := storage.WithHTTPMeter(ctx, profiles[i])
			err := client.Put(scoped, key, data)
			done <- result{i, time.Since(started), meter.Snapshot(), err}
		}()
	}
	var shared time.Duration
	for range clients {
		r := <-done
		must(t, r.err)
		if r.index < 2 {
			shared = max(shared, r.elapsed)
		}
		n := int64(len(data))
		if r.counts.RequestBytes != n || r.counts.ResponseBytes != n || r.counts.Requests != 3 || r.counts.GetRequests != 2 || r.counts.PutRequests != 1 {
			t.Fatal("body pacing changed measured data", r)
		}
		got, err := os.ReadFile(servers[r.index].Path(key))
		must(t, err)
		if !bytes.Equal(got, data) {
			t.Fatal("paced upload changed stored bytes", r.index)
		}
	}
	// Two 64 KiB PUTs and readbacks consume 256 KiB from the same allowance.
	// The initial quantum and outstanding readers can make completion early.
	if shared < 1400*time.Millisecond {
		t.Fatal("shared link exceeded its configured allowance", shared)
	}
	t.Logf("two protocols shared 256 KiB of HTTP bodies in %s", shared)

	// Keep the original deadline. Both shared request slots must be occupied
	// before starting the independent PUT and its mandatory readback.
	var pending sync.WaitGroup
	defer func() {
		cancel()
		resume()
		pending.Wait()
	}()
	put := func(i int) result {
		scoped, meter := storage.WithHTTPMeter(ctx, profiles[i])
		err := clients[i].Put(scoped, probeKey, probe)
		return result{index: i, counts: meter.Snapshot(), err: err}
	}
	verify := func(r result) {
		t.Helper()
		c, n := r.counts, int64(len(probe))
		if r.err != nil || !c.Valid() || c.Incomplete || c.Requests != 3 || c.PutRequests != 1 ||
			c.GetRequests != 2 || c.RequestBytes != n || c.ResponseBytes != n {
			t.Fatal("link probe did not complete one PUT and exact readback", r.index)
		}
		s := servers[r.index]
		got, err := os.ReadFile(s.Path(probeKey))
		if err != nil || !bytes.Equal(got, probe) || s.Snapshot().Writes[probeKey] != 1 {
			t.Fatal("link probe did not store the expected part exactly once", r.index)
		}
	}
	for i := range entered {
		pending.Go(func() { done <- put(i) })
	}
	var held [2]context.Context
	for i := range entered {
		select {
		case held[i] = <-entered[i]:
		case <-ctx.Done():
			t.Fatal("shared PUT did not reach its write barrier", i)
		case <-done:
			t.Fatal("shared request finished before both PUTs reached the barrier")
		}
	}
	independent := put(2)
	verify(independent)
	for i, request := range held {
		if request.Err() != nil || servers[i].Snapshot().Writes[probeKey] != 0 {
			t.Fatal("shared PUT did not remain pending during independent readback", i)
		}
	}
	resume()
	var readbacks int64
	for range held {
		r := <-done
		verify(r)
		// One GET establishes absence. Only the second returns the stored body.
		readbacks += r.counts.ResponseBytes / int64(len(probe))
	}
	t.Logf("REQ-27 independent-link held-puts=%d independent-put-bytes=%d independent-get-bytes=%d shared-readbacks=%d",
		len(held), independent.counts.RequestBytes, independent.counts.ResponseBytes, readbacks)
}
