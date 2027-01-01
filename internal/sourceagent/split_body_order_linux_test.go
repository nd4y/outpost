package sourceagent

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net/http"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSplitIngressBusyOwnerDoesNotSerializeFreshPacks(t *testing.T) {
	x := newAsymmetricFixture(t, nil, make([]byte, 32<<10), true)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	a := x.f.a
	must(t, a.Next(ctx))
	s, err := a.load()
	must(t, err)
	intent, err := a.stateIntent(s)
	must(t, err)
	limits := sourceFixtureLimits
	limits.Concurrency = 1
	primary, err := ingress.NewClient(a.b.Endpoint, a.intentAuthority(s), s.Intent, a.b.Local.Owner, a.cert, a.roots, limits)
	must(t, err)
	defer primary.Close()
	group, err := a.openParallelSink(intent, path.Join("operations", intent.Operation), a.companion.Ingress, a.b.Companion.Endpoint,
		a.companionAuthority, primary, limits, true, false, nil)
	must(t, err)
	defer group.Close()
	must(t, group.Begin(ctx))
	x.traffic.begin()

	type pack struct {
		ref  filekit.Object
		body []byte
	}
	var packs [2]pack
	random := rand.NewChaCha8([32]byte{0x42})
	for i := range packs {
		body := make([]byte, 2<<20)
		_, err := random.Read(body)
		must(t, err)
		for attempt := 0; attempt < 256; attempt++ {
			body[0] = byte(attempt)
			ref := filekit.Object{ID: storage.Hash(body), Bytes: len(body)}
			if ref.ID != packs[0].ref.ID && group.splitOwner(ref) == 0 {
				packs[i] = pack{ref, body}
				break
			}
		}
		if len(packs[i].body) == 0 {
			t.Fatal("two distinct fresh packs with the same stable owner could not be selected")
		}
	}

	var mu sync.Mutex
	var requests, firstReads [2]int
	var bodyAt [2]time.Time
	var bodyNode [2]int
	firstRead, both := make(chan struct{}), make(chan struct{})
	x.beforeSourcePut = func(node string, _ http.ResponseWriter, r *http.Request) bool {
		if r.ContentLength <= 1<<20 || path.Base(path.Dir(path.Dir(r.URL.Path))) != intent.Operation {
			return false
		}
		nodeIndex := 0
		if node == x.ids[1] {
			nodeIndex = 1
		}
		object := path.Base(r.URL.Path)
		packIndex := -1
		for i, candidate := range packs {
			if object == candidate.ref.ID {
				packIndex = i
				break
			}
		}
		mu.Lock()
		requests[nodeIndex]++
		mu.Unlock()
		if packIndex < 0 {
			return false
		}
		r.Body = &initialOverlapBody{ReadCloser: r.Body, firstBytes: func() error {
			mu.Lock()
			firstReads[nodeIndex]++
			if bodyAt[packIndex].IsZero() {
				bodyAt[packIndex] = time.Now()
				bodyNode[packIndex] = nodeIndex
				if packIndex == 0 {
					close(firstRead)
				} else if bodyNode[0] != nodeIndex && bodyAt[1].Before(bodyAt[0].Add(8*time.Second)) {
					close(both)
				}
			}
			deadline := bodyAt[0].Add(8 * time.Second)
			mu.Unlock()
			wait, stop := context.WithDeadline(r.Context(), deadline)
			defer stop()
			select {
			case <-both:
				return nil
			case <-wait.Done():
				return wait.Err()
			}
		}}
		return false
	}

	pending := func() [2]int {
		group.distribution.mu.Lock()
		defer group.distribution.mu.Unlock()
		return group.distribution.pending
	}
	fail := func(why string) {
		t.Helper()
		mu.Lock()
		puts, reads := requests, firstReads
		mu.Unlock()
		traffic := x.traffic.snapshot()
		bodyBytes := [2]int64{
			traffic.Requests[x.f.grant.Source+">"+x.ids[0]],
			traffic.Requests[x.f.grant.Source+">"+x.ids[1]],
		}
		t.Fatalf("%s; put_requests=%v first_reads=%v body_bytes=%v pending=%v", why, puts, reads, bodyBytes, pending())
	}

	write := group.Write
	if fresh, ok := any(group).(interface {
		WriteFreshPack(context.Context, filekit.Object, []byte) (bool, error)
	}); ok {
		write = fresh.WriteFreshPack
	}
	done := make(chan bool, len(packs))
	send := func(p pack) {
		created, err := write(ctx, p.ref, p.body)
		done <- err == nil && created
	}
	go send(packs[0])
	select {
	case <-firstRead:
	case <-done:
		fail("first write ended before body progress")
	case <-ctx.Done():
		fail("first write reached its deadline before body progress")
	}
	atFirst := pending()
	// The second pack cannot finish a preliminary request before the first
	// PUT is occupying the stable owner's only source connection.
	go send(packs[1])
	successful := 0
	for range packs {
		select {
		case created := <-done:
			if created {
				successful++
			}
		case <-ctx.Done():
			fail("waiting for both fresh writes reached its deadline")
		}
	}
	if atFirst != [2]int{1, 0} || pending() != [2]int{} {
		fail("pending split reservations have the wrong lifetime")
	}
	if successful != len(packs) {
		fail("both fresh packs did not finish their two-node body rendezvous and writes")
	}

	traffic := x.traffic.snapshot()
	mu.Lock()
	putCounts, readCounts, arrivals := requests, firstReads, bodyAt
	mu.Unlock()
	if len(traffic.Puts) != len(packs) || putCounts != [2]int{1, 1} || readCounts != [2]int{1, 1} {
		fail("expected one initial PUT and one body arrival per receiver")
	}
	for i, p := range packs {
		var count int
		for _, put := range traffic.Puts {
			if put.Object != p.ref.ID {
				continue
			}
			count++
			if put.Node != x.ids[i] || put.Operation != intent.Operation || put.Status != http.StatusOK ||
				put.Bytes != int64(p.ref.Bytes) || arrivals[i].Before(put.Start) ||
				!arrivals[0].Before(put.End) || !arrivals[1].Before(put.End) {
				fail("concurrent PUT did not durably deliver the exact expected body")
			}
		}
		if count != 1 {
			fail("fresh pack was missing or uploaded more than once by the source")
		}
		body, err := group.Client.Read(ctx, p.ref)
		if err != nil || storage.Hash(body) != p.ref.ID || !bytes.Equal(body, p.body) {
			fail("stable owner did not retain the exact delivered pack")
		}
	}
	required, err := x.traffic.checkRelays(x.ids[0], x.ids[1], true)
	if err != nil || required != 1 || traffic.PeerBytes != int64(packs[1].ref.Bytes) {
		fail("expected one complete mandatory transfer to the stable owner")
	}
}
