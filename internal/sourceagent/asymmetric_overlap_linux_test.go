package sourceagent

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"path"
	"sync"
	"testing"
	"time"
)

type initialOverlapBody struct {
	io.ReadCloser
	firstBytes func() error
}

func (b *initialOverlapBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 && b.firstBytes != nil {
		arrive := b.firstBytes
		b.firstBytes = nil
		if e := arrive(); e != nil {
			return n, e
		}
	}
	return n, err
}

func TestAsymmetricCaptureInitialPUTOverlap(t *testing.T) {
	payload := make([]byte, 24<<20)
	_, err := rand.NewChaCha8([32]byte{1}).Read(payload)
	must(t, err)
	for _, policy := range []struct {
		name  string
		split bool
	}{{name: "complete"}, {name: "split", split: true}} {
		t.Run(policy.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			x := newAsymmetricFixture(t, nil, payload, policy.split)
			x.traffic.begin()
			started := time.Now()
			a := x.f.a
			must(t, a.Next(ctx))
			s, err := a.load()
			must(t, err)
			intent, err := a.stateIntent(s)
			must(t, err)

			// This rendezvous proves progress on both real bodies before
			// either PUT can finish. It deliberately adds waiting and must
			// never be enabled in the unmodified measurement fixture.
			type arrival struct {
				object string
				at     time.Time
			}
			var mu sync.Mutex
			arrivals := map[string]arrival{}
			both := make(chan struct{})
			x.beforeSourcePut = func(node string, _ http.ResponseWriter, r *http.Request) bool {
				if r.ContentLength <= 1<<20 || path.Base(path.Dir(path.Dir(r.URL.Path))) != intent.Operation {
					return false
				}
				object := path.Base(r.URL.Path)
				r.Body = &initialOverlapBody{ReadCloser: r.Body, firstBytes: func() error {
					mu.Lock()
					if _, present := arrivals[node]; !present {
						arrivals[node] = arrival{object: object, at: time.Now()}
						if len(arrivals) == 2 {
							close(both)
						}
					}
					mu.Unlock()
					wait, cancel := context.WithTimeout(r.Context(), 8*time.Second)
					defer cancel()
					select {
					case <-both:
						return nil
					case <-wait.Done():
						return wait.Err()
					}
				}}
				return false
			}

			stop := errors.New("test stopped after durable source catalog")
			var sealedAt time.Time
			a.Fault = func(point string) error {
				if point == "source-catalog-durable" {
					sealedAt = x.traffic.seal()
					return stop
				}
				return nil
			}
			var capture asymmetricCapture
			must(t, a.lease.WithLock(ctx, func() error {
				capture = openAsymmetricCapture(t, ctx, a, false)
				return nil
			}))
			if err := a.lease.WithLock(ctx, func() error { return capture.job.Run(ctx) }); !errors.Is(err, stop) || sealedAt.IsZero() {
				t.Fatalf("capture did not seal after both initial PUT bodies progressed: %v", err)
			}
			if capture.cache.Stats.SourceBytes != int64(len(payload)) {
				t.Fatal("capture did not read the source exactly once")
			}
			_, err = x.traffic.checkRelays(x.ids[0], x.ids[1], policy.split)
			must(t, err)

			sealed := sealedAt.Sub(started)
			result := asymmetricResult{
				Operation: intent.Operation, Traffic: x.traffic.snapshot(),
				SealedNS: sealed.Nanoseconds(), SealedSeconds: sealed.Seconds(), SealedUTC: sealedAt.UTC(),
			}
			must(t, result.directPutTiming(started, x.f.grant.Tenant, x.f.grant.Trust.Domain, x.ids))
			seen := map[string]asymmetricEvent{}
			for _, put := range result.Traffic.Puts {
				if _, repeated := seen[put.Object]; repeated {
					t.Fatal("source repeated an initial object PUT")
				}
				seen[put.Object] = put
			}
			mu.Lock()
			first, second := arrivals[x.ids[0]], arrivals[x.ids[1]]
			mu.Unlock()
			pa, pb := seen[first.object], seen[second.object]
			if first.object == second.object || pa.Node != x.ids[0] || pb.Node != x.ids[1] || pa.Bytes <= 1<<20 || pb.Bytes <= 1<<20 {
				t.Fatal("both receivers did not durably accept different initial payloads")
			}
			if first.at.Before(pa.Start) || second.at.Before(pb.Start) ||
				!first.at.Before(pa.End) || !first.at.Before(pb.End) ||
				!second.at.Before(pa.End) || !second.at.Before(pb.End) {
				t.Fatal("body progress did not overlap the two successful initial PUTs before seal")
			}
			t.Log("AT-01 initial PUT overlap confirmed before seal")
		})
	}
}
