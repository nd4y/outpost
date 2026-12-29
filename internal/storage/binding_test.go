package storage

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestEnsureBindingConditional(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			plan := "plan-" + Hash([]byte("operation"))
			lost := "plan-" + Hash([]byte("lost"))
			var nextGET atomic.Int32
			var mu sync.Mutex
			var ops []string
			s := teststore.New(t, teststore.Options{
				Kind: kind, Namespace: Hash([]byte("bindings-" + kind)),
				Before: func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
					switch {
					case strings.HasPrefix(key, "probe-"):
						key = "probe"
					case key == plan:
						key = "plan"
					case key == lost:
						key = "lost"
					}
					mu.Lock()
					ops = append(ops, r.Method+" "+key)
					mu.Unlock()
					if r.Method == http.MethodGet {
						if status := nextGET.Swap(0); status != 0 {
							w.WriteHeader(int(status))
							return true
						}
					}
					return false
				},
				AfterWrite: func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
					if key == lost {
						// Abort the HTTP response after the object is durable.
						panic(http.ErrAbortHandler)
					}
					return false
				},
			})
			b := backend(t, s)
			b.profile.Attempts = 1
			ctx := context.Background()
			check := func(err, want error, methods string) {
				t.Helper()
				mu.Lock()
				defer mu.Unlock()
				if got := strings.Join(ops, ", "); !errors.Is(err, want) || got != methods {
					t.Fatalf("got %v [%s], want %v [%s]", err, got, want, methods)
				}
				ops = nil
			}

			const verifyProbe = "GET probe, PUT probe, GET probe, "
			check(b.Probe(ctx), nil, "GET probe, PUT probe, "+verifyProbe+"GET layout, PUT layout, GET layout")
			check(b.Probe(ctx), nil, "GET probe, PUT probe, "+verifyProbe+"GET layout")
			data := []byte("binding")
			check(b.EnsureBinding(ctx, "layout", data), ErrConflict, "GET layout")
			check(b.EnsureBinding(ctx, plan, data), nil, "GET plan, PUT plan, GET plan")
			check(b.EnsureBinding(ctx, plan, data), nil, "GET plan")
			other := []byte("bindinG")
			check(b.EnsureBinding(ctx, plan, other), ErrConflict, "GET plan")

			// A stale miss races an existing writer. The 412 still requires full readback.
			nextGET.Store(http.StatusNotFound)
			check(b.EnsureBinding(ctx, plan, other), ErrConflict, "GET plan, PUT plan, GET plan")
			nextGET.Store(http.StatusForbidden)
			check(b.EnsureBinding(ctx, lost, data), ErrDenied, "GET lost")
			nextGET.Store(http.StatusServiceUnavailable)
			check(b.EnsureBinding(ctx, lost, data), ErrUnavailable, "GET lost")
			check(b.EnsureBinding(ctx, lost, data), ErrUnavailable, "GET lost, PUT lost")
			check(b.EnsureBinding(ctx, lost, data), nil, "GET lost")

			for _, key := range []string{"layout-other", "plan-", plan + "0", "part-" + Hash(data), "probe-" + Hash(data)} {
				check(b.EnsureBinding(ctx, key, data), ErrDenied, "")
			}
			check(b.EnsureBinding(ctx, plan, nil), ErrCapacity, "")
			check(b.EnsureBinding(ctx, plan, make([]byte, b.profile.MaxObjectBytes+1)), ErrCapacity, "")
			writes := s.Snapshot().Writes
			if len(writes) != 4 || writes["layout"] != 1 || writes[plan] != 1 || writes[lost] != 1 {
				t.Fatal("unexpected binding writes")
			}
		})
	}
}

func TestEnsureBindingMoveRequiresBook(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte("move-bindings")), MoveOnly: true})
	b := backend(t, s)
	b.profile.WriteMode = WebDAVMoveMode
	b.profile.MaxStagingAttempts = 1
	for _, key := range []string{"layout", "plan-" + Hash([]byte("operation"))} {
		if err := b.EnsureBinding(context.Background(), key, []byte("binding")); !errors.Is(err, ErrDenied) || s.Snapshot().Requests != 0 {
			t.Fatal("MOVE binding bypassed attempt book", err)
		}
	}
}
