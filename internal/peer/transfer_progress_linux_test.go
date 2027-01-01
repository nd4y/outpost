package peer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

type transferProgressSample struct{ confirmed, planned int64 }

type transferProgressCase struct {
	f       *fixture
	client  *Client
	id, op  string
	refs    []generation.Object
	push    bool
	mu      sync.Mutex
	samples []transferProgressSample
}

func newTransferProgressCase(t *testing.T, mode string, repair bool, wrap func(http.Handler) http.Handler) *transferProgressCase {
	t.Helper()
	f := newFixture(t)
	must(t, os.WriteFile(f.input, f.old[:16<<10], 0640))
	id, _ := f.seal(t, 1, "")
	raw, err := f.b.replica.Catalog(t.Context(), id)
	must(t, err)
	refs, err := generation.Dependencies(raw, f.trust)
	must(t, err)
	if len(refs) < 3 {
		t.Fatal("need an acknowledged object, an interrupted object and a remainder")
	}
	from, to := f.b, f.a
	if mode == "pull" {
		from, to = f.a, f.b
	}
	local, remote := f.policy(from, to), f.policy(to, from)
	if repair {
		local, remote = withRepair(local), withRepair(remote)
	}
	server := f.endpoint(t, to, remote, wrap)
	c := f.client(t, from, to, server.URL, local)
	p := &transferProgressCase{f: f, client: c, id: id, op: generation.Hash([]byte(t.Name())), refs: refs, push: mode == "push"}
	c.ObserveTransferProgress = func(confirmed, planned int64) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.samples = append(p.samples, transferProgressSample{confirmed, planned})
	}
	return p
}

func (p *transferProgressCase) run(t *testing.T) (Result, error) {
	if p.push {
		return p.client.Push(t.Context(), p.op, p.id, p.f.b.replica)
	}
	return p.client.Pull(t.Context(), p.op, p.id, p.f.a.replica)
}

func (p *transferProgressCase) takeSamples() []transferProgressSample {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.samples
	p.samples = nil
	return out
}

func transferProgressBytes(refs []generation.Object) int64 {
	var total int64
	for _, ref := range refs {
		total += int64(ref.Bytes)
	}
	return total
}

// Concurrent workers can finish in any order. Each increment still has to
// represent exactly one object from the missing set, never transport traffic.
func (p *transferProgressCase) checkCompleted(t *testing.T, missing []generation.Object, result Result) {
	t.Helper()
	total := transferProgressBytes(missing)
	got := p.takeSamples()
	if len(got) != len(missing)+1 || got[0] != (transferProgressSample{0, total}) {
		t.Fatalf("wrong initial plan or sample count: %v, missing=%d bytes=%d", got, len(missing), total)
	}
	var steps, sizes []int64
	for i, sample := range got[1:] {
		if sample.planned != total || sample.confirmed <= got[i].confirmed || sample.confirmed > total {
			t.Fatalf("non-monotonic or unbound transfer sample: %v", got)
		}
		steps = append(steps, sample.confirmed-got[i].confirmed)
		sizes = append(sizes, int64(missing[i].Bytes))
	}
	slices.Sort(steps)
	slices.Sort(sizes)
	if !slices.Equal(steps, sizes) || got[len(got)-1].confirmed != total {
		t.Fatalf("increments %v do not cover unique missing bytes %v", steps, sizes)
	}
	if result.Receipt.Generation != p.id || result.Receipt.Operation != p.op || result.CleanupPending {
		t.Fatal("missing transfer receipt or pending cleanup")
	}
	if p.push && result.Counters.ReadbackBytes <= transferProgressBytes(p.refs) {
		t.Fatal("full push readback must include the catalog and payload outside progress")
	}
	must(t, p.f.a.replica.VerifyComplete(t.Context(), p.id))
}

func TestPeerTransferProgressResumesOnlyMissingBytes(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			var puts atomic.Int64
			p := newTransferProgressCase(t, mode, false, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/objects/") && puts.Add(1) == 2 {
						// Store the object but withhold its durable acknowledgment.
						rec := httptest.NewRecorder()
						next.ServeHTTP(rec, r)
						if rec.Code != http.StatusOK {
							t.Errorf("second PUT did not commit: %d", rec.Code)
						}
						respond(w, map[string]string{"object": filepath.Base(r.URL.Path), "state": "UNCONFIRMED"})
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			p.client.limits.Concurrency, p.client.limits.Attempts = 1, 1
			target := p.f.a.replica
			wantErr := ErrProtocol
			if !p.push {
				wantErr = errors.New("interrupted local put")
				writes := 0
				target.Fault = func(point string) error {
					if point == "object-durable" {
						writes++
						if writes == 2 {
							return wantErr
						}
					}
					return nil
				}
			}
			_, err := p.run(t)
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected interruption before the second confirmation, got %v", err)
			}
			if !p.push {
				target.Fault = nil
			}
			total := transferProgressBytes(p.refs)
			want := []transferProgressSample{{0, total}, {int64(p.refs[0].Bytes), total}}
			if got := p.takeSamples(); !slices.Equal(got, want) {
				t.Fatalf("an unconfirmed write advanced progress: %v, want %v", got, want)
			}
			missing, err := target.Missing(t.Context(), p.id)
			must(t, err)
			if !slices.Equal(missing, p.refs[2:]) || !errors.Is(target.VerifyComplete(t.Context(), p.id), generation.ErrIncomplete) {
				t.Fatal("expected two durable objects and an incomplete generation")
			}

			result, err := p.run(t)
			must(t, err)
			p.checkCompleted(t, missing, result)
			if p.push && result.Counters.ObjectBytesSubmitted != transferProgressBytes(missing) ||
				!p.push && result.Counters.ObjectBytesReceived != transferProgressBytes(missing) {
				t.Fatal("resume transferred objects outside the remaining plan")
			}
			_, err = p.run(t)
			must(t, err)
			if got := p.takeSamples(); len(got) != 0 {
				t.Fatalf("completion replay advertised transfer progress: %v", got)
			}
		})
	}
}

func TestPeerTransferProgressCountsRetriedObjectsOnce(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			method := http.MethodPut
			if mode == "pull" {
				method = http.MethodGet
			}
			var requests atomic.Int64
			p := newTransferProgressCase(t, mode, false, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == method && strings.Contains(r.URL.Path, "/objects/") && requests.Add(1) == 1 {
						rec := httptest.NewRecorder()
						next.ServeHTTP(rec, r)
						if rec.Code != http.StatusOK {
							t.Errorf("expected a successful first exchange, got %d", rec.Code)
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			result, err := p.run(t)
			must(t, err)
			if requests.Load() != int64(len(p.refs)+1) {
				t.Fatalf("expected one physical retry, got %d requests for %d objects", requests.Load(), len(p.refs))
			}
			p.checkCompleted(t, p.refs, result)
		})
	}
}

func TestPeerTransferProgressExcludesRepair(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			p := newTransferProgressCase(t, mode, true, nil)
			result, err := p.run(t)
			must(t, err)
			p.checkCompleted(t, p.refs, result)

			target := p.f.a.replica
			bad := p.refs[0]
			name := filepath.Join(p.f.a.dir, "replica", "objects", bad.ID)
			data, err := os.ReadFile(name)
			must(t, err)
			data[0] ^= 1
			must(t, os.WriteFile(name, data, 0600))
			if !errors.Is(target.Complete(t.Context(), p.id), generation.ErrIncomplete) {
				t.Fatal("corruption not detected")
			}
			needs, err := target.RepairNeeds(t.Context())
			must(t, err)
			if len(needs) != 1 {
				t.Fatal("expected one repair incarnation")
			}
			token := needs[0].Token
			op := generation.Hash([]byte("repair " + token))
			if p.push {
				result, err = p.client.RepairPush(t.Context(), op, p.id, token, p.f.b.replica)
			} else {
				result, err = p.client.RepairPull(t.Context(), op, p.id, token, target)
			}
			must(t, err)
			must(t, target.VerifyComplete(t.Context(), p.id))
			if p.push && result.Counters.ObjectBytesSubmitted != int64(bad.Bytes) ||
				!p.push && result.Counters.ObjectBytesReceived != int64(bad.Bytes) {
				t.Fatal("repair did not transfer exactly the damaged object")
			}
			if got := p.takeSamples(); len(got) != 0 {
				t.Fatalf("repair produced ordinary transfer progress: %v", got)
			}
		})
	}
}
