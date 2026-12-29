package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/teststore"
)

func profile(s *teststore.Server) Profile {
	return Profile{Kind: s.Options.Kind, Endpoint: s.Endpoint(), Namespace: s.Options.Namespace, Region: func() string {
		if s.Options.Kind == "s3" {
			return s.Options.Region
		}
		return ""
	}(), MaxObjectBytes: s.Options.MaxObject, Concurrency: 2, RequestsPerSecond: 1000, Attempts: 3, TimeoutMillis: 2000, CredentialScope: "namespace", NoDelete: true}
}
func backend(t *testing.T, s *teststore.Server) *Backend {
	t.Helper()
	b, e := New(profile(s), Credentials{Access: "test-worker", Secret: "ephemeral-test-secret", ExpiresUnix: time.Now().Add(time.Minute).Unix()}, s.Roots)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(b.Close)
	return b
}

func TestRequestGateSharesPacingAndCooldownAcrossBackends(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte("shared-gate")), Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
		if key != "throttle" {
			return false
		}
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}})
	p := profile(s)
	p.Attempts = 1
	p.RequestsPerSecond = 2
	gate, err := NewRequestGate(p)
	if err != nil {
		t.Fatal(err)
	}
	client := func(p Profile, s *teststore.Server) *Backend {
		t.Helper()
		b, err := New(p, Credentials{Access: "test-worker", Secret: "ephemeral-test-secret", ExpiresUnix: time.Now().Add(time.Minute).Unix()}, s.Roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Close)
		return b
	}
	first, err := client(p, s).WithRequestGate(gate)
	if err != nil {
		t.Fatal(err)
	}
	second, err := client(p, s).WithRequestGate(gate)
	if err != nil {
		t.Fatal(err)
	}
	assertWait := func() {
		t.Helper()
		before := s.Snapshot().Requests
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if _, err := second.Get(ctx, "missing"); !errors.Is(err, context.DeadlineExceeded) || s.Snapshot().Requests != before {
			t.Fatal("waiting client used the target", err)
		}
	}
	ctx := context.Background()
	if _, err = first.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	assertWait()
	if _, err = first.Get(ctx, "throttle"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if until := second.NextRequest(); until != first.NextRequest() || time.Until(until) < 3*time.Second {
		t.Fatal("backend lost shared cooldown", until)
	}
	assertWait()

	other := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte("other-gate"))})
	independent := client(profile(other), other)
	if _, err = independent.WithRequestGate(gate); !errors.Is(err, ErrDenied) {
		t.Fatal("gate bound a different profile", err)
	}
	if _, err = independent.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) || other.Snapshot().Requests != 1 {
		t.Fatal("independent target stalled", err)
	}
}

func TestBoundedResponsePreservesReadErrorsAndLimits(t *testing.T) {
	const limit = 64 << 10
	data := bytes.Repeat([]byte("ab"), limit/2+1)
	for _, tc := range []struct {
		name   string
		length int64
		size   int
		err    error
	}{
		{"shorter than declared", limit, 1024, nil},
		{"longer than declared", 1024, limit, nil},
		{"unknown length", -1, limit, nil},
		{"truncated body", limit, 1024, io.ErrUnexpectedEOF},
		{"error after declared length", limit, limit, io.ErrClosedPipe},
		{"overflow byte", limit, limit + 2, nil},
		{"unknown length overflow", -1, limit + 2, nil},
	} {
		source := bytes.NewReader(data[:tc.size])
		var body io.Reader = source
		if tc.err != nil {
			body = io.MultiReader(source, iotest.ErrReader(tc.err))
		}
		if tc.err == io.ErrUnexpectedEOF {
			body = iotest.DataErrReader(body)
		}
		got, err := readBoundedResponse(http.MethodGet, body, tc.length, limit)
		want := min(tc.size, limit+1)
		if !errors.Is(err, tc.err) || !bytes.Equal(got, data[:want]) || source.Len() != tc.size-want {
			t.Fatalf("%s: got %d bytes, %d unread, error %v", tc.name, len(got), source.Len(), err)
		}
	}
	// A large hint within the admitted object limit must not reserve the
	// entire object up front for a tiny response.
	got, err := readBoundedResponse(http.MethodGet, bytes.NewReader(data[:1]), MaxPhysical, MaxPhysical)
	if err != nil || !bytes.Equal(got, data[:1]) || cap(got) >= MaxPhysical {
		t.Fatal("large sizing hint reserved the entire object", cap(got), err)
	}
}

func TestProtocolMultipartAndImmutableReadback(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(kind))})
			b := backend(t, s)
			ctx := context.Background()
			if e := b.Probe(ctx); e != nil {
				t.Fatal(e)
			}
			data := make([]byte, 150<<10)
			if _, e := rand.Read(data); e != nil {
				t.Fatal(e)
			}
			ref := generation.Object{ID: Hash(data), Bytes: len(data)}
			blob, e := Describe(ref, data, b.profile.MaxObjectBytes)
			if e != nil || len(blob.Parts) != 3 {
				t.Fatal("multipart description", e)
			}
			if e = b.PutBlob(ctx, ref, data); e != nil {
				t.Fatal(e)
			}
			changedProfile := b.profile
			changedProfile.MaxObjectBytes *= 2
			changedBackend, e := New(changedProfile, b.credentials, s.Roots)
			if e != nil {
				t.Fatal(e)
			}
			defer changedBackend.Close()
			if e = changedBackend.Probe(ctx); !errors.Is(e, ErrConflict) {
				t.Fatal("namespace layout changed silently", e)
			}
			got, e := b.ReadBlob(ctx, ref)
			if e != nil || !bytes.Equal(data, got) {
				t.Fatal("reassembled bytes differ", e)
			}
			if e = b.PutBlob(ctx, ref, data); e != nil {
				t.Fatal(e)
			}
			wrong := append([]byte(nil), data[:blob.Parts[0].Bytes]...)
			wrong[0] ^= 1
			if e = b.Put(ctx, "part-"+blob.Parts[0].ID, wrong); !errors.Is(e, ErrConflict) {
				t.Fatal("immutable object overwritten", e)
			}
			got, e = b.ReadBlob(ctx, ref)
			if e != nil || !bytes.Equal(data, got) {
				t.Fatal("duplicate changed data", e)
			}
			for _, count := range s.Snapshot().Writes {
				if count != 1 {
					t.Fatal("object rewritten")
				}
			}
			requests := s.Snapshot().Requests
			if e = b.Put(ctx, "too-large", make([]byte, b.profile.MaxObjectBytes+1)); !errors.Is(e, ErrCapacity) || s.Snapshot().Requests != requests {
				t.Fatal("local size admission failed", e)
			}
		})
	}
}

func TestPublicationRechecksSealedPartsBeforeMarker(t *testing.T) {
	writer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	maintenance := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	trust := generation.Trust{
		Domain: Hash([]byte("domain")), Repository: Hash([]byte("repository")), Epoch: 1,
		Writer: writer.Public().(ed25519.PublicKey), Maintenance: maintenance.Public().(ed25519.PublicKey),
	}
	const limit = 64 << 10
	first := bytes.Repeat([]byte{'a'}, limit)
	second := bytes.Repeat([]byte{'b'}, limit)
	data := bytes.Join([][]byte{first, second}, nil)
	ref := generation.Object{ID: Hash(data), Bytes: len(data)}
	rootData := []byte("root")
	root := generation.Object{ID: Hash(rootData), Bytes: len(rootData)}
	blob, err := Describe(ref, data, limit)
	if err != nil || len(blob.Parts) != 2 {
		t.Fatal("multipart description", err)
	}
	raw, err := generation.SignCatalog(generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: generation.KitFormat,
		Kits: []generation.Kit{{
			File: Hash([]byte("file")), Version: Hash([]byte("version")), Root: root, Objects: []generation.Object{ref},
		}},
	}, writer)
	if err != nil {
		t.Fatal(err)
	}
	id := Hash(raw)
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			// A temporary provider limit can differ from the bound namespace
			// layout. Keep the same endpoint, credentials and part size throughout.
			var reduced atomic.Bool
			var refused atomic.Int32
			replacement := bytes.Repeat([]byte{'c'}, limit)
			nextRef := generation.Object{ID: Hash(replacement), Bytes: len(replacement)}
			s := teststore.New(t, teststore.Options{
				Kind: kind, Namespace: Hash([]byte(trust.Domain + "/" + trust.Repository)), MaxObject: limit,
				Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
					if r.Method != http.MethodPut || !reduced.Load() || len(body) <= limit-1 {
						return false
					}
					if key == "part-"+nextRef.ID && r.ContentLength == limit && bytes.Equal(body, replacement) {
						refused.Add(1)
					}
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return true
				},
			})
			b := backend(t, s)
			if err := b.PutBlob(ctx, root, rootData); err != nil {
				t.Fatal(err)
			}
			for i, part := range blob.Parts {
				if err := b.PutPart(ctx, part, data[i*limit:(i+1)*limit]); err != nil {
					t.Fatal(err)
				}
			}
			reversed := blob
			reversed.Parts = []generation.Object{blob.Parts[1], blob.Parts[0]}
			if err := b.SealBlob(ctx, reversed); !errors.Is(err, ErrIntegrity) || s.Snapshot().Writes["blob-"+ref.ID] != 0 {
				t.Fatal("sealed reordered parts", err)
			}
			if err := b.SealBlob(ctx, blob); err != nil {
				t.Fatal(err)
			}
			assertUnpublished := func() {
				t.Helper()
				writes := s.Snapshot().Writes
				if writes["blob-"+id] != 0 || writes["complete-"+id] != 0 {
					t.Fatal("published catalog or marker with a damaged dependency")
				}
			}
			path := s.Path("part-" + blob.Parts[1].ID)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			var missing *MissingPart
			if err := b.Publish(ctx, raw, trust); !errors.As(err, &missing) || missing.Part != blob.Parts[1] {
				t.Fatal("lost part was not identified", err)
			}
			assertUnpublished()
			if err := os.WriteFile(path, first, 0600); err != nil {
				t.Fatal(err)
			}
			if err := b.Publish(ctx, raw, trust); !errors.Is(err, ErrIntegrity) {
				t.Fatal("same-size corruption was not detected", err)
			}
			assertUnpublished()
			if err := os.WriteFile(path, second, 0600); err != nil {
				t.Fatal(err)
			}
			if err := b.Publish(ctx, raw, trust); err != nil || s.Snapshot().Writes["complete-"+id] != 1 {
				t.Fatal("publication after repair failed", err)
			}
			if got, err := b.ReadBlob(ctx, ref); err != nil || !bytes.Equal(got, data) {
				t.Fatal("repaired blob did not round-trip", err)
			}
			t.Run("provider-413", func(t *testing.T) {
				ctx := t.Context()
				next, err := generation.VerifyCatalog(raw, trust)
				if err != nil {
					t.Fatal(err)
				}
				prefix := replacement[:limit-1]
				nextRoot := generation.Object{ID: Hash(prefix), Bytes: len(prefix)}
				next.Sequence, next.Parent, next.SnapshotUnix = 2, id, 2
				next.Kits[0].Root, next.Kits[0].Objects = nextRoot, []generation.Object{nextRef}
				next.Kits[0].Version = Hash([]byte("next-version"))
				signed, err := generation.SignCatalog(next, writer)
				if err != nil {
					t.Fatal(err)
				}
				nextID := Hash(signed)
				checkOld := func() {
					t.Helper()
					if got, err := b.Catalog(ctx, id, trust); err != nil || !bytes.Equal(got, raw) {
						t.Fatal("prior publication changed", err)
					}
					if got, err := b.ReadBlob(ctx, ref); err != nil || !bytes.Equal(got, data) {
						t.Fatal("prior multipart value changed", err)
					}
				}
				reduced.Store(true)
				if err := b.PutBlob(ctx, nextRoot, prefix); err != nil {
					t.Fatal("provider refused its exact limit", err)
				}
				if got, err := b.ReadBlob(ctx, nextRoot); err != nil || !bytes.Equal(got, prefix) {
					t.Fatal("provider limit bytes differ", err)
				}
				over := append(bytes.Clone(replacement), 'd')
				requests := s.Snapshot().Requests
				if err := b.PutPart(ctx, generation.Object{ID: Hash(over), Bytes: len(over)}, over); !errors.Is(err, ErrCapacity) || s.Snapshot().Requests != requests {
					t.Fatal("part above the advertised limit escaped local admission", err)
				}
				if err := b.PutBlob(ctx, nextRef, replacement); !errors.Is(err, ErrCapacity) || refused.Load() != 1 {
					t.Fatal("expected one HTTP 413 at the advertised limit", err, refused.Load())
				}
				if err := b.Publish(ctx, signed, trust); !errors.Is(err, ErrNotFound) {
					t.Fatal("missing replacement descriptor did not block publication", err)
				}
				writes := s.Snapshot().Writes
				if writes["part-"+nextRef.ID] != 0 || writes["blob-"+nextRef.ID] != 0 ||
					writes["blob-"+nextID] != 0 || writes["complete-"+nextID] != 0 {
					t.Fatal("oversized part or incomplete generation became durable")
				}
				checkOld()
				reduced.Store(false)
				if err := b.PutBlob(ctx, nextRef, replacement); err != nil {
					t.Fatal("retry after provider correction failed", err)
				}
				if err := b.Publish(ctx, signed, trust); err != nil {
					t.Fatal(err)
				}
				if got, err := b.Catalog(ctx, nextID, trust); err != nil || !bytes.Equal(got, signed) {
					t.Fatal("new publication differs", err)
				}
				if got, err := b.ReadBlob(ctx, nextRef); err != nil || !bytes.Equal(got, replacement) {
					t.Fatal("replacement bytes differ", err)
				}
				writes = s.Snapshot().Writes
				if writes["part-"+nextRoot.ID] != 1 || writes["part-"+nextRef.ID] != 1 ||
					writes["complete-"+nextID] != 1 || writes["complete-"+id] != 1 {
					t.Fatal("unexpected durable writes across provider limit change")
				}
				checkOld()
			})
		})
	}
}

func TestProtocolProbeStaysBoundedAcrossRestartsConcurrentWorkersAndLostReply(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			var lost atomic.Bool
			s := teststore.New(t, teststore.Options{
				Kind: kind, Namespace: Hash([]byte("bounded-probe-" + kind)),
				AfterWrite: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
					if strings.HasPrefix(key, "probe-") && lost.CompareAndSwap(false, true) {
						conn, _, e := w.(http.Hijacker).Hijack()
						if e == nil {
							conn.Close()
						}
						return true
					}
					return false
				},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for range 4 {
				b := backend(t, s)
				if e := b.Probe(ctx); e != nil {
					t.Fatal(e)
				}
				b.Close()
			}
			result := make(chan error, 3)
			for range 3 {
				b := backend(t, s)
				go func() { result <- b.Probe(ctx) }()
			}
			for range 3 {
				if e := <-result; e != nil {
					t.Fatal(e)
				}
			}
			snapshot := s.Snapshot()
			if !lost.Load() || len(snapshot.Writes) != 2 {
				t.Fatal("probe retry accumulated objects", snapshot.Writes)
			}
			probe := ""
			for key, count := range snapshot.Writes {
				if count != 1 {
					t.Fatal("diagnostic object overwritten", key, count)
				}
				if strings.HasPrefix(key, "probe-") {
					probe = key
				}
			}
			if probe == "" || snapshot.Writes["layout"] != 1 {
				t.Fatal(snapshot.Writes)
			}
			// Corruption is preserved and refused; the probe is not silently reset.
			bad := bytes.Repeat([]byte{0x7f}, 32)
			if e := os.WriteFile(s.Path(probe), bad, 0600); e != nil {
				t.Fatal(e)
			}
			if e := backend(t, s).Probe(ctx); !errors.Is(e, ErrConflict) {
				t.Fatal("changed probe accepted", e)
			}
			got, e := os.ReadFile(s.Path(probe))
			if e != nil || !bytes.Equal(got, bad) || len(s.Snapshot().Writes) != 2 {
				t.Fatal("probe corruption overwritten", e)
			}
		})
	}
}
func TestProtocolRetriesAndLostReply(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			data := []byte("opaque payload")
			part := generation.Object{ID: Hash(data), Bytes: len(data)}
			name := "part-" + part.ID
			// Lose a durable reply both with retries left and on the last attempt.
			for _, throttled := range []int32{0, 2} {
				var puts, gets atomic.Int32
				var pending, blindRetry, cut atomic.Bool
				s := teststore.New(t, teststore.Options{
					Kind: kind, Namespace: Hash([]byte(kind)),
					Before: func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
						if key != name {
							return false
						}
						// Count attempts before the target can reject a duplicate with 412.
						switch r.Method {
						case http.MethodGet:
							gets.Add(1)
							pending.Store(false)
						case http.MethodPut:
							if pending.Swap(true) {
								blindRetry.Store(true)
							}
							if puts.Add(1) <= throttled {
								w.Header().Set("Retry-After", "0")
								w.WriteHeader(http.StatusTooManyRequests)
								return true
							}
						}
						return false
					},
					AfterWrite: func(_ http.ResponseWriter, _ *http.Request, _, key string, _ []byte) bool {
						if key == name && !cut.Swap(true) {
							panic(http.ErrAbortHandler)
						}
						return false
					},
				})
				b := backend(t, s)
				err := b.PutPart(t.Context(), part, data)
				if err != nil && !errors.Is(err, ErrUnavailable) {
					t.Fatal(err)
				}
				if !cut.Load() || err == nil && pending.Load() {
					t.Fatalf("throttled=%d: missing lost reply or unverified success", throttled)
				}
				// A new invocation must check the existing bytes without another PUT.
				before := gets.Load()
				if err := b.PutPart(t.Context(), part, data); err != nil {
					t.Fatal(err)
				}
				if s.Snapshot().Writes[name] != 1 || puts.Load() != throttled+1 || blindRetry.Load() ||
					pending.Load() || gets.Load() == before {
					t.Fatalf("throttled=%d: unexpected part replay, PUT=%d GET=%d blind retry=%t", throttled, puts.Load(), gets.Load(), blindRetry.Load())
				}
			}
		})
	}
}
func TestUncertainCreateRefusesUnverifiedReadback(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		for _, fault := range []string{"denied", "unavailable", "conflict"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				data := []byte("durable immutable part")
				key := "part-" + Hash(data)
				var written atomic.Bool
				var puts, reads atomic.Int32
				target := teststore.New(t, teststore.Options{
					Kind: kind, Namespace: Hash([]byte(t.Name())),
					Before: func(w http.ResponseWriter, r *http.Request, _, id string, _ []byte) bool {
						if id != key {
							return false
						}
						if r.Method == http.MethodPut {
							puts.Add(1)
						}
						if !written.Load() || r.Method != http.MethodGet {
							return false
						}
						reads.Add(1)
						switch fault {
						case "denied":
							w.WriteHeader(http.StatusForbidden)
						case "unavailable":
							w.WriteHeader(http.StatusServiceUnavailable)
						case "conflict":
							_, _ = w.Write([]byte("changed immutable part"))
						}
						return true
					},
					AfterWrite: func(w http.ResponseWriter, _ *http.Request, _, id string, _ []byte) bool {
						if id != key {
							return false
						}
						written.Store(true)
						w.WriteHeader(http.StatusBadGateway)
						return true
					},
				})
				want := map[string]error{"denied": ErrDenied, "unavailable": ErrUnavailable, "conflict": ErrConflict}[fault]
				for i := 1; i <= 2; i++ {
					// Fresh backend, no in-memory knowledge of the previous operation.
					b := backend(t, target)
					before := reads.Load()
					err := b.Put(t.Context(), key, data)
					b.Close()
					if !errors.Is(err, want) || puts.Load() != 1 || reads.Load() <= before || target.Snapshot().Writes[key] != 1 {
						t.Fatalf("call %d issued a blind write or accepted an unverified part: %v", i, err)
					}
				}
			})
		}
	}
}

func TestProtocolLongThrottlePersistsAcrossCalls(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		for _, hint := range []string{"60", "184467440737095516160"} {
			for _, method := range []string{http.MethodGet, http.MethodPut} {
				t.Run(kind+"/"+hint+"/"+method, func(t *testing.T) {
					var gets, puts atomic.Int32
					s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(kind)), Before: func(w http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
						switch r.Method {
						case http.MethodGet:
							gets.Add(1)
						case http.MethodPut:
							puts.Add(1)
						}
						if r.Method != method {
							return false // Let the preflight GET miss before throttling the PUT.
						}
						w.Header().Set("Retry-After", hint)
						w.WriteHeader(http.StatusTooManyRequests)
						return true
					}})
					b := backend(t, s)
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					data := []byte("opaque")
					if e := b.Put(ctx, "throttled", data); !errors.Is(e, ErrUnavailable) {
						t.Fatal("long throttle not returned", e)
					}
					var wantPuts int32
					if method == http.MethodPut {
						wantPuts = 1
					}
					next := b.NextRequest()
					if gets.Load() != 1 || puts.Load() != wantPuts || time.Until(next) <= 30*time.Second {
						t.Fatal("unexpected attempts or missing long cooldown", gets.Load(), puts.Load())
					}
					// Bound both local admissions without waiting for the server cooldown.
					b.profile.TimeoutMillis = 20
					if _, e := b.Get(ctx, "throttled"); !errors.Is(e, context.DeadlineExceeded) {
						t.Fatal("queued GET ignored timeout", e)
					}
					if e := b.Put(ctx, "throttled", data); !errors.Is(e, context.DeadlineExceeded) {
						t.Fatal("queued PUT ignored timeout", e)
					}
					snapshot := s.Snapshot()
					if ctx.Err() != nil || !b.NextRequest().Equal(next) || snapshot.Requests != 1+int(wantPuts) ||
						gets.Load() != 1 || puts.Load() != wantPuts || len(snapshot.Writes) != 0 {
						t.Fatal("subsequent call bypassed or changed server cooldown")
					}
				})
			}
		}
	}
}
func TestProtocolFaultsNeverBecomeVerified(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		for _, fault := range []string{"false-ack", "truncated", "corrupt", "quota"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				var enabled atomic.Bool
				s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(kind + fault)), Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
					if !enabled.Load() || !strings.HasPrefix(key, "part-") {
						return false
					}
					if fault == "false-ack" && r.Method == "PUT" {
						w.WriteHeader(201)
						return true
					}
					if fault == "quota" && r.Method == "PUT" {
						w.WriteHeader(507)
						return true
					}
					if r.Method == "GET" && (fault == "truncated" || fault == "corrupt") {
						data := []byte("opaque-payload")
						w.Header().Set("Content-Length", strconv.Itoa(len(data)))
						if fault == "truncated" {
							data = data[:3]
						} else {
							data[0] ^= 1
						}
						_, _ = w.Write(data)
						return true
					}
					return false
				}})
				b := backend(t, s)
				data := []byte("opaque-payload")
				part := generation.Object{ID: Hash(data), Bytes: len(data)}
				if fault == "truncated" || fault == "corrupt" {
					if e := b.PutPart(context.Background(), part, data); e != nil {
						t.Fatal(e)
					}
				}
				enabled.Store(true)
				var e error
				if fault == "truncated" || fault == "corrupt" {
					_, e = b.ReadPart(context.Background(), part)
				} else {
					e = b.PutPart(context.Background(), part, data)
				}
				if e == nil {
					t.Fatal("fault accepted as verified")
				}
			})
		}
	}
}
func TestProtocolAuthorizationRoutesAndCapabilityProbe(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			var redirected atomic.Int64
			other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
			defer other.Close()
			var redirect, ignoreConditional atomic.Bool
			dir := teststore.Root(t)
			ns := Hash([]byte(kind))
			s := teststore.New(t, teststore.Options{Kind: kind, Namespace: ns, Directory: dir, Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
				if redirect.Load() {
					http.Redirect(w, r, other.URL, 307)
					return true
				}
				if ignoreConditional.Load() && r.Method == "PUT" {
					if e := os.WriteFile(dir+"/"+ns+"-"+key, body, 0600); e != nil {
						w.WriteHeader(500)
					} else {
						w.WriteHeader(201)
					}
					return true
				}
				return false
			}})
			b := backend(t, s)
			ctx := context.Background()
			redirect.Store(true)
			if b.Probe(ctx) == nil || redirected.Load() != 0 {
				t.Fatal("unapproved redirect followed")
			}
			redirect.Store(false)
			ignoreConditional.Store(true)
			if e := b.Probe(ctx); !errors.Is(e, ErrUnsupported) {
				t.Fatal("conditional-write violation accepted", e)
			}
			ignoreConditional.Store(false)
			p := profile(s)
			p.Endpoint = strings.Replace(p.Endpoint, "https://", "http://", 1)
			if _, e := New(p, b.credentials, s.Roots); e == nil {
				t.Fatal("plaintext accepted")
			}
			p = profile(s)
			p.Namespace = Hash([]byte("unauthorized namespace"))
			wrong, e := New(p, b.credentials, s.Roots)
			if e != nil {
				t.Fatal(e)
			}
			defer wrong.Close()
			if !errors.Is(wrong.Probe(ctx), ErrDenied) {
				t.Fatal("namespace escaped")
			}
			wrongCA, e := New(profile(s), b.credentials, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer wrongCA.Close()
			if wrongCA.Probe(ctx) == nil {
				t.Fatal("untrusted TLS certificate accepted")
			}
			b.credentials.ExpiresUnix = time.Now().Unix() - 1
			if !errors.Is(b.Probe(ctx), ErrDenied) {
				t.Fatal("expired authority accepted")
			}
		})
	}
}
