package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestHTTPMeterCountsRetriesAndDoesNotMixOperations(t *testing.T) {
	var lost atomic.Bool
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte("transfer-meter")), AfterWrite: func(w http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
		if r.Method == http.MethodPut && lost.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}})
	b := backend(t, s)
	ctx, meter := WithHTTPMeter(context.Background(), b.Profile())
	data := bytes.Repeat([]byte{14}, 8192)
	key := "part-" + Hash(data)
	if err := b.Put(ctx, key, data); err != nil {
		t.Fatal(err)
	}
	otherCtx, other := WithHTTPMeter(context.Background(), b.Profile())
	if _, err := b.Get(otherCtx, key); err != nil {
		t.Fatal(err)
	}
	n := int64(len(data))
	got := meter.Snapshot()
	if got.Incomplete || got.Requests != 3 || got.PutRequests != 1 || got.GetRequests != 2 || got.RequestBytes != n || got.ObjectRequestBytes != n || got.RepeatedRequestBytes != 0 || got.ResponseBytes != n || got.ObjectResponseBytes != n {
		t.Fatal("wrong observed retry or body counts", got)
	}
	if second := other.Snapshot(); second.Requests != 1 || second.RequestBytes != 0 || second.ResponseBytes != n {
		t.Fatal("unrelated operation changed counters", second)
	}
}

func TestHTTPMeterCountsOnlyVerifiedMissRetries(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			var declined atomic.Bool
			s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(t.Name())),
				Before: func(w http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
					if r.Method == http.MethodPut && declined.CompareAndSwap(false, true) {
						w.WriteHeader(http.StatusServiceUnavailable)
						return true
					}
					return false
				},
			})
			b := backend(t, s)
			ctx, meter := WithHTTPMeter(t.Context(), b.Profile())
			data := bytes.Repeat([]byte{7}, 8192)
			key := "part-" + Hash(data)
			if err := b.Put(ctx, key, data); err != nil {
				t.Fatal(err)
			}
			got, n := meter.Snapshot(), int64(len(data))
			if got.Incomplete || got.Requests != 5 || got.PutRequests != 2 || got.GetRequests != 3 ||
				got.RequestBytes != 2*n || got.ObjectRequestBytes != 2*n || got.RepeatedRequestBytes != n ||
				got.ResponseBytes != n || got.ObjectResponseBytes != n || s.Snapshot().Writes[key] != 1 {
				t.Fatal("missing or duplicate traffic after a confirmed miss", got)
			}
		})
	}
}

func TestHTTPMeterDistinguishesWebDAVStagingAndFinalReadback(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", MoveOnly: true, Namespace: Hash([]byte("move-meter"))})
	b, options := moveBackend(t, s)
	budget, err := NewHTTPBodyBudget(16 << 20)
	if err != nil {
		t.Fatal(err)
	}
	b, err = b.WithHTTPBodyBudget(budget)
	if err != nil {
		t.Fatal(err)
	}
	book := openMoveTest(t, options)
	defer book.Close()
	ctx := WithWriteAttempts(context.Background(), book)
	if err := b.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	ctx, meter := WithHTTPMeter(ctx, b.Profile())
	data := bytes.Repeat([]byte{7}, 8192)
	key := "part-" + Hash(data)
	if err := b.Put(ctx, key, data); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, key); err != nil {
		t.Fatal(err)
	}
	n := int64(len(data))
	got := meter.Snapshot()
	if got.Requests != 6 || got.GetRequests != 4 || got.PutRequests != 1 || got.MoveRequests != 1 || got.RequestBytes != n || got.ObjectRequestBytes != n || got.RepeatedRequestBytes != 0 || got.ResponseBytes != 3*n || got.StagingResponseBytes != n || got.ObjectResponseBytes != 2*n {
		t.Fatal("staging and final readback counts were confused", got)
	}
}

type meterRoundTripFunc func(*http.Request) (*http.Response, error)

func (f meterRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConditionalAdmissionSeparatesReadAndWriteTimeouts(t *testing.T) {
	for _, shared := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			p := Profile{Kind: "webdav", Namespace: Hash([]byte("paced")), Endpoint: "https://paced.invalid/objects",
				MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 10, Attempts: 1, TimeoutMillis: 150,
				CredentialScope: "namespace", NoDelete: true}
			if shared {
				p.RequestsPerSecond = 1000
			}
			b, err := New(p, Credentials{Access: "test", Secret: "fixture", ExpiresUnix: time.Now().Add(time.Hour).Unix()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if shared {
				account, e := NewAccountRequestGate(1, 10)
				if e != nil {
					t.Fatal(e)
				}
				b, err = b.WithAccountRequestGate(account)
				if err != nil {
					t.Fatal(err)
				}
			}
			if delay := b.gate.reserve(b.account); delay != 0 {
				t.Fatal(delay)
			}
			data := []byte("immutable")
			start := time.Now()
			methods := []string{http.MethodGet, http.MethodPut, http.MethodGet}
			calls := 0
			b.client.Transport = meterRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if calls >= len(methods) || r.Method != methods[calls] {
					t.Fatalf("unexpected request %d %s", calls, r.Method)
				}
				calls++
				if r.Body != nil {
					_ = r.Body.Close()
				}
				code := []int{404, 201, 200}[calls-1]
				res := &http.Response{StatusCode: code, Header: make(http.Header), Body: http.NoBody, Request: r}
				if code == 200 {
					res.Body = io.NopCloser(bytes.NewReader(data))
					res.ContentLength = int64(len(data))
				}
				return res, nil
			})
			if err = b.Put(t.Context(), "part-"+Hash(data), data); err != nil || calls != 3 || time.Since(start) != 300*time.Millisecond {
				t.Fatalf("shared=%t calls=%d elapsed=%s err=%v", shared, calls, time.Since(start), err)
			}
		})
	}
}

func TestHTTPMeterMeasuresPartialReadsAndTransportBodyReplays(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte("partial-meter"))})
	b := backend(t, s)
	budget, err := NewHTTPBodyBudget(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	b, err = b.WithHTTPBodyBudget(budget)
	if err != nil {
		t.Fatal(err)
	}
	b.profile.Attempts = 1
	b.client.Transport = meterRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if _, err := io.ReadFull(r.Body, make([]byte, 2)); err != nil {
			return nil, err
		}
		if err := r.Body.Close(); err != nil {
			return nil, err
		}
		body, err := r.GetBody()
		if err != nil {
			return nil, err
		}
		defer body.Close()
		if _, err = io.ReadFull(body, make([]byte, 3)); err != nil {
			return nil, err
		}
		return nil, errors.New("synthetic transport interruption")
	})
	ctx, meter := WithHTTPMeter(context.Background(), b.Profile())
	data := bytes.Repeat([]byte{4}, 8192)
	if _, _, err := b.request(ctx, http.MethodPut, "part-"+Hash(data), data); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expected transport failure", err)
	}
	got := meter.Snapshot()
	if got.Incomplete || got.Requests != 1 || got.RequestBytes != 5 || got.ObjectRequestBytes != 5 || got.RepeatedRequestBytes != 2 || got.ResponseBytes != 0 {
		t.Fatal("unconsumed bytes counted as transferred", got)
	}
}
