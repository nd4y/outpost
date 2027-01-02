package peer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerPublicationCapacityBeforeObjects(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			id, version := f.seal(t, 1, "")
			raw, err := f.b.replica.Catalog(testContext, id)
			must(t, err)
			refs, err := generation.Dependencies(raw, f.trust)
			must(t, err)
			if len(refs) < 2 {
				t.Fatal("partial reception needs at least two dependencies")
			}
			var data int64
			for _, ref := range refs {
				data += diskbudget.WriteCharge(ref.Bytes)
			}
			var allow atomic.Bool
			var calls, objectRequests atomic.Int32
			limits := testLimits
			limits.CheckPublication = func(_ context.Context, need diskbudget.Peak) error {
				calls.Add(1)
				if allow.Load() {
					return nil
				}
				return &diskbudget.PeakError{Required: need, Available: need, Shared: need.Data + need.Spool - 1}
			}
			clientNode, target := f.b, f.a
			if mode == "pull" {
				clientNode, target = f.a, f.b
			}
			server := f.endpointWithLimits(t, target, f.policy(target, clientNode), func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.Contains(r.URL.Path, "/objects/") {
						objectRequests.Add(1)
					}
					next.ServeHTTP(w, r)
				})
			}, limits)
			client := f.client(t, clientNode, target, server.URL, f.policy(clientNode, target))
			client.limits = limits
			op := generation.Hash([]byte("resume after capacity refusal"))
			transfer := func() (Result, error) {
				if mode == "push" {
					return client.Push(testContext, op, id, f.b.replica)
				}
				return client.Pull(testContext, op, id, f.a.replica)
			}
			refused := func(attempt int32, wantData int64) {
				t.Helper()
				result, err := transfer()
				var short *diskbudget.PeakError
				if !errors.Is(err, ErrCapacity) || !errors.As(err, &short) || !short.Shortfall() ||
					short.Required.Data != wantData || short.Required.Spool <= 0 || short.Available != short.Required ||
					short.Shared != wantData+short.Required.Spool-1 {
					t.Fatalf("missing or incorrect publication estimate: %v", err)
				}
				estimate, estimateErr := f.a.replica.EstimatePublication(testContext, raw, refs)
				must(t, estimateErr)
				var metadata int64
				for _, size := range estimate.MetadataSizes {
					metadata += diskbudget.WriteCharge(size)
				}
				for _, size := range generation.PublicationJournalWrites() {
					metadata += diskbudget.WriteCharge(size)
				}
				if short.Required.Spool != metadata {
					t.Fatal("missing publication audit peak", short.Required.Spool, metadata)
				}
				if calls.Load() != attempt || objectRequests.Load() != 0 || result.Counters != (Counters{}) || result.Receipt != (Receipt{}) || result.TargetReceipt != nil {
					t.Fatal("refusal must precede all object traffic and publication")
				}
				status, err := f.a.replica.Status(testContext)
				must(t, err)
				if len(status.Complete) != 0 || len(status.Receiving) != 1 || status.Receiving[0] != id {
					t.Fatal("catalog was lost or published after refusal")
				}
				job, err := client.journal.Read(testContext, client.binding(op, id, mode))
				must(t, err)
				if job.Phase != "RETRYABLE" || job.LastReceipt != nil {
					t.Fatal("refused operation should remain retryable without a receipt")
				}
			}
			refused(1, data)
			if mode == "push" {
				if _, err := client.request(testContext, op, id, mode, http.MethodPost, "missing", nil, generation.MaxCatalog, nil); !errors.Is(err, ErrDenied) {
					t.Fatalf("refused catalog allowed a continuation: %v", err)
				}
			}
			// A dependency can become local through another admitted reception.
			body, err := f.b.replica.ReadObject(testContext, id, refs[0])
			must(t, err)
			must(t, f.a.replica.Put(testContext, id, refs[0].ID, body))
			refused(2, data-diskbudget.WriteCharge(len(body)))
			allow.Store(true)
			_, err = transfer()
			must(t, err)
			allow.Store(false)
			_, err = transfer()
			must(t, err)
			if calls.Load() != 3 || objectRequests.Load() == 0 {
				t.Fatal("missing admission on resume or repeated admission of a complete generation")
			}
			restore(t, f, f.a, id, version, f.old)
		})
	}
}

func TestPeerCatalogCapacityOnBeginFailure(t *testing.T) {
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	raw, err := f.b.replica.Catalog(testContext, id)
	must(t, err)
	op := generation.Hash([]byte("catalog capacity"))
	f.a.replica.Admit = func(string, int) (func(bool) error, error) {
		return nil, syscall.ENOSPC
	}
	var calls atomic.Int32
	limits := testLimits
	limits.CheckPublication = func(_ context.Context, need diskbudget.Peak) error {
		if calls.Add(1) == 1 {
			return &diskbudget.PeakError{Required: need}
		}
		// An improving estimate must not override the failed durable write.
		return nil
	}
	server := f.endpointWithLimits(t, f.a, f.policy(f.a, f.b), nil, limits)
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	send := func(b []byte) error {
		_, err := client.request(testContext, op, generation.Hash(b), "push", http.MethodPut, "catalog", b, 1024, nil)
		return err
	}
	if err := send(append(raw, ' ')); err == nil || errors.Is(err, ErrCapacity) || calls.Load() != 0 {
		t.Fatal("unverified catalog reached admission")
	}
	var short *diskbudget.PeakError
	if err := send(raw); !errors.Is(err, ErrCapacity) || !errors.As(err, &short) || short.Required.Data <= 0 || short.Required.Spool <= diskbudget.WriteCharge(len(raw)) {
		t.Fatalf("missing estimate for refused catalog: %v", err)
	}
	if err := send(raw); err != ErrCapacity || calls.Load() != 2 {
		t.Fatalf("failed Begin was overridden or given a false estimate: %v", err)
	}
	legacy := f.endpoint(t, f.a, f.policy(f.a, f.b), nil)
	client = f.client(t, f.b, f.a, legacy.URL, f.policy(f.b, f.a))
	if err := send(raw); err != ErrCapacity || calls.Load() != 2 {
		t.Fatal("a peer without a publication callback must retain the generic refusal")
	}
	status, err := f.a.replica.Status(testContext)
	must(t, err)
	if len(status.Receiving)+len(status.Complete) != 0 {
		t.Fatal("refused catalog admitted while estimating")
	}
}

func TestPeerCatalogCapacityWire(t *testing.T) {
	valid := diskbudget.PeakError{Required: diskbudget.Peak{Data: 2, Spool: 1}, Available: diskbudget.Peak{Data: 1, Spool: 1}, Shared: 3}
	write := func(err error) *http.Response {
		t.Helper()
		w := httptest.NewRecorder()
		failCatalogCapacity(w, err)
		if w.Code != http.StatusInsufficientStorage {
			t.Fatalf("wrong status %d", w.Code)
		}
		return w.Result()
	}
	read := func(r *http.Response) error {
		defer r.Body.Close()
		return readCatalogCapacity(r)
	}
	var got *diskbudget.PeakError
	if err := read(write(&valid)); !errors.As(err, &got) || *got != valid {
		t.Fatalf("capacity detail was not preserved: %v", err)
	}
	denied := httptest.NewRecorder()
	failCatalogCapacity(denied, errors.Join(ErrDenied, &valid))
	if denied.Code != http.StatusForbidden || denied.Body.String() != http.StatusText(http.StatusForbidden)+"\n" {
		t.Fatal("denial disclosed capacity information")
	}
	for _, refusal := range []error{ErrCapacity, &diskbudget.PeakError{}, &diskbudget.PeakError{Required: valid.Required, Shared: -1}} {
		if read(write(refusal)) != ErrCapacity {
			t.Fatal("generic or invalid refusal supplied a numeric detail")
		}
	}
	b, err := json.Marshal(valid)
	must(t, err)
	raw := string(b)
	for _, body := range []string{
		"", raw + "\n", raw + raw, raw[:len(raw)-1] + `,"sharedBytes":3}`, raw[:len(raw)-1] + `,"extra":0}`,
		strings.Replace(raw, `,"sharedBytes":3`, "", 1), strings.Replace(raw, `"sharedBytes":3`, `"sharedBytes":-1`, 1),
		strings.Replace(raw, `"sharedBytes":3`, `"sharedBytes":1152921504606846977`, 1),
		strings.Replace(raw, `"dataBytes":2`, `"dataBytes":1`, 1), raw + strings.Repeat(" ", maxCatalogCapacity),
	} {
		r := &http.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
		if read(r) != ErrCapacity {
			t.Fatal("noncanonical or inconsistent detail accepted")
		}
	}
	encoded := write(&valid)
	encoded.Header.Set("Content-Encoding", "gzip")
	if read(encoded) != ErrCapacity {
		t.Fatal("encoded detail accepted")
	}
	mismatched := write(&valid)
	mismatched.ContentLength = int64(len(raw) + 1)
	if read(mismatched) != ErrCapacity {
		t.Fatal("inconsistent response size accepted")
	}
}
