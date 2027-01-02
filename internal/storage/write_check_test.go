//go:build linux

package storage

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestWriteCheckCancellationAfterConditionalGet(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(t.Name()))})
			b := backend(t, s)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx, meter := WithHTTPMeter(ctx, b.Profile())
			checks := 0
			ctx = WithWriteCheck(ctx, func(context.Context) error {
				checks++
				if s.Snapshot().Requests != 1 || meter.Snapshot().GetRequests != 1 {
					t.Fatal("check did not follow the conditional GET")
				}
				cancel()
				return nil
			})
			if err := b.Put(ctx, "missing", []byte("value")); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost before PUT", err)
			}
			if snap := s.Snapshot(); checks != 1 || snap.Requests != 1 || len(snap.Writes) != 0 || meter.Snapshot().PutRequests != 0 {
				t.Fatal("canceled write reached the transport", checks, snap)
			}
		})
	}
}

func TestWriteCheckRechecksAfterTemporaryFailure(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "s3", Namespace: Hash([]byte(t.Name())),
		Before: func(w http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
			if r.Method != http.MethodPut {
				return false
			}
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}})
	b := backend(t, s)
	ctx, meter := WithHTTPMeter(context.Background(), b.Profile())
	checks := 0
	stale := errors.New("authorization changed")
	ctx = WithWriteCheck(ctx, func(context.Context) error {
		checks++
		if meter.Snapshot().GetRequests != int64(checks) {
			t.Fatal("attempt did not recheck after its own GET")
		}
		if checks == 1 {
			return nil
		}
		return stale
	})
	if err := b.Put(ctx, "missing", []byte("value")); !errors.Is(err, stale) {
		t.Fatal("retry ignored changed authorization", err)
	}
	if snap := s.Snapshot(); checks != 2 || snap.Requests != 3 || len(snap.Writes) != 0 || meter.Snapshot().PutRequests != 1 {
		t.Fatal("expected only GET, failed PUT and reconciliation GET", checks, snap)
	}
}

func TestWriteCheckNestedDenialPreservesReads(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte(t.Name()))})
	b := backend(t, s)
	data := []byte("value")
	if err := b.Put(context.Background(), "existing", data); err != nil {
		t.Fatal(err)
	}
	for _, deny := range []string{"first", "second"} {
		t.Run(deny, func(t *testing.T) {
			calls := ""
			guard := func(name string) func(context.Context) error {
				return func(context.Context) error {
					calls += name
					if name == deny {
						return ErrDenied
					}
					return nil
				}
			}
			ctx := WithWriteCheck(context.Background(), guard("first"))
			ctx = WithWriteCheck(ctx, guard("second"))
			before := s.Snapshot().Requests
			if got, err := b.Get(ctx, "existing"); err != nil || !bytes.Equal(got, data) {
				t.Fatal("ordinary GET blocked", err)
			}
			if err := b.Put(ctx, "existing", data); err != nil || calls != "" {
				t.Fatal("exact duplicate invoked a write check", calls, err)
			}
			if err := b.Put(ctx, "missing", data); !errors.Is(err, ErrDenied) {
				t.Fatal("nested denial ignored", err)
			}
			want := "first"
			if deny == "second" {
				want += "second"
			}
			if snap := s.Snapshot(); calls != want || snap.Requests != before+3 || len(snap.Writes) != 1 || snap.Writes["existing"] != 1 {
				t.Fatal("guards must stop at first denial without a write", calls, snap)
			}
		})
	}
}

func TestWriteCheckWebDAVMoveReusesStageAfterDenial(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", MoveOnly: true, Namespace: Hash([]byte(t.Name()))})
	b, options := moveBackend(t, s)
	book := openMoveTest(t, options)
	defer book.Close()
	ctx, meter := WithHTTPMeter(WithWriteAttempts(context.Background(), book), b.Profile())
	data := []byte("staged value")
	key := "part-" + Hash(data)
	checks := 0
	guarded := WithWriteCheck(ctx, func(context.Context) error {
		checks++
		if checks == 1 {
			return nil
		}
		if meter.Snapshot().StagingResponseBytes != int64(len(data)) {
			t.Fatal("MOVE checked before staging readback")
		}
		return ErrDenied
	})
	if err := b.Put(guarded, key, data); !errors.Is(err, ErrDenied) {
		t.Fatal("MOVE was not denied", err)
	}
	if snap := s.Snapshot(); checks != 2 || snap.Requests != 3 || len(snap.Writes) != 1 || snap.Writes[key] != 0 || meter.Snapshot().MoveRequests != 0 {
		t.Fatal("denied MOVE must leave only the staged object", checks, snap)
	}
	if err := b.Put(ctx, key, data); err != nil {
		t.Fatal("could not resume staged publication", err)
	}
	counts := meter.Snapshot()
	if snap := s.Snapshot(); counts.PutRequests != 1 || counts.MoveRequests != 1 || len(snap.Writes) != 2 || snap.Writes[key] != 1 {
		t.Fatal("resumed publication repeated a mutation", counts, snap)
	}
}
