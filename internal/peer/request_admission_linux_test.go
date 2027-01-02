package peer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerBeforeRequestRechecksRetryBeforeCountingOrSending(t *testing.T) {
	revoked := errors.New("fixture revoked before retry")
	for _, tc := range []struct {
		name      string
		retry     bool
		wantSends int64
	}{
		{"revoked-retry", false, 1},
		{"allowed-retry", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			f := newFixture(t)
			id, _ := f.seal(t, 1, "")
			catalog, err := f.b.replica.Catalog(ctx, id)
			must(t, err)
			refs, err := generation.Dependencies(catalog, f.trust)
			must(t, err)
			if len(refs) == 0 {
				t.Fatal("fixture did not produce an object")
			}
			ref := refs[0]
			payload, err := f.b.replica.ReadObject(ctx, id, ref)
			must(t, err)
			size := int64(len(payload))
			resource := "objects/" + ref.ID
			operation := generation.Hash([]byte("peer request admission"))
			var sent atomic.Int64
			limits := testLimits
			limits.Timeout = 25 * time.Second
			limits.Attempts = 2
			server := f.endpointWithLimits(t, f.a, f.policy(f.a, f.b), func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasSuffix(r.URL.Path, "/"+resource) || sent.Add(1) != 1 {
						next.ServeHTTP(w, r)
						return
					}
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, r)
					if rec.Code != http.StatusOK || rec.Header().Get(objectAlreadyPresentHeader) != "false" {
						t.Errorf("initial authenticated PUT returned HTTP %d", rec.Code)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					// The first PUT reached the real receiver, but the client
					// gets a retryable failure in place of its durable ACK.
					w.WriteHeader(http.StatusServiceUnavailable)
				})
			}, limits)
			client, err := NewClient(server.URL, f.a.id, f.b.cert, f.ca.roots, f.policy(f.b, f.a), f.b.journal, f.trust, limits)
			must(t, err)
			defer client.Close()
			_, err = client.request(ctx, operation, id, "push", http.MethodPut, "catalog", catalog, 1024, nil)
			must(t, err)
			client.ObjectTraffic = &ObjectTrafficMeter{}
			client.ObservePushedObject = func(PushedObjectBodyObservation) {
				t.Error("request emitted an acknowledgment before transfer validation")
			}
			var submitted atomic.Int64
			var checks int64
			client.BeforeRequest = func(ctx context.Context) error {
				must(t, ctx.Err())
				traffic := client.ObjectTraffic.Snapshot()
				if sent.Load() != checks || submitted.Load() != checks*size ||
					traffic.Requests != checks || traffic.Retries != 0 {
					t.Fatal("request was counted or sent before its admission check")
				}
				checks++
				if checks == 2 && !tc.retry {
					return revoked
				}
				return nil
			}

			reply, err := client.request(ctx, operation, id, "push", http.MethodPut, resource, payload, 1024, &submitted)
			if tc.retry {
				must(t, err)
				if reply.status != http.StatusOK || reply.objectBody.TransportReadBodyBytes != len(payload) ||
					reply.header.Get(objectAlreadyPresentHeader) != "true" {
					t.Fatal("permitted retry did not yield the receiver's measured replay ACK")
				}
			} else if !errors.Is(err, revoked) || reply.objectBody != (PushedObjectBodyObservation{}) {
				t.Fatal("revoked retry did not return the admission error without an ACK observation")
			}
			if checks != 2 || sent.Load() != tc.wantSends || submitted.Load() != tc.wantSends*size {
				t.Fatalf("checks=%d sent=%d submitted=%d", checks, sent.Load(), submitted.Load())
			}
			want := ObjectTraffic{
				Requests: tc.wantSends, BodyBytes: tc.wantSends * size,
				Retries: tc.wantSends - 1, RetryBodyBytes: (tc.wantSends - 1) * size,
			}
			got := client.ObjectTraffic.Snapshot()
			// Transport body closure can finish asynchronously after Do returns.
			got.Incomplete = false
			if got != want {
				t.Fatalf("observed traffic = %+v, want %+v", got, want)
			}
		})
	}
}
