package peer

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

func TestPushCatalogReadmissionRevokesStaleTransfer(t *testing.T) {
	for _, mode := range []string{"ordinary", "repair"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := newFixture(t)
			id, version := f.seal(t, 1, "")
			catalog, err := f.b.replica.Catalog(ctx, id)
			must(t, err)
			refs, err := generation.Dependencies(catalog, f.trust)
			must(t, err)
			if len(refs) == 0 {
				t.Fatal("fixture requires a payload")
			}
			ref := refs[0]
			for _, candidate := range refs[1:] {
				if candidate.Bytes < ref.Bytes {
					ref = candidate
				}
			}
			payload, err := f.b.replica.ReadObject(ctx, id, ref)
			must(t, err)

			var allow atomic.Bool
			var checks atomic.Int32
			allow.Store(true)
			limits := testLimits
			limits.CheckPublication = func(_ context.Context, need diskbudget.Peak) error {
				checks.Add(1)
				if allow.Load() {
					return nil
				}
				return &diskbudget.PeakError{Required: need, Available: need, Shared: need.Data + need.Spool - 1}
			}
			sender, receiver := f.policy(f.b, f.a), f.policy(f.a, f.b)
			if mode == "repair" {
				sender, receiver = withRepair(sender), withRepair(receiver)
			}
			server := f.endpointWithLimits(t, f.a, receiver, nil, limits)
			client := f.client(t, f.b, f.a, server.URL, sender)

			object := filepath.Join(f.a.dir, "replica", "objects", ref.ID)
			var damaged []byte
			var token string
			if mode == "repair" {
				_, err := client.Push(ctx, generation.Hash([]byte("healthy copy before readmission")), id, f.b.replica)
				must(t, err)
				damaged = bytes.Clone(payload)
				damaged[0] ^= 1
				must(t, os.WriteFile(object, damaged, 0600))
				if err = f.a.replica.Complete(ctx, id); !errors.Is(err, generation.ErrIncomplete) {
					t.Fatalf("receiver did not detect the fixture damage: %v", err)
				}
				needs, err := f.a.replica.RepairNeeds(ctx)
				must(t, err)
				if len(needs) != 1 || needs[0].Generation != id || !validID(needs[0].Token) {
					t.Fatal("missing repair token")
				}
				token = needs[0].Token
			}

			before := checks.Load()
			operation := generation.Hash([]byte("capacity readmission " + mode))
			wire := *client
			wire.repair = token
			req := func(method, resource string, body []byte) error {
				_, err := wire.request(ctx, operation, id, "push", method, resource, body, generation.MaxCatalog, nil)
				return err
			}
			binding := wire.binding(operation, id, "push")
			binding.Kind, binding.Executor, binding.Peer = "receive", f.a.id, f.b.id
			unchangedObject := func() {
				t.Helper()
				if damaged == nil {
					if _, err := os.Lstat(object); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("an unaccepted payload appeared on the receiver: %v", err)
					}
				} else {
					got, err := os.ReadFile(object)
					must(t, err)
					if !bytes.Equal(got, damaged) {
						t.Fatal("an unaccepted request replaced the damaged object")
					}
				}
			}

			must(t, req(http.MethodPut, "catalog", catalog))
			active, err := f.a.journal.Read(ctx, binding)
			must(t, err)
			if active.Phase != "TRANSFERRING" || active.LastReceipt != nil || checks.Load() != before+1 {
				t.Fatal("the first catalog did not establish the active transfer")
			}
			unchangedObject()

			allow.Store(false)
			// request maps an HTTP 507 on this authenticated endpoint to ErrCapacity.
			if err = req(http.MethodPut, "catalog", catalog); !errors.Is(err, ErrCapacity) || checks.Load() != before+2 {
				t.Fatalf("catalog readmission did not observe the new capacity refusal: %v", err)
			}
			refuseContinuations := func() {
				t.Helper()
				for _, item := range []struct {
					method, resource string
					body             []byte
				}{
					{http.MethodPut, "objects/" + ref.ID, payload},
					{http.MethodPost, "missing", nil},
					{http.MethodPost, "complete", nil},
				} {
					if err := req(item.method, item.resource, item.body); !errors.Is(err, ErrDenied) {
						t.Fatalf("stale transfer permitted %s %s or returned the wrong error: %v", item.method, item.resource, err)
					}
				}
				job, err := f.a.journal.Read(ctx, binding)
				must(t, err)
				status, err := f.a.replica.Status(ctx)
				must(t, err)
				if job.Phase == "COMPLETE" || job.LastReceipt != nil || len(status.Complete) != 0 ||
					checks.Load() != before+2 {
					t.Fatal("stale continuation acknowledged publication or ran another admission")
				}
				unchangedObject()
			}
			refuseContinuations()

			// Free capacity alone cannot grant a transfer. The same catalogue
			// must be authenticated and admitted again before any continuation.
			allow.Store(true)
			refuseContinuations()
			var finished Result
			if mode == "repair" {
				finished, err = client.RepairPush(ctx, operation, id, token, f.b.replica)
			} else {
				finished, err = client.Push(ctx, operation, id, f.b.replica)
			}
			must(t, err)
			job, err := f.a.journal.Read(ctx, binding)
			must(t, err)
			if checks.Load() != before+3 || job.Phase != "COMPLETE" || job.LastReceipt == nil ||
				finished.TargetReceipt == nil || finished.TargetReceipt.Operation != operation || finished.TargetReceipt.Generation != id {
				t.Fatal("successful readmission did not complete the exact original binding")
			}
			restore(t, f, f.a, id, version, f.old)
		})
	}
}
