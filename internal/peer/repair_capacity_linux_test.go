package peer

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerRepairCapacityBeforeObjectBodies(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := newFixture(t)
			id, version := f.seal(t, 1, "")
			from, to, target := f.b, f.a, f.a
			bodyMethod := http.MethodPut
			if mode == "pull" {
				from, to, target = f.c, f.b, f.c
				bodyMethod = http.MethodGet
			}

			var observe, allow atomic.Bool
			var objectRequests, repairBodies atomic.Int32
			peaks := make(chan diskbudget.Peak, 8)
			limits := testLimits
			limits.CheckPublication = func(_ context.Context, need diskbudget.Peak) error {
				if !observe.Load() {
					return nil
				}
				select {
				case peaks <- need:
				default:
					t.Error("unexpected repeated repair capacity checks")
				}
				if allow.Load() {
					return nil
				}
				return &diskbudget.PeakError{Required: need, Available: need, Shared: need.Data + need.Spool - 1}
			}
			server := f.endpointWithLimits(t, to, withRepair(f.policy(to, from)), func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if observe.Load() && strings.Contains(r.URL.Path, "/objects/") {
						objectRequests.Add(1)
						if r.Method == bodyMethod {
							repairBodies.Add(1)
						}
					}
					next.ServeHTTP(w, r)
				})
			}, limits)
			client := f.client(t, from, to, server.URL, withRepair(f.policy(from, to)))
			client.limits = limits
			originalOp := generation.Hash([]byte("original repair capacity " + mode))
			repairOp := generation.Hash([]byte("repair capacity " + mode))
			if mode == "push" {
				_, err := client.Push(ctx, originalOp, id, f.b.replica)
				must(t, err)
			} else {
				_, err := client.Pull(ctx, originalOp, id, target.replica)
				must(t, err)
			}
			transfer := func(operation, token string) (Result, error) {
				if mode == "push" {
					return client.RepairPush(ctx, operation, id, token, f.b.replica)
				}
				return client.RepairPull(ctx, operation, id, token, target.replica)
			}

			raw, err := f.b.replica.Catalog(ctx, id)
			must(t, err)
			refs, err := generation.Dependencies(raw, f.trust)
			must(t, err)
			if len(refs) == 0 {
				t.Fatal("repair fixture needs an object")
			}
			ref := refs[0]
			object := filepath.Join(target.dir, "replica", "objects", ref.ID)
			bad, err := os.ReadFile(object)
			must(t, err)
			bad[0] ^= 1
			corrupt := func() string {
				t.Helper()
				must(t, os.WriteFile(object, bad, 0600))
				if err := target.replica.Complete(ctx, id); !errors.Is(err, generation.ErrIncomplete) {
					t.Fatalf("the damaged object remained complete: %v", err)
				}
				needs, err := target.replica.RepairNeeds(ctx)
				must(t, err)
				if len(needs) != 1 || needs[0].Generation != id || !validID(needs[0].Token) {
					t.Fatal("missing authenticated repair incarnation")
				}
				return needs[0].Token
			}
			token := corrupt()
			_, originalAudit := publicationAuditRecords(t, target.replica)
			damaged := func(wantToken string) {
				t.Helper()
				status, records := publicationAuditRecords(t, target.replica)
				current, err := os.ReadFile(object)
				must(t, err)
				needs, err := target.replica.RepairNeeds(ctx)
				must(t, err)
				integrity, err := target.replica.Integrity(ctx)
				must(t, err)
				if len(status.Complete) != 0 || len(status.Corrupt) != 1 || status.Corrupt[0] != id ||
					len(needs) != 1 || needs[0].Generation != id || needs[0].Token != wantToken ||
					len(integrity.Damage) != 1 || !bytes.Equal(current, bad) ||
					!bytes.Equal(mustJSON(t, records), mustJSON(t, originalAudit)) {
					t.Fatal("refusal changed the damaged generation or its prior publication history")
				}
			}
			noAck := func(result Result) bool {
				return result.Receipt == (Receipt{}) && result.TargetReceipt == nil && result.Counters == (Counters{})
			}
			refuseToken := func(operation, invalidToken string) {
				t.Helper()
				requests := objectRequests.Load()
				got, err := transfer(operation, invalidToken)
				var short *diskbudget.PeakError
				if (!errors.Is(err, ErrConflict) && !errors.Is(err, generation.ErrConflict)) ||
					errors.As(err, &short) || !noAck(got) || len(peaks) != 0 || objectRequests.Load() != requests {
					t.Fatalf("unrelated repair token reached capacity admission or object I/O: %v", err)
				}
			}

			observe.Store(true)
			refuseToken(generation.Hash([]byte("foreign repair capacity "+mode)), generation.Hash([]byte("other repair incarnation")))
			damaged(token)
			ordinary, err := target.replica.EstimatePublication(ctx, raw, refs)
			must(t, err)
			var wantSpool int64
			for _, n := range ordinary.MetadataSizes {
				wantSpool += diskbudget.WriteCharge(n)
			}
			for _, n := range []int{4096, 4096, len(`{"format":"outpost-publication-slot-1","pending":false}`)} {
				wantSpool += diskbudget.WriteCharge(n)
			}
			checkPeak := func() {
				t.Helper()
				select {
				case need := <-peaks:
					if need.Data < diskbudget.WriteCharge(ref.Bytes) || need.Spool < wantSpool || len(peaks) != 0 {
						t.Fatalf("repair admission omitted damaged data or publication journal: %+v", need)
					}
				default:
					t.Fatal("repair did not check capacity")
				}
			}

			failed, err := transfer(repairOp, token)
			if !errors.Is(err, ErrCapacity) || !noAck(failed) || objectRequests.Load() != 0 {
				t.Fatalf("repair capacity refusal returned an acknowledgement or transferred objects: %v", err)
			}
			checkPeak()
			damaged(token)
			binding := client.binding(repairOp, id, mode)
			binding.Repair = token
			attempt, err := client.journal.Read(ctx, binding)
			must(t, err)
			if attempt.Phase == "COMPLETE" || attempt.LastReceipt != nil {
				t.Fatal("the initiating peer acknowledged a refused repair")
			}

			allow.Store(true)
			result, err := transfer(repairOp, token)
			must(t, err)
			checkPeak()
			submitted, received := result.Counters.ObjectBytesSubmitted, result.Counters.ObjectBytesReceived
			if result.Receipt.Operation != repairOp || result.Receipt.Generation != id || result.Receipt.Target != target.id ||
				repairBodies.Load() != 1 || mode == "push" && (submitted != int64(ref.Bytes) || result.TargetReceipt == nil) ||
				mode == "pull" && received != int64(ref.Bytes) {
				t.Fatal("approved retry did not repair the exact damaged object and acknowledge the original operation")
			}
			must(t, target.replica.VerifyComplete(ctx, id))
			_, history := publicationAuditRecords(t, target.replica)
			if len(history) != len(originalAudit)+1 || history[len(history)-1].Operation != repairOp ||
				!bytes.Equal(mustJSON(t, history[:len(originalAudit)]), mustJSON(t, originalAudit)) {
				t.Fatal("repair lost the original publication history or did not record its own publication")
			}
			restore(t, f, target, id, version, f.old)

			allow.Store(false)
			replay, err := transfer(repairOp, token)
			must(t, err)
			if replay.Receipt.Operation != repairOp || replay.Receipt.Generation != id || len(peaks) != 0 ||
				repairBodies.Load() != 1 || replay.Counters.ObjectBytesSubmitted != 0 || replay.Counters.ObjectBytesReceived != 0 {
				t.Fatal("settled identical repair paid the admission reserve or transferred the repaired object again")
			}
			_, afterReplay := publicationAuditRecords(t, target.replica)
			if !bytes.Equal(mustJSON(t, afterReplay), mustJSON(t, history)) {
				t.Fatal("settled replay wrote another publication")
			}

			newToken := corrupt()
			if newToken == token {
				t.Fatal("fresh damage reused the old repair token")
			}
			refuseToken(repairOp, token)
			originalAudit = history
			damaged(newToken)
		})
	}
}
