package peer

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerRecoveryLeaseInterruptedPostReleasesExactPin(t *testing.T) {
	for _, phase := range []string{"PENDING", "RELEASED", "LEGACY_RELEASED"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			f := newFixture(t)
			id, _ := f.seal(t, 1, "")
			op := generation.Hash([]byte("interrupted lease"))
			other := generation.Hash([]byte("independent restore"))
			must(t, f.b.replica.Pin(ctx, other, id, "restore"))

			var writes, refuse atomic.Int32
			f.b.journal.Admit = func(name string, _ int) (func(bool) error, error) {
				if name == "jobs.json" && writes.Add(1) == refuse.Load() {
					return nil, ErrCapacity
				}
				return func(bool) error { return nil }, nil
			}
			server := f.endpoint(t, f.b, f.policy(f.b, f.a, f.c), nil)
			client := f.client(t, f.a, f.b, server.URL, recoveryTestPolicy(f, f.a, f.b))
			foreign := f.client(t, f.c, f.b, server.URL, recoveryTestPolicy(f, f.c, f.b))
			client.limits.Attempts, foreign.limits.Attempts = 1, 1
			local, remote := recoveryTestBindings(client, op, id)
			if phase != "PENDING" {
				must(t, client.recoveryLease(ctx, local, http.MethodPost, "PINNED"))
				must(t, client.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"))
			}
			wantPhase := "PENDING"
			if phase == "LEGACY_RELEASED" {
				// Old readers preserved RELEASED on a repeated Begin. Simulate
				// the interruption after Pin and before recording TRANSFERRING.
				_, err := f.b.journal.Begin(ctx, remote)
				must(t, err)
				must(t, f.b.replica.Pin(ctx, leasePin(remote), id, "generation"))
				wantPhase = "RELEASED"
			} else {
				// Admit the slot and the real replica pin, then refuse TRANSFERRING.
				refuse.Store(writes.Load() + 2)
				if err := client.recoveryLease(ctx, local, http.MethodPost, "PINNED"); !errors.Is(err, ErrCapacity) {
					t.Fatal("POST did not encounter the injected journal failure", err)
				}
			}
			wantWrites := writes.Load()
			before, err := f.b.journal.Read(ctx, remote)
			must(t, err)
			if before.Phase != wantPhase || (phase == "PENDING" && before.Attempt != 1) || (phase != "PENDING" && before.Attempt != 2) {
				t.Fatal("unexpected durable phase", before.Phase)
			}
			checkRecoveryTestPins(t, f, remote, other, true)
			if _, err = client.request(ctx, op, id, "pull", http.MethodGet, "catalog", nil, generation.MaxCatalog, nil); !errors.Is(err, ErrDenied) {
				t.Fatal("partial POST authorized GET", err)
			}
			for _, tc := range []struct {
				client *Client
				op, id string
				body   []byte
				want   error
			}{
				{foreign, op, id, nil, ErrUnavailable},
				{client, generation.Hash([]byte("unknown operation")), id, nil, ErrUnavailable},
				{client, op, generation.Hash([]byte("different generation")), nil, ErrConflict},
				{client, op, id, []byte("unexpected"), ErrProtocol},
			} {
				if _, err = tc.client.request(ctx, tc.op, tc.id, "pull", http.MethodDelete, "lease", tc.body, 1024, nil); !errors.Is(err, tc.want) {
					t.Fatalf("invalid DELETE got %v, want %v", err, tc.want)
				}
			}
			checkRecoveryTestPins(t, f, remote, other, true)
			must(t, client.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"))
			checkRecoveryTestPins(t, f, remote, other, false)
			released, err := f.b.journal.Read(ctx, remote)
			must(t, err)
			if released.Phase != "RELEASED" || released.Attempt != before.Attempt {
				t.Fatal("release changed the attempt or left the job open")
			}
			state, err := f.b.replica.Status(ctx)
			must(t, err)
			must(t, client.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"))
			after, err := f.b.replica.Status(ctx)
			must(t, err)
			if wantPhase == "PENDING" {
				wantWrites++
			}
			if after.Revision != state.Revision || writes.Load() != wantWrites {
				t.Fatal("replayed release rewrote durable state")
			}

			// A matching journal entry never authorizes removal of a different pin kind.
			must(t, f.b.replica.Pin(ctx, leasePin(remote), id, "restore"))
			if err = client.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"); !errors.Is(err, ErrConflict) {
				t.Fatal("acknowledged release over a conflicting pin", err)
			}
			after, err = f.b.replica.Status(ctx)
			must(t, err)
			if after.Pins[leasePin(remote)].Kind != "restore" {
				t.Fatal("conflicting restore pin was removed")
			}
		})
	}
}

type interruptedLeaseReply struct {
	http.ResponseWriter
	duringReply func()
}

func (w interruptedLeaseReply) Write([]byte) (int, error) {
	w.duringReply()
	panic(http.ErrAbortHandler)
}

func TestPeerRecoveryLeaseSerializesInterruptedReply(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("lost lease reply"))
	other := generation.Hash([]byte("parallel read"))
	policy := recoveryTestPolicy(f, f.b, f.a)
	var canceled atomic.Bool
	second := f.endpoint(t, f.b, policy, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.Header.Get("Outpost-Operation") == op && !canceled.Load() {
				bounded, cancel := context.WithTimeout(r.Context(), 100*time.Millisecond)
				defer cancel()
				next.ServeHTTP(w, r.WithContext(bounded))
				canceled.Store(errors.Is(bounded.Err(), context.DeadlineExceeded))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	parallelClient := f.client(t, f.a, f.b, second.URL, recoveryTestPolicy(f, f.a, f.b))
	parallelClient.limits.Attempts = 1
	local, remote := recoveryTestBindings(parallelClient, op, id)
	reader, _ := recoveryTestBindings(parallelClient, other, id)
	must(t, parallelClient.recoveryLease(ctx, reader, http.MethodPost, "PINNED"))

	// Keep the first response in-flight until a second server sharing the
	// same journal has attempted a competing release and an unrelated GET.
	first := f.endpoint(t, f.b, policy, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(interruptedLeaseReply{w, func() {
				if err := parallelClient.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"); !errors.Is(err, ErrUnavailable) {
					t.Error("DELETE overtook the unfinished POST reply", err)
				}
				reply, err := parallelClient.request(ctx, other, id, "pull", http.MethodGet, "catalog", nil, generation.MaxCatalog, nil)
				if err != nil || generation.Hash(reply.data) != id {
					t.Error("independent catalog read blocked or invalid", err)
				}
			}}, r)
		})
	})
	client := f.client(t, f.a, f.b, first.URL, recoveryTestPolicy(f, f.a, f.b))
	client.limits.Attempts = 1
	if err := client.recoveryLease(ctx, local, http.MethodPost, "PINNED"); !errors.Is(err, ErrUnavailable) || !canceled.Load() {
		t.Fatal("expected interrupted POST and canceled competing DELETE", err)
	}
	must(t, parallelClient.recoveryLease(ctx, reader, http.MethodDelete, "RELEASED"))
	checkRecoveryTestPins(t, f, remote, "", true)
	must(t, parallelClient.recoveryLease(ctx, local, http.MethodDelete, "RELEASED"))
	checkRecoveryTestPins(t, f, remote, "", false)
}
