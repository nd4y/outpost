package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type shortBodyReads struct{ io.Reader }

func (r shortBodyReads) Read(p []byte) (int, error) {
	return r.Reader.Read(p[:min(len(p), bodyBudgetQuantum/4)])
}

func TestHTTPBodyBudgetCarriesShortReadsWithoutRefund(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reads int
	}{
		{name: "one-quantum", reads: 4},
		{name: "cancel-with-prepaid-bytes", reads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget, err := NewHTTPBodyBudget(64 << 10)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			body := bytes.NewReader(make([]byte, bodyBudgetQuantum*2))
			reader := budget.PaceResponse(ctx, shortBodyReads{body})
			buf := make([]byte, bodyBudgetQuantum)
			n, err := reader.Read(buf)
			if n != bodyBudgetQuantum/4 || err != nil {
				t.Fatalf("first partial read: %d %v", n, err)
			}
			// Another grant moved the schedule. A short read must use its
			// existing allowance without reducing or reserving this delay.
			later := budget.next.Add(time.Minute)
			budget.next = later
			for read := 1; read < tc.reads; read++ {
				n, err = reader.Read(buf)
				if n != bodyBudgetQuantum/4 || err != nil || !budget.next.Equal(later) {
					t.Fatalf("prepaid read %d changed the shared schedule: %d %v", read, n, err)
				}
			}
			cancel()
			n, err = reader.Read(buf)
			if n != 0 || !errors.Is(err, context.Canceled) || body.Len() != 2*bodyBudgetQuantum-tc.reads*(bodyBudgetQuantum/4) {
				t.Fatalf("cancelled reader consumed prepaid data: %d %v", n, err)
			}
		})
	}
}

func TestHTTPBodyBudgetCloseCancelsReplayWaitingForAllowance(t *testing.T) {
	budget, err := NewHTTPBodyBudget(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	// Put the next reservation outside this test's lifetime.
	budget.next = time.Now().Add(time.Minute)
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid", bytes.NewReader([]byte("body")))
	if err != nil {
		t.Fatal(err)
	}
	budget.PaceRequest(req)
	defer req.Body.Close()
	replay, err := req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := replay.Read(make([]byte, 32))
		done <- result{n, err}
	}()
	if err := replay.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case read := <-done:
		if read.n != 0 || !errors.Is(read.err, context.Canceled) {
			t.Fatal("closed replay consumed body", read)
		}
	case <-time.After(time.Second):
		t.Fatal("closing replay did not interrupt blocked read")
	}
	if req.ContentLength != 4 {
		t.Fatal("pacer changed request framing")
	}
}

// Preserve io.Copy's usual 32 KiB writes and observe when each one starts.
type budgetSink func([]byte) (int, error)

func (f budgetSink) Write(p []byte) (int, error) { return f(p) }

func TestHTTPBodyBudgetPrioritizesReadyIngress(t *testing.T) {
	for _, scenario := range []string{"shared-link", "cancellation"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				b, err := NewHTTPBodyBudget(64 << 10)
				if err != nil {
					t.Fatal(err)
				}
				quantum := make([]byte, bodyBudgetQuantum)
				sink := budgetSink(func(p []byte) (int, error) { return len(p), nil })
				if err = b.WriteBody(ctx, sink, quantum); err != nil {
					t.Fatal(err)
				}
				next := b.next
				send := func(ctx context.Context, write func(context.Context, io.Writer, []byte) error) <-chan error {
					done := make(chan error, 1)
					go func() { done <- write(ctx, sink, quantum) }()
					synctest.Wait()
					return done
				}
				if scenario == "cancellation" {
					required, stop := context.WithCancel(ctx)
					defer stop()
					priority := send(required, b.WriteIngressBody)
					follower := send(ctx, b.WriteBody)
					other, abandon := context.WithCancel(ctx)
					waiter := send(other, b.WriteBody)
					abandon()
					if err := <-waiter; !errors.Is(err, context.Canceled) {
						t.Fatal("ordinary wait did not honor cancellation", err)
					}
					if b.waitingIngress != 1 || b.resume == nil {
						t.Fatal("cancelling one follower bypassed the waiting ingress transfer")
					}
					stop()
					if err := <-priority; !errors.Is(err, context.Canceled) {
						t.Fatal("ingress wait did not honor cancellation", err)
					}
					synctest.Wait()
					if b.waitingIngress != 0 || b.resume != nil || b.next != next {
						t.Fatal("cancelled requests retained priority or spent an allowance")
					}
					if err := <-follower; err != nil {
						t.Fatal("ordinary transfer did not resume", err)
					}
					return
				}

				// A follower is already waiting when the required body becomes ready.
				follower := send(ctx, b.WriteBody)
				writes := 0
				out := budgetSink(func(p []byte) (int, error) {
					writes++
					if writes == 1 {
						synctest.Wait()
						select {
						case <-follower:
							t.Fatal("follower took the next allowance ahead of ingress")
						default:
						}
						// A stalled write must let the follower use the idle link.
						if err := <-follower; err != nil {
							t.Fatal("blocked output monopolized the link", err)
						}
					}
					return len(p), nil
				})
				if err = b.WriteIngressBody(ctx, out, make([]byte, 2*bodyBudgetQuantum)); err != nil {
					t.Fatal(err)
				}
				// The virtual clock advances only while every goroutine is blocked.
				if writes != 2 || b.next.Sub(next) != 3*bodyBudgetQuantum*time.Second/(64<<10) {
					t.Fatal("ingress changed the quantum or the shared rate")
				}
			})
		})
	}
}
