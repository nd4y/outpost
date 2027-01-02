package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

const responseBudgetRate = 64 << 10
const responseBudgetTick = bodyBudgetQuantum * time.Second / responseBudgetRate

type responseBudgetRead struct {
	n   int
	err error
	at  time.Time
}

// Wait until the read has finished or is waiting for its allowance without
// moving the virtual clock. Request more than one quantum to check the cap.
func queueResponseRead(r io.Reader) <-chan responseBudgetRead {
	done := make(chan responseBudgetRead, 1)
	go func() {
		n, err := r.Read(make([]byte, 2*bodyBudgetQuantum))
		done <- responseBudgetRead{n, err, time.Now()}
	}()
	synctest.Wait()
	return done
}

func TestHTTPBodyBudgetIngressResponseSharesSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b, err := NewHTTPBodyBudget(responseBudgetRate)
		if err != nil {
			t.Fatal(err)
		}
		background := b.PaceResponse(ctx, bytes.NewReader(make([]byte, 3*bodyBudgetQuantum)))
		incoming := b.PaceIngressResponse(ctx, bytes.NewReader(make([]byte, 3*bodyBudgetQuantum)))
		start := time.Now()
		check := func(done <-chan responseBudgetRead, tick int) {
			t.Helper()
			got := <-done
			if got.err != nil || got.n != bodyBudgetQuantum || got.at.Sub(start) != time.Duration(tick)*responseBudgetTick {
				t.Fatalf("tick %d: read %d bytes after %v: %v", tick, got.n, got.at.Sub(start), got.err)
			}
		}

		check(queueResponseRead(background), 0)
		// Background is already waiting. A ready capture gets the next
		// slot, then yields the idle link until it asks for more bytes.
		follower := queueResponseRead(background)
		priority := queueResponseRead(incoming)
		if b.waitingIngress != 1 {
			t.Fatal("incoming response did not queue for priority")
		}
		check(priority, 1)
		check(follower, 2)
		check(queueResponseRead(incoming), 3)
	})
}

func TestHTTPBodyBudgetIngressResponseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b, err := NewHTTPBodyBudget(responseBudgetRate)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		partialCtx, stopPartial := context.WithCancel(ctx)
		defer stopPartial()
		source := bytes.NewReader(make([]byte, bodyBudgetQuantum))
		partial := b.PaceIngressResponse(partialCtx, shortBodyReads{source})
		first := <-queueResponseRead(partial)
		if first.err != nil || first.n != bodyBudgetQuantum/4 || !first.at.Equal(start) {
			t.Fatalf("unexpected first capture read: %+v", first)
		}

		pendingCtx, stopPending := context.WithCancel(ctx)
		defer stopPending()
		unread := bytes.NewReader(make([]byte, bodyBudgetQuantum))
		pending := queueResponseRead(b.PaceIngressResponse(pendingCtx, unread))
		follower := queueResponseRead(b.PaceResponse(ctx, bytes.NewReader(make([]byte, bodyBudgetQuantum))))
		stopPartial()
		stopPending()
		for _, done := range []<-chan responseBudgetRead{queueResponseRead(partial), pending} {
			got := <-done
			if !errors.Is(got.err, context.Canceled) || got.n != 0 || !got.at.Equal(start) {
				t.Fatalf("canceled capture did not stop immediately: %+v", got)
			}
		}
		if source.Len() != bodyBudgetQuantum-first.n || unread.Len() != bodyBudgetQuantum {
			t.Fatal("canceled capture consumed additional payload")
		}
		// The first grant is not refunded and the canceled wait costs no
		// second grant. The queued background read must resume on tick one.
		got := <-follower
		if got.err != nil || got.n != bodyBudgetQuantum || got.at.Sub(start) != responseBudgetTick {
			t.Fatalf("unexpected background grant after cancellation: %+v", got)
		}
	})
}
