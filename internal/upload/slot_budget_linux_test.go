package upload

import (
	"testing"
	"time"
)

func TestPartSlotBudget(t *testing.T) {
	ms := time.Millisecond
	b := partSlotBudget{
		claim:   slotEstimate(0, 720*ms, time.Second),
		payload: slotEstimate(0, 40*ms, time.Second),
	}
	if b.claim != 900*ms || b.payload != 50*ms {
		t.Fatal("unexpected initial estimate", b)
	}
	if !b.start(3, 75*ms, time.Second, true) || b.start(3, 75*ms, time.Second, false) || b.start(3, 60*ms, time.Second, false) {
		t.Fatal("reused and new claims must be priced separately")
	}
	if b.start(4, 0, time.Second, false) || !b.start(5, 800*ms, time.Second, false) || b.start(5, 790*ms, time.Second, false) {
		t.Fatal("deferred attempt must get exactly one retry in a later live slot")
	}
	b.claim = slotEstimate(b.claim, 80*ms, time.Second)
	if b.claim != 500*ms || !b.start(5, 550*ms, time.Second, false) {
		t.Fatal("single stall poisoned later estimates")
	}
	if b.start(5, 49*ms, time.Second, true) || b.start(5, -ms, time.Second, true) {
		t.Fatal("confirmed claim bypassed the payload budget")
	}

	t.Run("combined estimate fits a fresh slot", func(t *testing.T) {
		for _, slot := range []time.Duration{500 * ms, time.Second, 5 * time.Minute} {
			b := partSlotBudget{
				claim:   slotEstimate(0, slot*72/100, slot),
				payload: slotEstimate(0, slot*3/10, slot),
			}
			limit := slot * 9 / 10
			if b.claim+b.payload <= slot || !b.start(1, slot*98/100, slot, false) || !b.start(1, limit, slot, false) {
				t.Fatalf("slow samples blocked a fresh %s slot: %+v", slot, b)
			}
			if b.start(1, limit-1, slot, false) || b.start(1, slot/10, slot, false) {
				t.Fatal("combined estimate admitted a late new claim", slot)
			}
			if b.start(1, b.payload-1, slot, true) || !b.start(1, b.payload, slot, true) || b.deferred {
				t.Fatal("confirmed claim did not use only the payload estimate", slot)
			}
		}
	})

	t.Run("short combined estimate is unchanged", func(t *testing.T) {
		b := partSlotBudget{claim: 250 * ms, payload: 125 * ms}
		if b.start(1, 375*ms-1, time.Second, false) || !b.start(1, 375*ms, time.Second, false) {
			t.Fatal("normal claim and payload estimates must still add up")
		}
	})

	t.Run("deferred sample requires a live later slot", func(t *testing.T) {
		slot := time.Second
		b := partSlotBudget{claim: 900 * ms, payload: 900 * ms}
		if b.start(3, 60*ms, slot, false) || b.start(3, 60*ms, slot, false) {
			t.Fatal("same round bypassed the estimate")
		}
		if b.start(4, 0, slot, false) || b.start(4, -ms, slot, true) || b.start(4, ms, 0, false) {
			t.Fatal("invalid or expired slot admitted a deferred request")
		}
		if !b.start(4, 60*ms, slot, false) || b.start(4, 60*ms, slot, false) {
			t.Fatal("a later live slot must allow exactly one deferred sample")
		}
	})
}
