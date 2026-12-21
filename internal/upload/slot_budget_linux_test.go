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
	if !b.start(3, 75*ms, true) || b.start(3, 75*ms, false) || b.start(3, 60*ms, false) {
		t.Fatal("reused and new claims must be priced separately")
	}
	if b.start(4, 0, false) || !b.start(5, 800*ms, false) || b.start(5, 790*ms, false) {
		t.Fatal("deferred attempt must get exactly one retry in a later live slot")
	}
	b.claim = slotEstimate(b.claim, 80*ms, time.Second)
	if b.claim != 500*ms || !b.start(5, 550*ms, false) {
		t.Fatal("single stall poisoned later estimates")
	}
	if b.start(5, 49*ms, true) || b.start(5, -ms, true) {
		t.Fatal("confirmed claim bypassed the payload budget")
	}
}
