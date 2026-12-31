package command

import (
	"math"
	"testing"
)

func TestEmergencyPauseHistoryBounds(t *testing.T) {
	const ordinary = 2048
	if EmergencyPauseSlots != 32 {
		t.Fatal("check migration and storage budgets before changing the reserve")
	}
	for _, kind := range []string{"pause", "resume", "retry", "scrub", "restore", "maintenance", "retention"} {
		for count := ordinary - 1; count <= ordinary+EmergencyPauseSlots+1; count++ {
			want := count < ordinary || kind == "pause" && count < ordinary+EmergencyPauseSlots
			if CanAdmitHistory(kind, count, ordinary) != want {
				t.Fatalf("unexpected admission for %s at %d", kind, count)
			}
		}
	}
	for _, kind := range []string{"", "PAUSE", "pause ", "hold"} {
		if CanAdmitHistory(kind, 0, ordinary) || CanAdmitHistory(kind, ordinary, ordinary) {
			t.Error("unknown command admitted")
		}
	}
	if CanAdmitHistory("pause", -1, ordinary) || CanAdmitHistory("pause", 0, 0) || CanAdmitHistory("pause", math.MaxInt, ordinary) ||
		!CanAdmitHistory("pause", math.MaxInt, math.MaxInt) {
		t.Error("invalid numeric boundary")
	}
}

func TestEmergencyPauseHistoryReadback(t *testing.T) {
	const ordinary = 2048
	// The old fully occupied history remains readable without any pause.
	if !ValidHistory(ordinary, 0, ordinary) || !ValidHistory(0, 0, ordinary) {
		t.Fatal("ordinary history rejected")
	}
	for excess := 1; excess <= EmergencyPauseSlots; excess++ {
		total := ordinary + excess
		if !ValidHistory(total, excess, ordinary) || !ValidHistory(total, total, ordinary) ||
			ValidHistory(total, excess-1, ordinary) {
			t.Fatalf("invalid mix at %d", total)
		}
	}
	if ValidHistory(ordinary+EmergencyPauseSlots+1, ordinary, ordinary) ||
		ValidHistory(-1, 0, ordinary) || ValidHistory(1, -1, ordinary) || ValidHistory(1, 2, ordinary) ||
		ValidHistory(0, 0, 0) || ValidHistory(math.MaxInt, math.MaxInt, ordinary) ||
		!ValidHistory(math.MaxInt, 0, math.MaxInt) {
		t.Fatal("invalid history boundary")
	}
}
