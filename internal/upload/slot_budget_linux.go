package upload

import "time"

// partSlotBudget is local to one Run. A confirmed batch pays for the claim
// only once. A slow read of an existing part says nothing about PUT latency.
type partSlotBudget struct {
	claim, payload time.Duration
	deferred       bool
	deferredRound  int64
}

func (b *partSlotBudget) start(round int64, remaining, slot time.Duration, claimed bool) bool {
	if remaining <= 0 || slot <= 0 {
		return false
	}
	need := b.payload
	if !claimed {
		// Two slow samples can add up to more than a full slot. Apply
		// the same ceiling to the combined prediction so a fresh slot
		// can be sampled. The caller still enforces the actual deadline.
		need = min(need+b.claim, slotCeiling(slot))
	}
	// After deferring a late request, sample the next available slot even
	// if previous delays would prevent starting. The lease remains binding.
	if remaining >= need || (b.deferred && round > b.deferredRound) {
		b.deferred = false
		return true
	}
	b.deferred, b.deferredRound = true, round
	return false
}

func slotCeiling(slot time.Duration) time.Duration { return slot * 9 / 10 }

// Leave a quarter of the measured cost for jitter. Recover from transient
// stalls by averaging down on faster samples, while reacting to rises at once.
func slotEstimate(previous, elapsed, slot time.Duration) time.Duration {
	sample := min(elapsed+elapsed/4, slotCeiling(slot))
	return max(sample, (sample+previous)/2)
}
