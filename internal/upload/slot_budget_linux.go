package upload

import "time"

// partSlotBudget is local to one Run. A confirmed batch pays for the claim
// only once. A slow read of an existing part says nothing about PUT latency.
type partSlotBudget struct {
	claim, payload time.Duration
	deferred       bool
	deferredRound  int64
}

func (b *partSlotBudget) start(round int64, remaining time.Duration, claimed bool) bool {
	if remaining <= 0 {
		return false
	}
	need := b.payload
	if !claimed {
		need += b.claim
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

// Leave a quarter of the measured cost for jitter. Recover from transient
// stalls by averaging down on faster samples, while reacting to rises at once.
func slotEstimate(previous, elapsed, slot time.Duration) time.Duration {
	sample := min(elapsed+elapsed/4, slot*9/10)
	return max(sample, (sample+previous)/2)
}
