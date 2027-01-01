package upload

import (
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

// A run may start near the end of one cycle and finish in the next.
// A cycle with no alternative executor has no handoff.
func executorCyclicRun(cycle []string) int64 {
	longest := 0
	for start, id := range cycle {
		n := 1
		for n < len(cycle) && cycle[(start+n)%len(cycle)] == id {
			n++
		}
		if n == len(cycle) {
			return 0
		}
		longest = max(longest, n)
	}
	return int64(longest)
}

func TestExecutorSpanBoundsAllWeightedCycles(t *testing.T) {
	part := storage.Hash([]byte("handoff-part"))
	type spans struct{ reference, observed, bound int64 }
	// For fixed IDs, assigning every weight vector exercises every ordering
	// of each multiset both in slice order and in the object's hash ranking.
	type weights [MaxWorkerWeight + 1]int
	groups := make(map[weights]spans)
	combinations := 1
	for size := 1; size <= 4; size++ {
		combinations *= MaxWorkerWeight + 1
		p := Plan{Operation: storage.Hash([]byte("handoff")), Workers: make([]Worker, size)}
		for i := range p.Workers {
			p.Workers[i].ID = storage.Hash([]byte{byte(i)})
		}
		for code := range combinations {
			var key weights
			remaining := make([]int, size)
			value := code
			for i := range p.Workers {
				w := value % (MaxWorkerWeight + 1)
				value /= MaxWorkerWeight + 1
				p.Workers[i].Weight = w
				remaining[i] = max(1, w)
				key[remaining[i]]++
			}

			// Independently consume one slot per eligible worker per pass.
			var cycle []string
			for {
				before := len(cycle)
				for i, left := range remaining {
					if left > 0 {
						cycle = append(cycle, p.Workers[i].ID)
						remaining[i]--
					}
				}
				if len(cycle) == before {
					break
				}
			}
			actual := make([]string, len(cycle))
			counts := make(map[string]int)
			for i := range actual {
				actual[i] = p.owner(part, int64(i))
				counts[actual[i]]++
			}
			for _, w := range p.Workers {
				if counts[w.ID] != max(1, w.Weight) {
					t.Fatalf("size %d vector %d: slots %d for weight %d", size, code, counts[w.ID], w.Weight)
				}
			}
			if p.owner(part, int64(len(cycle))) != actual[0] {
				t.Fatalf("size %d vector %d: cycle did not repeat", size, code)
			}
			s, seen := groups[key]
			bound := p.longestOwnerRun()
			if seen && bound != s.bound {
				t.Fatalf("weights %v: bound changed from %d to %d on permutation or implicit weight", key, s.bound, bound)
			}
			s.bound = bound
			s.reference = max(s.reference, executorCyclicRun(cycle))
			s.observed = max(s.observed, executorCyclicRun(actual))
			groups[key] = s
		}
	}
	for key, s := range groups {
		if s.bound != s.reference || s.observed != s.reference {
			t.Fatalf("weight counts %v: bound %d, worst actual run %d, want %d", key, s.bound, s.observed, s.reference)
		}
	}
}

func TestExecutorSpanBalancedPublicationAndFallback(t *testing.T) {
	part := storage.Hash([]byte("balanced-part"))
	for _, size := range []int{1, 2, 3, 32} {
		p := Plan{Operation: storage.Hash([]byte("publication")), Assignment: BalancedAssignment,
			Workers: make([]Worker, size), slots: map[string]int{part: size - 1}}
		for i := range p.Workers {
			p.Workers[i] = Worker{ID: storage.Hash([]byte{byte(i)}), Weight: i % 2}
		}
		want := int64(1)
		if size == 1 {
			want = 0
		}
		if p.longestOwnerRun() != want || p.owner("unassigned", 0) != "" {
			t.Fatalf("size %d: incorrect balanced bound or fallback for an unknown part", size)
		}
		weighted := p
		weighted.Assignment, weighted.slots = "", nil
		weighted.Workers = append([]Worker(nil), p.Workers...)
		weighted.Workers[0].Weight = MaxWorkerWeight
		if got := weighted.longestOwnerRun(); got != want*MaxWorkerWeight {
			t.Fatalf("size %d: incorrect weighted bound %d", size, got)
		}
		published := make(map[string]bool)
		for i := range size {
			round := int64(i)
			if p.owner(part, round) != p.Workers[(size-1+i)%size].ID {
				t.Fatalf("size %d: wrong balanced fallback at round %d", size, i)
			}
			id := p.owner("publication", round)
			if id == "" || published[id] || id != weighted.owner("publication", round) ||
				id != p.owner("publication", round+int64(size)) {
				t.Fatalf("size %d: publication did not rotate independently at round %d", size, i)
			}
			published[id] = true
		}
	}
}
