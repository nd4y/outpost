package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func balancedPlanFixture(t *testing.T) (*fixture, Plan) {
	t.Helper()
	f := newFixture(t)
	target := f.server(t, "s3", 0, nil)
	workers := slices.Clone(f.workers)
	workers[1].Weight = 1 // Explicit unit weight and the omitted default are equivalent.
	now := time.Now()
	return f, Plan{
		Format: Format, Assignment: BalancedAssignment, Operation: storage.Hash([]byte("balanced-assignment")),
		Profile: profile(target), AllowExternal: true, AllowedClasses: []string{"trusted"}, Workers: workers,
		StartMillis: now.UnixMilli(), ExpiresUnix: now.Add(time.Minute).Unix(), SlotMillis: 1000,
	}
}

func TestBalancedAssignmentPolicy(t *testing.T) {
	f, template := balancedPlanFixture(t)
	build := func(p Plan) ([]byte, error) {
		return Build(t.Context(), f.replicas[0], f.id, p, f.planner)
	}
	for _, assignment := range []string{"", "balanced-v1"} {
		p := template
		p.Assignment = assignment
		raw, err := build(p)
		must(t, err)
		verified, err := Verify(raw, f.authority)
		must(t, err)
		if verified.Assignment != assignment || bytes.Contains(raw, []byte(`"assignment":`)) != (assignment != "") {
			t.Fatalf("unexpected assignment encoding for %q", assignment)
		}
		// Both settings are valid by themselves. Only the original one was signed.
		verified.Assignment = BalancedAssignment
		if assignment != "" {
			verified.Assignment = ""
		}
		changed, err := json.Marshal(verified)
		must(t, err)
		if _, err := Verify(changed, f.authority); !errors.Is(err, ErrDenied) {
			t.Fatalf("accepted assignment change after signing %q: %v", assignment, err)
		}
	}
	unknown := template
	unknown.Assignment = "balanced-unknown"
	if _, err := build(unknown); !errors.Is(err, ErrDenied) {
		t.Fatal("unknown assignment must be refused", err)
	}
	weighted := template
	weighted.Workers = slices.Clone(template.Workers)
	weighted.Workers[2].Weight = 2
	if _, err := build(weighted); !errors.Is(err, ErrDenied) {
		t.Fatal("balanced assignment accepted a non-unit weight", err)
	}
	weighted.Assignment = ""
	legacy, err := build(weighted)
	must(t, err)
	_, err = Verify(legacy, f.authority)
	must(t, err)
}

func TestBalancedAssignmentRejectsDelegatedOverride(t *testing.T) {
	f, p := balancedPlanFixture(t)
	grant, err := SignDelegation(Delegation{
		Format: DelegationFormat, Trust: f.authority.Generation, Epoch: 1,
		Profile: p.Profile, AllowedClasses: p.AllowedClasses, Workers: p.Workers,
		StartMillis: p.StartMillis, ExpiresUnix: p.ExpiresUnix, SlotMillis: p.SlotMillis,
	}, f.planner)
	must(t, err)
	raw, err := BuildDerived(t.Context(), f.replicas[0], f.id, grant, f.authority)
	must(t, err)
	derived, err := Verify(raw, f.authority)
	must(t, err)
	derived.Assignment = BalancedAssignment
	changed, err := json.Marshal(derived)
	must(t, err)
	if _, err := Verify(changed, f.authority); !errors.Is(err, ErrDenied) {
		t.Fatal("derived plan overrode its signed delegation", err)
	}
}

func TestBalancedAssignmentCycle(t *testing.T) {
	f, template := balancedPlanFixture(t)
	raw, err := Build(t.Context(), f.replicas[0], f.id, template, f.planner)
	must(t, err)
	p, err := Verify(raw, f.authority)
	must(t, err)
	reopened, err := Verify(bytes.Clone(raw), f.authority)
	must(t, err)
	tasks, err := p.Tasks()
	must(t, err)
	const workers = 3
	if len(p.Workers) != workers || len(tasks) < 2*workers {
		t.Fatal("fixture must exercise several groups of physical parts", len(p.Workers), len(tasks))
	}
	var counts [workers][workers]int
	var loads [workers]int
	largest := 0
	unique := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		id := task.Part.ID
		if unique[id] {
			t.Fatal("duplicate physical task", id)
		}
		unique[id] = true
		var seen [workers]bool
		for round := range workers {
			slot := int64(round)
			owner := p.owner(id, slot)
			index := slices.IndexFunc(p.Workers, func(w Worker) bool { return w.ID == owner })
			if index < 0 || seen[index] {
				t.Fatal("missing or repeated worker in the first cycle", id, round, owner)
			}
			seen[index] = true
			if owner != reopened.owner(id, slot) || owner != p.owner(id, slot+workers) {
				t.Fatal("assignment changed after verification or a full rotation", id, round)
			}
			counts[round][index]++
			if round == 0 {
				loads[index] += task.Part.Bytes
				largest = max(largest, task.Part.Bytes)
			}
		}
	}
	if slices.Max(loads[:])-slices.Min(loads[:]) > largest {
		t.Fatal("initial byte imbalance exceeds the largest physical part", loads, largest)
	}
	legacy := template
	legacy.Assignment = ""
	for round, row := range counts {
		if slices.Max(row[:])-slices.Min(row[:]) > 1 {
			t.Fatal("uneven physical task count", round, row)
		}
		if p.owner("publication", int64(round)) != legacy.owner("publication", int64(round)) {
			t.Fatal("balanced assignment changed publication rotation", round)
		}
	}
}

func TestBalancedSlotsDeterministicGroups(t *testing.T) {
	tasks := make([]Task, 7)
	for i, size := range []int{9, 9, 8, 7, 4, 2, 1} {
		tasks[i].Part.Bytes = size
		tasks[i].Part.ID = string(rune('a' + i))
	}
	// First group: 9,9,8. The second leaves totals 13,11,15.
	// The last, partial group adds its only part to worker 1.
	want := map[string]int{"a": 0, "b": 1, "c": 2, "d": 2, "e": 0, "f": 1, "g": 1}
	for range 2 {
		if got := balancedSlots(slices.Clone(tasks), 3); !maps.Equal(got, want) {
			t.Fatalf("unexpected initial assignments %v", got)
		}
		slices.Reverse(tasks)
	}
	for n := 1; n <= 32; n++ {
		owners := balancedSlots(slices.Clone(tasks), n)
		counts := make([]int, n)
		for _, task := range tasks {
			owner, ok := owners[task.Part.ID]
			if !ok || owner < 0 || owner >= n {
				t.Fatal("missing or invalid assignment", n, owner)
			}
			counts[owner]++
		}
		if slices.Max(counts)-slices.Min(counts) > 1 {
			t.Fatal("uneven groups", counts)
		}
	}
}
