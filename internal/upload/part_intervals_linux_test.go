package upload

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

// A successful part interval starts after receipt of the body and ends after
// the directory sync. A failed PUT, a late response or two requests by one
// worker cannot supply a third concurrent worker.
type uploadWindow struct {
	parts                          map[string]int
	perWorkerParts, perWorkerBytes [3]int
	active                         [4]time.Duration
}

func measurePartWrites(start, end time.Time, events []teststore.Event, workers []Worker) (uploadWindow, bool) {
	type edge struct {
		at           time.Time
		index, delta int
	}
	var result uploadWindow
	if !start.Before(end) || len(events) == 0 || len(workers) == 0 || len(workers) > 3 {
		return result, false
	}
	result.parts = make(map[string]int, len(events))
	edges := make([]edge, 0, 2*len(events))
	for _, event := range events {
		index := slices.IndexFunc(workers, func(w Worker) bool { return w.ID == event.Actor })
		if index < 0 || event.Key == "" || event.Bytes <= 0 || result.parts[event.Key] != 0 ||
			event.Start.Before(start) || !event.Start.Before(event.End) || event.End.After(end) {
			return uploadWindow{}, false
		}
		result.parts[event.Key] = event.Bytes
		result.perWorkerParts[index]++
		result.perWorkerBytes[index] += event.Bytes
		edges = append(edges, edge{event.Start, index, 1}, edge{event.End, index, -1})
	}
	slices.SortFunc(edges, func(a, b edge) int { return a.at.Compare(b.at) })
	previous := start
	var depth [3]int
	active := 0
	for _, e := range edges {
		// Equal timestamps contribute zero duration regardless of tie order.
		result.active[active] += e.at.Sub(previous)
		if depth[e.index] == 0 {
			active++
		}
		depth[e.index] += e.delta
		if depth[e.index] == 0 {
			active--
		}
		previous = e.at
	}
	result.active[0] += end.Sub(previous)
	return result, true
}

func (w uploadWindow) log(t *testing.T, phase string) {
	t.Helper()
	t.Logf("successful part writes phase=%s per-worker-parts=%v per-worker-bytes=%v active-0-ns=%d active-1-ns=%d active-2-ns=%d active-3-ns=%d", phase, w.perWorkerParts, w.perWorkerBytes, w.active[0].Nanoseconds(), w.active[1].Nanoseconds(), w.active[2].Nanoseconds(), w.active[3].Nanoseconds())
}

// A latency comparison must finish within one assignment slot. Include
// publication parts, whose owner is chosen for the whole catalog.
func checkPlannedPartWrites(t *testing.T, raw []byte, authority Authority, events []teststore.Event) []Worker {
	t.Helper()
	plan, err := Verify(raw, authority)
	must(t, err)
	tasks, err := plan.Tasks()
	must(t, err)
	catalog, err := storage.Describe(generation.Object{ID: plan.Generation, Bytes: len(plan.Catalog)}, plan.Catalog, plan.Profile.MaxObjectBytes)
	must(t, err)
	type write struct {
		actor string
		size  int
	}
	want := make(map[string]write)
	for _, task := range tasks {
		want["part-"+task.Part.ID] = write{plan.owner(task.Part.ID, 0), task.Part.Bytes}
	}
	for _, part := range catalog.Parts {
		key := "part-" + part.ID
		if _, exists := want[key]; !exists {
			want[key] = write{plan.owner("publication", 0), part.Bytes}
		}
	}
	for _, event := range events {
		expected, ok := want[event.Key]
		if !ok || event.Start.UnixMilli() < plan.StartMillis || event.End.UnixMilli() >= plan.StartMillis+plan.SlotMillis ||
			expected.actor != event.Actor || expected.size != event.Bytes {
			t.Fatal("successful part write outside the first assignment slot or by an unexpected worker, key or size")
		}
		delete(want, event.Key)
	}
	if len(want) != 0 {
		t.Fatal("missing successful writes for planned physical parts", len(want))
	}
	return plan.Workers
}

func comparePartWrites(t *testing.T, single, parallel uploadWindow) {
	t.Helper()
	if !maps.Equal(single.parts, parallel.parts) {
		t.Error("single and parallel phases completed different sets of physical parts or sizes")
	}
	if single.active[1] <= 0 || parallel.active[3] <= 0 {
		t.Error("missing positive overlap of successful distinct part writes by all planned workers")
	}
}

func TestSuccessfulPartWriteIntervals(t *testing.T) {
	origin := time.Unix(600, 0)
	workers := []Worker{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	window := func(events ...teststore.Event) (uploadWindow, bool) {
		return measurePartWrites(origin, origin.Add(10*time.Second), events, workers)
	}
	part := func(actor, key string, from, to time.Duration) teststore.Event {
		return teststore.Event{Actor: actor, Key: key, Bytes: 7, Start: origin.Add(from * time.Second), End: origin.Add(to * time.Second)}
	}
	a, b, c := part("a", "first", 1, 7), part("b", "second", 3, 8), part("c", "third", 5, 6)
	got, ok := window(c, b, a, part("b", "fourth", 4, 6))
	if !ok || got.active != [4]time.Duration{3 * time.Second, 3 * time.Second, 3 * time.Second, time.Second} ||
		got.perWorkerParts != [3]int{1, 2, 1} || got.perWorkerBytes != [3]int{7, 14, 7} {
		t.Fatal("incorrect occupancy or assignment", got)
	}
	got, ok = window(a, b, part("c", "third", 7, 9))
	if !ok || got.active[3] != 0 {
		t.Fatal("touching intervals counted as overlap")
	}
	got, ok = window(a, b, part("a", "third", 4, 6))
	if !ok || got.active[3] != 0 {
		t.Fatal("one worker counted twice")
	}
	for _, bad := range []teststore.Event{a, part("d", "unknown", 2, 3), part("c", "empty", 3, 3), part("b", "late", 5, 11), part("b", "early", -1, 4)} {
		if _, ok := window(a, b, bad); ok {
			t.Fatal("accepted an invalid write interval")
		}
	}
}
