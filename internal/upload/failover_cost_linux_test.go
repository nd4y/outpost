package upload

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

// The authenticated hook excludes the killed worker. Count all attempts,
// including retries and publication reads, until the pre-restart observation.
// A handler may still be running if the other survivor exits with an error.
type failoverCost struct {
	live                atomic.Bool
	claimPUTs, partGETs atomic.Uint64
}

func (c *failoverCost) attempt(method, key string) {
	if !c.live.Load() {
		return
	}
	switch {
	case method == http.MethodPut && strings.HasPrefix(key, "claim-"):
		c.claimPUTs.Add(1)
	case method == http.MethodGet && strings.HasPrefix(key, "part-"):
		c.partGETs.Add(1)
	}
}

// Only durable payload PUTs have intervals, from body receipt through directory
// sync. No-PUT time includes other work and failed writes, not just idle time.
// The window ends at the last observed dependency, even on a partial run.
func (c *failoverCost) report(t *testing.T, target *teststore.Server, raw []byte, authority Authority, cut time.Time) {
	t.Helper()
	c.live.Store(false)
	snapshot := target.Snapshot()
	t.Logf("SIGKILL survivor-attempts cut-to-snapshot claim-put=%d part-get=%d", c.claimPUTs.Load(), c.partGETs.Load())
	plan, err := Verify(raw, authority)
	if err != nil || len(plan.Workers) != 3 {
		t.Log("SIGKILL survivor PUT intervals unavailable for invalid plan")
		return
	}
	tasks, err := plan.Tasks()
	if err != nil {
		t.Log("SIGKILL survivor PUT intervals unavailable for invalid task list")
		return
	}
	payload := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		payload["part-"+task.Part.ID] = true
	}
	events := make([]teststore.Event, 0, len(tasks))
	last := cut
	var total, longest time.Duration
	for _, event := range snapshot.Events {
		if !payload[event.Key] || event.Actor == plan.Workers[0].ID || !event.End.After(cut) {
			continue
		}
		if event.Start.Before(cut) {
			event.Start = cut
		}
		events = append(events, event)
		d := event.End.Sub(event.Start)
		total += d
		longest = max(longest, d)
		if event.End.After(last) {
			last = event.End
		}
	}
	if len(events) == 0 {
		t.Log("SIGKILL survivor PUT intervals unavailable: no durable payload after cut")
		return
	}
	window, ok := measurePartWrites(cut, last, events, plan.Workers[1:])
	if !ok {
		t.Log("SIGKILL survivor PUT intervals unavailable: inconsistent events")
		return
	}
	slices.SortFunc(events, func(a, b teststore.Event) int { return a.Start.Compare(b.Start) })
	// Merge touching or overlapping writes. Include the gap before the first
	// successful write and exclude any tail between publication and exit.
	periods, gaps := 0, 0
	var maxGap, maxPeriod time.Duration
	start, end := cut, cut
	for _, event := range events {
		if event.Start.After(end) {
			gaps++
			maxGap = max(maxGap, event.Start.Sub(end))
		}
		if periods == 0 || event.Start.After(end) {
			periods++
			start = event.Start
		}
		if event.End.After(end) {
			end = event.End
		}
		maxPeriod = max(maxPeriod, end.Sub(start))
	}
	span, without := last.Sub(cut), window.active[0]
	peakWorkers := 1
	if window.active[2] > 0 {
		peakWorkers = 2
	}
	t.Logf("SIGKILL survivor-payload cut-to-last-ns=%d puts=%d per-worker=%v peak-workers=%d sum-put-ns=%d max-put-ns=%d active-one-ns=%d active-two-ns=%d",
		span, len(events), window.perWorkerParts[:2], peakWorkers, total, longest, window.active[1], window.active[2])
	t.Logf("SIGKILL survivor-payload periods=%d busy-ns=%d max-period-ns=%d gaps=%d max-gap-ns=%d no-put-ns=%d no-put-fraction=%.6f",
		periods, span-without, maxPeriod, gaps, maxGap, without, float64(without)/float64(span))
}
