package upload

import (
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

// The synthetic target has already authenticated the actor and received the
// body. Each account pays for every part in full, even after an idle period.
type accountLimit struct {
	workers []Worker
	rate    int64
	lanes   map[string]chan struct{}

	mu       sync.Mutex
	failed   bool
	finished bool
	windows  map[string]teststore.Event
}

func newAccountLimit(workers []Worker, bytesPerSecond int64) *accountLimit {
	l := &accountLimit{
		workers: slices.Clone(workers), rate: bytesPerSecond,
		lanes: make(map[string]chan struct{}), windows: make(map[string]teststore.Event),
	}
	l.failed = bytesPerSecond <= 0 || len(workers) != 1 && len(workers) != 3
	for _, worker := range workers {
		if worker.ID == "" || l.lanes[worker.ID] != nil {
			l.failed = true
		}
		l.lanes[worker.ID] = make(chan struct{}, 1)
	}
	return l
}

// The payload is bounded by storage.MaxPhysical. Round up without adding
// the rate to the numerator, so even a large rate charges at least one ns.
func (l *accountLimit) delay(size int) time.Duration {
	return time.Duration((int64(size)*int64(time.Second)-1)/l.rate + 1)
}

func (l *accountLimit) beforePart(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
	lane := l.lanes[actor]
	valid := lane != nil && r.Method == http.MethodPut && len(body) > 0 &&
		len(body) <= storage.MaxPhysical && key == "part-"+storage.Hash(body)
	l.mu.Lock()
	// The fault-injection and restoration exercises that follow the
	// comparison operate on the very same target without artificial delay.
	if l.finished {
		l.mu.Unlock()
		return false
	}
	if _, repeated := l.windows[key]; l.failed || !valid || repeated {
		l.failed = true
		l.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	// A cancelled or unfinished hook leaves this entry incomplete. Never
	// hold the bookkeeping lock while waiting for an account or its timer.
	l.windows[key] = teststore.Event{}
	l.mu.Unlock()

	ctx := r.Context()
	select {
	case lane <- struct{}{}:
		defer func() { <-lane }()
	case <-ctx.Done():
		w.WriteHeader(http.StatusRequestTimeout)
		return true
	}
	window := teststore.Event{Actor: actor, Key: key, Bytes: len(body), Start: time.Now()}
	timer := time.NewTimer(l.delay(window.Bytes))
	defer timer.Stop()
	select {
	case <-timer.C:
		window.End = time.Now()
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		w.WriteHeader(http.StatusRequestTimeout)
		return true
	}
	l.mu.Lock()
	l.windows[key] = window
	l.mu.Unlock()
	return false
}

// Match one delay to each durable first write. The caller separately checks
// the expected assignments and complete key set against the signed plan.
func (l *accountLimit) check(t *testing.T, events []teststore.Event) (bytes int64, activeThree time.Duration) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed || len(events) == 0 || len(events) != len(l.windows) {
		t.Fatal("account limiter observed rejected, missing or unfinished part requests")
	}
	windows := make([]teststore.Event, 0, len(events))
	var start, end time.Time
	for _, event := range events {
		window, ok := l.windows[event.Key]
		if !ok || window.Key != event.Key || window.Actor != event.Actor || window.Bytes != event.Bytes ||
			window.Start.IsZero() || window.End.IsZero() || event.Start.IsZero() ||
			window.Start.Before(event.Start) || window.End.After(event.End) ||
			window.End.Sub(window.Start) < l.delay(window.Bytes) {
			t.Fatal("account delay does not match the successful part write")
		}
		// Exclude scheduler overrun, disk sync and response latency from
		// the intersection. Only the charged time represents this limit.
		window.End = window.Start.Add(l.delay(window.Bytes))
		windows = append(windows, window)
		bytes += int64(window.Bytes)
		if start.IsZero() || window.Start.Before(start) {
			start = window.Start
		}
		if window.End.After(end) {
			end = window.End
		}
	}
	measured, ok := measurePartWrites(start, end, windows, l.workers)
	if !ok {
		t.Fatal("invalid or duplicate successful account-limited writes")
	}
	for i := range l.workers {
		if measured.perWorkerParts[i] == 0 {
			t.Fatal("planned account did not complete a part")
		}
	}
	l.finished = true
	return bytes, measured.active[3]
}
