package upload

import (
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

// Handlers and process waiters publish immutable observations without blocking.
// A survivor can still be running when its peer fails the test.
type failoverTiming struct {
	lost                             atomic.Pointer[string]
	firstRead, firstPut, publication atomic.Pointer[time.Time]
	reads                            [2]survivorReads
	exits                            [2]atomic.Pointer[survivorExit]
}

// The authenticated hook sees GET attempts before the store reads their bytes.
// Zero means unseen. Store elapsed nanoseconds plus one to retain a zero delay.
type survivorReads struct {
	firstMarker, lastMarker, lastPart atomic.Int64
}

func (d *failoverTiming) observeRead(workers []Worker, actor, key, marker string) {
	published := d.publication.Load()
	if published == nil {
		return
	}
	for i := range d.reads {
		if workers[i].ID != actor {
			continue
		}
		r := &d.reads[i]
		switch {
		case key == marker:
			at := time.Since(*published).Nanoseconds() + 1
			r.firstMarker.CompareAndSwap(0, at)
			r.lastMarker.Store(at)
		case strings.HasPrefix(key, "part-"):
			r.lastPart.Store(time.Since(*published).Nanoseconds() + 1)
		}
		return
	}
}

// Use the same survivor order as survivor-success@exit. A publisher can read
// the marker to confirm its PUT before fetching it again for verification.
func (d *failoverTiming) reportReads(t *testing.T) {
	t.Helper()
	relative := func(at int64) string {
		if at == 0 {
			return "unseen"
		}
		return strconv.FormatInt(at-1, 10)
	}
	published := d.publication.Load()
	var first, last, part, exits [2]string
	for i := range d.reads {
		r := &d.reads[i]
		first[i] = relative(r.firstMarker.Load())
		last[i] = relative(r.lastMarker.Load())
		part[i] = relative(r.lastPart.Load())
		exits[i] = "unseen"
		if exit := d.exits[i].Load(); published != nil && exit != nil {
			exits[i] = strconv.FormatInt(exit.at.Sub(*published).Nanoseconds(), 10)
		}
	}
	t.Logf("SIGKILL publication-relative-ns first-marker-get=%v last-marker-get=%v last-part-get=%v survivor-exit=%v",
		first, last, part, exits)
}

type survivorExit struct {
	at time.Time
	ok bool
}

func (d *failoverTiming) attempt(method, key string) {
	lost := d.lost.Load()
	if lost == nil || key != *lost {
		return
	}
	now := time.Now()
	switch method {
	case http.MethodGet:
		d.firstRead.CompareAndSwap(nil, &now)
	case http.MethodPut:
		d.firstPut.CompareAndSwap(nil, &now)
	}
}

func (d *failoverTiming) watchPublication(generation string) teststore.Hook {
	marker := "complete-" + generation
	return func(_ http.ResponseWriter, _ *http.Request, _, key string, _ []byte) bool {
		if key == marker {
			now := time.Now()
			d.publication.CompareAndSwap(nil, &now)
		}
		return false
	}
}

func (d *failoverTiming) watchExit(i int) func(error) {
	return func(err error) {
		d.exits[i].Store(&survivorExit{time.Now(), err == nil})
	}
}

// Report before the killed worker can restart. The server records a successful
// part only after file and directory sync. Count unique payload dependencies
// from the plan, excluding any extra catalog parts used for publication.
func (d *failoverTiming) report(t *testing.T, target *teststore.Server, raw []byte, authority Authority, failedAt time.Time) {
	t.Helper()
	relative := func(at *time.Time) string {
		if at == nil || at.IsZero() {
			return "unseen"
		}
		return strconv.FormatInt(at.Sub(failedAt).Nanoseconds(), 10)
	}
	snapshot := target.Snapshot()
	lost := d.lost.Load()
	var exits [2]string
	for i := range exits {
		exits[i] = "unseen"
		if exit := d.exits[i].Load(); exit != nil {
			exits[i] = strconv.FormatBool(exit.ok) + "@" + relative(&exit.at)
		}
	}
	t.Logf("SIGKILL relative-ns first-lost-get=%s first-lost-put=%s publication=%s survivor-success@exit=%v",
		relative(d.firstRead.Load()), relative(d.firstPut.Load()), relative(d.publication.Load()), exits)
	plan, err := Verify(raw, authority)
	if err != nil {
		t.Log("SIGKILL dependency timing unavailable for invalid plan")
		return
	}
	tasks, err := plan.Tasks()
	if err != nil {
		t.Log("SIGKILL dependency timing unavailable for invalid task list")
		return
	}
	pending := make(map[string]bool, len(tasks))
	for _, task := range tasks {
		pending["part-"+task.Part.ID] = true
	}
	var start, durable, last time.Time
	atCut := 0
	for _, event := range snapshot.Events {
		if !pending[event.Key] {
			continue
		}
		delete(pending, event.Key)
		if !event.End.After(failedAt) {
			atCut++
		}
		if event.End.After(last) {
			last = event.End
		}
		if lost != nil && event.Key == *lost && event.Actor != plan.Workers[0].ID {
			start, durable = event.Start, event.End
		}
	}
	t.Logf("SIGKILL dependencies at-cut=%d durable=%d planned=%d last-durable-ns=%s lost-write-start-ns=%s lost-durable-ns=%s",
		atCut, len(tasks)-len(pending), len(tasks), relative(&last), relative(&start), relative(&durable))
}
