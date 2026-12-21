package upload

import (
	"net/http"
	"strconv"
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
	exits                            [2]atomic.Pointer[survivorExit]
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
