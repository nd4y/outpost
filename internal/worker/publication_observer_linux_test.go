package worker

import (
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
)

func TestWorkerPublicationObserverScopeAndPressure(t *testing.T) {
	id := func(s string) string { return generation.Hash([]byte(s)) }
	node := id("holder")
	d := control.Domain{
		Trust:     generation.Trust{Domain: id("domain"), Repository: id("repository"), Epoch: 7},
		Placement: policy.Placement{Holders: []string{id("other holder"), node}},
	}
	v := &view{publications: make(chan publicationSample, 1)}
	w := &Worker{node: node}
	if w.publicationObserver(v, d) != nil {
		t.Fatal("observer installed while disabled")
	}
	var seen []string
	w.OnReplicaPublished = func(g string) { seen = append(seen, g) }
	w.publicationObserver(v, d)(id("disabled"), 1)
	w.observeLocalPublication = true
	transit := d
	transit.Placement = policy.Placement{Holders: []string{id("other holder")}, Transit: []string{node}}
	w.publicationObserver(v, transit)(id("transit"), 2)
	if len(v.publications) != 0 || !slices.Equal(seen, []string{id("disabled"), id("transit")}) {
		t.Fatal("disabled or transit publication entered telemetry or suppressed the test hook")
	}

	first, second := id("first"), id("second")
	var queuedBeforeHook bool
	w.OnReplicaPublished = func(g string) {
		if g == first {
			queuedBeforeHook = len(v.publications) == 1
		}
		seen = append(seen, g)
	}
	observe := w.publicationObserver(v, d)
	start := time.Now().Unix()
	done := make(chan struct{})
	go func() {
		observe(first, 3)
		observe(second, 4)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full telemetry queue blocked publication")
	}
	if !queuedBeforeHook || !slices.Equal(seen[2:], []string{first, second}) || len(v.publications) != 1 {
		t.Fatal("measurement and test hook lost their order or independence")
	}
	sample := <-v.publications
	if sample.Node != node || sample.Domain != d.Trust.Domain || sample.Repository != d.Trust.Repository ||
		sample.Epoch != 7 || sample.Generation != first || sample.Sequence != 3 ||
		sample.PublishedUnix < start || sample.PublishedUnix > time.Now().Unix() {
		t.Fatalf("wrong publication: %+v", sample)
	}
	w.OnReplicaPublished = nil
	w.publicationObserver(v, d)(second, 4)
	if len(v.publications) != 1 || (<-v.publications).Generation != second {
		t.Fatal("publication telemetry required a test hook")
	}
}
