package worker

import (
	"context"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// The replica calls this under its exclusive lock after a successful save.
// Capture the local time before invoking the independent test observer.
// Telemetry must not delay publication or run storage operations here.
func (w *Worker) publicationObserver(v *view, d control.Domain) func(string, uint64) {
	callback := w.OnReplicaPublished
	var sink chan<- publicationSample
	if w.observeLocalPublication && slices.Contains(d.Placement.Holders, w.node) {
		sink = v.publications
	}
	if sink == nil && callback == nil {
		return nil
	}
	base := publicationSample{
		Node: w.node, Domain: d.Trust.Domain, Repository: d.Trust.Repository, Epoch: d.Trust.Epoch,
	}
	return func(id string, sequence uint64) {
		if sink != nil {
			sample := base
			sample.PublishedUnix = time.Now().Unix()
			sample.Generation, sample.Sequence = id, sequence
			select {
			case sink <- sample:
			default:
				// A missing observation cannot be reconstructed by a later scrub.
			}
		}
		if callback != nil {
			callback(id)
		}
	}
}

func (w *Worker) recordPublications(v *view) {
	for {
		select {
		case <-v.ctx.Done():
			return
		case sample := <-v.publications:
			ctx, cancel := context.WithTimeout(v.ctx, time.Second)
			_ = w.writePublication(ctx, sample)
			cancel()
		}
	}
}
