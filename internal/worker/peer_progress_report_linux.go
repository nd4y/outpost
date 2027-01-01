package worker

import (
	"context"
	"sync"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
)

// Peer progress is a measurement of one active attempt, not a durable
// receipt. A separate observer process deliberately has no such counters.
type peerProgressBook struct {
	mu   sync.Mutex
	live map[string]*peerProgress
}
type peerProgress struct {
	ctx                         context.Context
	binding                     string
	revision, controls, attempt uint64
	confirmed, planned          int64
}

func (w *Worker) trackPeerProgress(ctx context.Context, v *view, j control.Job, attempt uint64, client *peer.Client) func() {
	if j.Repair != "" || (j.Kind != "push" && j.Kind != "pull") || attempt == 0 || j.Executor != w.node {
		return func() {}
	}
	sample := &peerProgress{ctx: ctx, binding: binding(j), revision: v.cfg.Revision, controls: controlRevision(v.controls), attempt: attempt}
	book := &w.peerProgress
	book.mu.Lock()
	if book.live == nil {
		book.live = make(map[string]*peerProgress)
	}
	book.live[j.Operation] = sample
	book.mu.Unlock()
	client.ObserveTransferProgress = func(confirmed, planned int64) {
		book.mu.Lock()
		defer book.mu.Unlock()
		if book.live[j.Operation] != sample {
			return
		}
		if planned <= 0 || planned > management.MaxSafeInteger || confirmed < sample.confirmed || confirmed > planned ||
			(sample.planned == 0 && confirmed != 0) || (sample.planned != 0 && sample.planned != planned) || ctx.Err() != nil {
			delete(book.live, j.Operation)
			return
		}
		sample.confirmed, sample.planned = confirmed, planned
	}
	return func() {
		book.mu.Lock()
		defer book.mu.Unlock()
		if book.live[j.Operation] == sample {
			delete(book.live, j.Operation)
		}
	}
}

func (p peerProgress) matches(s Status, report management.Job) bool {
	row, ok := s.Jobs[report.Operation]
	return ok && s.Revision == p.revision && s.Rejected[report.Operation] == "" &&
		controlRevision(s.Controls) == p.controls && !s.Controls.paused(report.Domain, report.Operation) &&
		row.Phase == "RUNNING" && row.Attempts == p.attempt && row.Binding == p.binding &&
		row.Job.Domain == report.Domain && row.Job.Generation == report.Generation && row.Job.Operation == report.Operation &&
		row.Job.Repair == "" && (row.Job.Kind == "push" || row.Job.Kind == "pull") && binding(row.Job) == p.binding
}

func (w *Worker) observePeerProgress(ctx context.Context, original Status, reports []management.Job) {
	book := &w.peerProgress
	book.mu.Lock()
	if len(book.live) == 0 {
		book.mu.Unlock()
		return
	}
	book.mu.Unlock()

	// Inventory reads can be slow. Compare both ends of this snapshot to
	// avoid attributing a new attempt's counters to an older job or pause.
	latest, err := w.Status(ctx)
	if err != nil {
		return
	}
	for i, job := range reports {
		if job.Kind != "PEER" || job.Phase != "RUNNING" {
			continue
		}
		book.mu.Lock()
		item := book.live[job.Operation]
		if item == nil || item.planned == 0 {
			book.mu.Unlock()
			continue
		}
		p := *item
		book.mu.Unlock()
		if !p.matches(original, job) || !p.matches(latest, job) || p.ctx.Err() != nil || ctx.Err() != nil {
			continue
		}
		confirmed, planned := p.confirmed, p.planned
		reports[i].CompletedBytes, reports[i].TotalBytes = &confirmed, &planned
	}
}
