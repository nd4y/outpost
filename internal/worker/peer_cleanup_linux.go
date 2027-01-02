package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Only the transfer that created this receipt can release its hold. A completed
// job never goes back through beginJob, including after a worker restart.
type peerCleanup struct {
	job    control.Job
	before json.RawMessage
	proof  peer.Result
}

func (w *Worker) transferClient(v *view, d control.Domain, j control.Job, local *domainState) (*peer.Client, error) {
	n, ok := v.cfg.NodeByID(j.Peer)
	if !ok {
		return nil, ErrDenied
	}
	client, err := peer.NewClient(n.Endpoint, j.Peer, w.cert, w.roots, peerPolicy(v.cfg, d, w.node, false, j), local.journal, d.Trust, w.transferLimits(v.cfg.Limits))
	if err != nil {
		return nil, err
	}
	client.BeforeRequest = func(ctx context.Context) error {
		return v.admitRequest(ctx, j.Domain)
	}
	return client, nil
}

// A zero entry means the immutable completion was inspected in this view.
// Only the scheduler reads or changes next. Failed requests keep their durable
// pending bit and wait for another slot. A new view rechecks the saved receipt.
func pendingPeerCleanup(j control.Job, old JobState, next map[string]time.Time, now time.Time) *peerCleanup {
	if j.Kind != "push" && j.Kind != "pull" || old.Phase != "COMPLETE" {
		return nil
	}
	if after, seen := next[j.Operation]; seen && (after.IsZero() || now.Before(after)) {
		return nil
	}
	var proof peer.Result
	if old.Binding != binding(j) || old.Binding != binding(old.Job) ||
		storage.Decode(old.Receipt, &proof, 1<<20) != nil || !proof.CleanupPending ||
		proof.Receipt.Generation != j.Generation || proof.Receipt.Operation != j.Operation {
		next[j.Operation] = time.Time{}
		return nil
	}
	return &peerCleanup{job: j, before: old.Receipt, proof: proof}
}

func (w *Worker) retryPeerCleanup(v *view, pending *peerCleanup) error {
	j := pending.job
	active, expire := domainContext(v.ctx, v.cfg, j.Domain)
	defer expire()
	ctx, cancel := context.WithTimeout(active, v.cfg.Limits.OperationTimeout())
	defer cancel()
	local := v.domains[j.Domain]
	d, ok := v.cfg.DomainByID(j.Domain)
	if !ok || local == nil {
		return ErrDenied
	}
	s, err := w.Status(ctx)
	if err != nil {
		return err
	}
	old := s.Jobs[j.Operation]
	if s.Revision != v.cfg.Revision || controlRevision(s.Controls) != controlRevision(v.controls) ||
		s.Rejected[j.Operation] != "" || s.Controls.paused(j.Domain, j.Operation) || v.paused(j.Domain, j.Operation) ||
		old.Phase != "COMPLETE" || old.Binding != binding(j) || !bytes.Equal(old.Receipt, pending.before) ||
		!v.cfg.DomainActive(j.Domain, time.Now()) {
		return ErrDenied
	}
	client, err := w.transferClient(v, d, j, local)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.RetryCleanup(ctx, j.Operation, j.Generation, j.Kind, j.Repair, local.replica, pending.proof)
}

func (w *Worker) finishPeerCleanup(ctx context.Context, pending *peerCleanup) error {
	job := pending.job
	cleared := pending.proof
	cleared.CleanupPending = false
	raw, err := json.Marshal(cleared)
	if err != nil {
		return err
	}
	return w.update(ctx, func(s *Status) error {
		old, ok := s.Jobs[job.Operation]
		if !ok || old.Phase != "COMPLETE" || old.Binding != binding(job) || !bytes.Equal(old.Receipt, pending.before) {
			return ErrDenied
		}
		// Release is not a new verification or transfer attempt. Preserve the
		// original observation, byte counts and job completion timestamp.
		old.Receipt = raw
		s.Jobs[job.Operation] = old
		return nil
	})
}
