package worker

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

type result struct {
	job           control.Job
	receipt       json.RawMessage
	err           error
	action        *actionResult
	scrub         *scrubResult
	externalAudit string
	cleanup       *peerCleanup
	coverage      string
	advanced      bool
}

// Recheck the domain under the journal lock. Waiting for another writer may
// consume the remaining window even if the scheduler selected an active job.
func (w *Worker) beginJob(v *view, j control.Job) (uint64, error) {
	withdraw := false
	if j.MissingRepair != nil {
		// A later publication may move the generation out of the signed
		// repair window without a policy revision. Check every attempt.
		ready, err := v.repairReady(v.ctx, j)
		if err != nil {
			return 0, control.ErrInactive
		}
		withdraw = !ready
	}
	var attempt uint64
	var uploadBinding string
	if j.Kind == "upload" && j.MissingRepair == nil {
		uploadBinding = binding(j)
	}
	begin := func(ctx context.Context) error {
		return w.update(ctx, func(s *Status) error {
			if controlRevision(s.Controls) != controlRevision(v.controls) {
				v.cancel()
				return context.Canceled
			}
			now := time.Now()
			if !v.cfg.DomainActive(j.Domain, now) {
				return control.ErrInactive
			}
			state := s.Jobs[j.Operation]
			if uploadBinding != "" && (!permitsUploadAttempt(*s, v, j, uploadBinding) ||
				(state.Phase != "QUEUED" && state.Phase != "RETRY_WAIT")) {
				return control.ErrInactive
			}
			if withdraw {
				if state.Binding != binding(j) || (state.Phase != "QUEUED" && state.Phase != "RETRY_WAIT") {
					return ErrDenied
				}
				state.Phase = "WITHDRAWN"
				state.ErrorCode = "POLICY_WITHDRAWN"
				state.NextMillis = 0
				state.UpdatedUnix = now.Unix()
				s.Jobs[j.Operation] = state
				return nil
			}
			state.Phase = "RUNNING"
			state.Attempts++
			attempt = state.Attempts
			state.UpdatedUnix = now.Unix()
			s.Jobs[j.Operation] = state
			return nil
		})
	}
	var err error
	if j.MissingRepair != nil {
		err = w.withCurrentRepair(v.ctx, v, j, begin)
	} else if uploadBinding != "" {
		err = w.withCurrentUpload(v.ctx, v, j, uploadBinding, begin)
	} else {
		err = begin(v.ctx)
	}
	if err != nil {
		return 0, err
	}
	if withdraw {
		return 0, control.ErrInactive
	}
	return attempt, nil
}

func jobRetryDelay(kind string, attempts uint64) time.Duration {
	maxShift := uint64(6)
	if kind == "push" || kind == "pull" {
		// Leave room for scheduling and the peer handshake within the
		// one-minute reconnect budget, even after a prolonged outage.
		maxShift = 5
	}
	return time.Second << min(attempts, maxShift)
}

func (w *Worker) jobs(v *view) error {
	windows := uploadWindows(v.cfg.Jobs)
	turns := make(peerTurns)
	results := make(chan result, v.cfg.Limits.Parallel)
	running := map[string]bool{}
	coverageNext := map[string]time.Time{}
	cleanupNext := map[string]time.Time{}
	cleanupRunning := false
	preferCapture := false
	scheduleCapture := func(limit int) bool {
		started := 0
		for domain, local := range v.domains {
			if started == limit || len(running) >= v.cfg.Limits.Parallel {
				break
			}
			key := "capture-coverage/" + domain
			now := time.Now()
			if local.ingress == nil || running[key] || v.paused(domain, "") || now.Before(coverageNext[domain]) || !v.cfg.DomainActive(domain, now) {
				continue
			}
			running[key] = true
			started++
			go func() {
				active, expire := domainContext(v.ctx, v.cfg, domain)
				defer expire()
				ctx, cancel := context.WithTimeout(active, v.cfg.Limits.OperationTimeout())
				defer cancel()
				paused := func(op string) bool { return !v.cfg.DomainActive(domain, time.Now()) || v.paused(domain, op) }
				advanced, err := local.ingress.AdvanceRelayedIntent(ctx, paused)
				if err == nil && !advanced {
					advanced, err = local.ingress.AdvanceCoverage(ctx, paused)
				}
				if err == nil && !advanced {
					advanced, err = local.ingress.AdvanceRelayedPublication(ctx, paused)
					if !advanced {
						publicationErr := err
						advanced, err = local.ingress.AdvanceStagedImport(ctx, paused)
						if !advanced {
							err = errors.Join(publicationErr, err)
						}
					}
				}
				results <- result{coverage: domain, advanced: advanced, err: err}
			}()
		}
		return started != 0
	}
	finish := func(r result) error {
		if r.coverage != "" {
			delete(running, "capture-coverage/"+r.coverage)
			delay := time.Second
			if r.err != nil {
				delay = 5 * time.Second
			} else if r.advanced {
				delay = 0
			}
			coverageNext[r.coverage] = time.Now().Add(delay)
			return nil
		}
		if r.externalAudit != "" {
			delete(running, r.externalAudit)
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if r.scrub != nil {
			delete(running, "scrub/"+r.scrub.key)
			return w.finishScrub(ctx, v, r.scrub)
		}
		if r.action != nil {
			delete(running, "command/"+r.action.envelope.Request.Operation)
			return w.finishAction(ctx, v, r.action)
		}
		if r.cleanup != nil {
			op := r.cleanup.job.Operation
			delete(running, op)
			cleanupRunning = false
			if r.err != nil {
				cleanupNext[op] = time.Now().Add(5 * time.Second)
				return nil
			}
			cleanupNext[op] = time.Time{}
			return w.finishPeerCleanup(ctx, r.cleanup)
		}
		delete(running, r.job.Operation)
		return w.updateObserved(ctx, func(s *Status) error {
			j, ok := s.Jobs[r.job.Operation]
			if !ok || j.Binding != binding(r.job) {
				return ErrDenied
			}
			now := time.Now()
			j.UpdatedUnix = now.Unix()
			j.ErrorCode = errorCode(r.err)
			if r.err == nil {
				j.Phase = "COMPLETE"
				j.Receipt = r.receipt
				j.NextMillis = 0
			} else if (v.ctx.Err() != nil || !v.cfg.DomainActive(r.job.Domain, time.Now())) &&
				(errors.Is(r.err, context.Canceled) || errors.Is(r.err, context.DeadlineExceeded) || errors.Is(r.err, control.ErrInactive)) {
				j.Phase = "QUEUED"
				j.NextMillis = 0
			} else if blocked(j.ErrorCode) {
				j.Phase = "BLOCKED"
				j.NextMillis = 0
			} else {
				j.Phase = "RETRY_WAIT"
				j.NextMillis = now.Add(jobRetryDelay(j.Job.Kind, j.Attempts)).UnixMilli()
			}
			s.Jobs[r.job.Operation] = j
			return nil
		}, func(s Status) { w.recordPeerCapacity(s, r.job.Operation, r.err) })
	}
	drain := func() error {
		var first error
		for len(running) > 0 {
			if e := finish(<-results); e != nil && first == nil {
				first = e
			}
		}
		return first
	}
	for {
		if v.ctx.Err() != nil {
			return drain()
		}
		s, e := w.Status(v.ctx)
		if e != nil {
			v.cancel()
			joined := drain()
			if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return joined
			}
			return errors.Join(e, joined)
		}
		desired := append([]control.Job(nil), v.cfg.Jobs...)
		if e = w.scheduleActions(v, s, running, results); e != nil {
			v.cancel()
			joined := drain()
			if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
				return joined
			}
			return errors.Join(e, joined)
		}
		known := map[string]bool{}
		for _, j := range desired {
			known[j.Operation] = true
		}
		for _, old := range s.Jobs {
			if !known[old.Job.Operation] && v.autonomy.Permits(old.Job) {
				desired = append(desired, old.Job)
			}
		}
		// Alternate the first available slot under transfer load. Capture work
		// still shares the same concurrency limit and never displaces a running job.
		if preferCapture && scheduleCapture(1) {
			preferCapture = false
		}
		now := time.Now()
		choices := turns.prefer(v, s, desired[len(v.cfg.Jobs):], running, now)
		w.preferUploadTargets(v, s, desired, running, now, windows)
		var release *peerCleanup
		for _, j := range desired {
			if j.Executor != w.node || s.Rejected[j.Operation] != "" || running[j.Operation] || len(running) >= v.cfg.Limits.Parallel || v.paused(j.Domain, j.Operation) || s.Controls.paused(j.Domain, j.Operation) {
				continue
			}
			old := s.Jobs[j.Operation]
			now := time.Now()
			if old.Phase == "COMPLETE" {
				if !cleanupRunning && (release == nil || cleanupNext[j.Operation].Before(cleanupNext[release.job.Operation])) {
					if c := pendingPeerCleanup(j, old, cleanupNext, now); c != nil && v.cfg.DomainActive(j.Domain, now) {
						release = c
					}
				}
				continue
			}
			if old.Phase != "QUEUED" && old.Phase != "RETRY_WAIT" || old.NextMillis > now.UnixMilli() || !v.cfg.DomainActive(j.Domain, now) {
				continue
			}
			attempt, e := w.beginJob(v, j)
			if errors.Is(e, control.ErrInactive) {
				continue
			}
			if e != nil {
				v.cancel()
				joined := drain()
				if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
					return joined
				}
				return errors.Join(e, joined)
			}
			running[j.Operation] = true
			if !known[j.Operation] {
				turns.started(choices, j)
			}
			preferCapture = true
			go func(job control.Job) {
				ctx, cancel := context.WithTimeout(v.ctx, v.cfg.Limits.OperationTimeout())
				defer cancel()
				receipt, e := w.attempt(ctx, v, job, attempt)
				results <- result{job: job, receipt: receipt, err: e}
			}(j)
		}
		// A disconnected holder must not occupy the entire transfer pool.
		// Use one spare slot, preferring new cleanups to a failed retry.
		if release != nil && len(running) < v.cfg.Limits.Parallel {
			cleanupRunning = true
			running[release.job.Operation] = true
			preferCapture = true
			go func() {
				results <- result{cleanup: release, err: w.retryPeerCleanup(v, release)}
			}()
		}
		if len(running) < v.cfg.Limits.Parallel {
			if e = w.scheduleScrub(v, running, results); e != nil {
				v.cancel()
				return errors.Join(e, drain())
			}
		}
		if len(running) < v.cfg.Limits.Parallel {
			w.scheduleExternalAudit(v, s, running, results)
		}
		if scheduleCapture(v.cfg.Limits.Parallel) {
			preferCapture = false
		}
		select {
		case r := <-results:
			if e = finish(r); e != nil {
				v.cancel()
				_ = drain()
				return e
			}
		case <-v.ctx.Done():
			return drain()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
