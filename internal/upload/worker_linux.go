package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

type Claim struct {
	Format        string `json:"format"`
	Plan          string `json:"plan"`
	Object        string `json:"part"`
	Worker        string `json:"worker"`
	Round         int64  `json:"round"`
	ExpiresMillis int64  `json:"expiresMillis"`
	Signature     []byte `json:"signature,omitempty"`
}
type Result struct {
	Receipt        Receipt
	CleanupPending bool
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
func claim(ctx context.Context, b *storage.Backend, j *Journal, part generation.Object, round int64, end time.Time, key ed25519.PrivateKey) error {
	c, err := signedPartClaim(j, part, round, end, key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	id := storage.Hash([]byte(j.planID + "/" + part.ID + "/" + strconv.FormatInt(round, 10)))
	return b.Put(ctx, "claim-"+id, raw)
}
func VerifyClaim(raw []byte, p Plan, planID string) error {
	if len(raw) > maxClaimBatchBytes {
		return ErrDenied
	}
	var marker struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(raw, &marker) != nil {
		return ErrDenied
	}
	if marker.Format == claimBatchFormat {
		return verifyClaimBatch(raw, p, planID)
	}
	return verifyPartClaim(raw, p, planID)
}

func verifyPartClaim(raw []byte, p Plan, planID string) error {
	if p.policy() != nil || !storage.ID(planID) {
		return ErrDenied
	}
	var c Claim
	if storage.Decode(raw, &c, 4096) != nil || c.Format != Format || c.Plan != planID || !storage.ID(c.Object) || c.Round < 0 || c.Round > (p.ExpiresUnix*1000-p.StartMillis)/p.SlotMillis || c.Worker != p.owner(c.Object, c.Round) || c.ExpiresMillis != p.StartMillis+(c.Round+1)*p.SlotMillis {
		return ErrDenied
	}
	if p.MissingRepair != nil && c.Object != p.MissingRepair.Part {
		return ErrDenied
	}
	tasks, e := p.Tasks()
	if e != nil {
		return e
	}
	member := false
	for _, task := range tasks {
		if task.Part.ID == c.Object {
			member = true
			break
		}
	}
	if !member {
		return ErrDenied
	}
	w, ok := p.worker(c.Worker)
	if !ok {
		return ErrDenied
	}
	signature := c.Signature
	c.Signature = nil
	unsigned, _ := json.Marshal(c)
	if !ed25519.Verify(w.PublicKey, append([]byte(Format+"/claim\x00"), unsigned...), signature) {
		return ErrDenied
	}
	return nil
}
func (j *Journal) verifyComplete(ctx context.Context, b *storage.Backend, audit *cloudAudit) error {
	if err := j.readTargetClosure(ctx, b, audit); err != nil {
		return err
	}
	if audit != nil {
		_, _, err := audit.evidence(ctx)
		return err
	}
	return nil
}

func (j *Journal) readTargetClosure(ctx context.Context, b *storage.Backend, audit *cloudAudit) error {
	raw, e := b.Catalog(ctx, j.plan.Generation, j.authority.Generation)
	if storage.Missing(e) {
		// Catalog parts are outside the payload task map and cannot authorize its repair.
		return storage.ErrNotFound
	}
	if e != nil {
		return e
	}
	if !bytes.Equal(raw, j.plan.Catalog) {
		return storage.ErrIntegrity
	}
	for _, blob := range j.plan.Blobs {
		if audit != nil {
			e = audit.verify(ctx, blob.Object.ID, false)
		} else if e = checkDescriptor(ctx, b, blob); e == nil {
			e = b.VerifyDescribed(ctx, blob)
		}
		if e != nil {
			return e
		}
	}
	return nil
}
func (j *Journal) publish(ctx context.Context, b *storage.Backend) error {
	for _, blob := range j.plan.Blobs {
		// A peer or a partial previous publication may have sealed this
		// descriptor. Reuse only the exact part map. Publish below still
		// reads and verifies every referenced payload before the marker.
		// MOVE must also reopen its per-key attempt record. SealBlob
		// reconciles a durable MOVE whose reply was lost before PUBLISHED.
		if j.plan.Profile.WriteMode != storage.WebDAVMoveMode {
			if e := checkDescriptor(ctx, b, blob); e == nil {
				continue
			} else if !storage.Missing(e) {
				return e
			}
		}
		if e := b.SealBlob(ctx, blob); e != nil {
			return e
		}
	}
	return b.Publish(ctx, j.plan.Catalog, j.authority.Generation)
}

// sourceObjectCache retains one verified object between assignment slots.
type sourceObjectCache struct {
	object generation.Object
	data   []byte
}

func (c *sourceObjectCache) read(ctx context.Context, source *generation.Replica, id string, ref generation.Object) ([]byte, error) {
	if c.object != ref {
		// A cancelled read may return no bytes. Clear the previous identity
		// before replacing its buffer so later slots cannot reuse a false hit.
		c.object, c.data = generation.Object{}, nil
		var err error
		c.data, err = source.ReadObject(ctx, id, ref)
		if err != nil {
			return nil, err
		}
		c.object = ref
	}
	return c.data, nil
}

// resetMissingPart handles an exact loss observed either while reading a
// remote completion marker or while publishing. It never authorizes a write.
// The next attempt still needs a valid local intent, assignment and claim.
func (j *Journal) resetMissingPart(ctx context.Context, observed error, state State, prepared, pendingComplete map[string]bool, pending []partAcknowledgement) ([]partAcknowledgement, error) {
	var absent *storage.MissingPart
	if !errors.As(observed, &absent) {
		return pending, nil
	}
	id := absent.Part.ID
	// An unfinished peer part has no local acknowledgement to revoke.
	if !state.Parts[id].Complete && !pendingComplete[id] {
		return pending, nil
	}
	index := slices.IndexFunc(pending, func(p partAcknowledgement) bool { return p.id == id })
	if !j.tasks[id] || pendingComplete[id] != (index >= 0) {
		return pending, ErrConflict
	}
	if j.Guard != nil {
		if err := j.Guard(ctx); err != nil {
			return pending, err
		}
	}
	var reset Progress
	err := j.edit(ctx, func(s *State) error {
		p, ok := s.Parts[id]
		if !ok || p.Complete != (index < 0) {
			return ErrConflict
		}
		if index >= 0 {
			// Keep traffic accounting without ever committing the lost
			// acknowledgement, even if we crash before the next flush.
			ack := pending[index]
			if ack.round < 0 || ack.submitted < 0 || p.SubmittedBytes > int64(^uint64(0)>>1)-ack.submitted {
				return ErrDenied
			}
			p.Round = ack.round
			p.SubmittedBytes += ack.submitted
		}
		p.Complete = false
		s.Parts[id], reset = p, p
		return nil
	})
	if err != nil {
		return pending, err
	}
	state.Parts[id] = reset
	delete(prepared, id)
	if index >= 0 {
		pending = slices.Delete(pending, index, index+1)
		delete(pendingComplete, id)
	}
	return pending, nil
}

// assignmentReady is a scheduling hint, never evidence of publication.
// An audit must not invalidate a partial readback because we are still
// uploading the very part it would report as missing. Only skip objects whose
// exact descriptor was checked and whose saved observation has not expired.
func (j *Journal) assignmentReady(tasks []Task, state State, audit *cloudAudit, round int64) bool {
	for _, task := range tasks {
		if state.Parts[task.Part.ID].Complete || j.plan.owner(task.Part.ID, round) != j.worker {
			continue
		}
		if audit != nil && audit.skipChecked[task.Object.ID] && audit.usable(task.Object.ID) {
			continue
		}
		return false
	}
	return true
}

// A committed local intent may have crossed a slot boundary. Only the
// current assignment can authorize subsequent network IO.
func (j *Journal) currentPartLease(id string, now time.Time) (int64, time.Time, bool) {
	round, end := j.plan.round(now)
	return round, end, j.plan.owner(id, round) == j.worker
}

// A cold audit cannot skip or read any descriptor in reusable. One worker
// keeps the same assignment across slots, so a partially filled batch can
// survive a short slot rotation. Leave a full slot to checkpoint before the
// attempt expires and bound work lost on interruption even on slow media.
func checkpointAtSlot(a *cloudAudit, workers int, first, round int64, end, deadline time.Time, slot time.Duration) bool {
	// Without an audit a short attempt can also expire before a batch
	// fills. Save the verified prefix while the context still permits it.
	if workers == 1 && !end.Add(slot).Before(deadline) {
		return true
	}
	return a != nil && (workers != 1 || len(a.proofs) != 0 || round < first || round-first >= 3)
}

// Stagger the scan of the private, deduplicated task list. When a slot
// expires partway through a large assignment, another owner can start near
// a different part of the list. Keep adjacent source reads together across
// each side of the cut. Neither the signed maps nor their owners change.
func (j *Journal) staggerScan(tasks []Task) {
	if len(j.plan.Workers) < 2 || len(tasks) < 2 {
		return
	}
	for i, worker := range j.plan.Workers {
		if worker.ID != j.worker {
			continue
		}
		cut := len(tasks) * i / len(j.plan.Workers)
		if cut > 0 {
			slices.Reverse(tasks[:cut])
			slices.Reverse(tasks[cut:])
			slices.Reverse(tasks)
		}
		return
	}
}

// Run consumes a cached signed plan. Each worker has its own journal, complete
// keyless replica and identity key. No controller or peer RPC is needed at run time.
func (j *Journal) Run(ctx context.Context, source *generation.Replica, b *storage.Backend, key ed25519.PrivateKey) (result Result, err error) {
	if source == nil || b == nil || len(key) != ed25519.PrivateKeySize || Identity(key.Public().(ed25519.PublicKey)) != j.worker || b.Profile().ID() != j.plan.Profile.ID() || !sameTrust(source.Trust(), j.authority.Generation) || time.Now().Unix() >= j.plan.ExpiresUnix {
		return result, ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(j.plan.ExpiresUnix, 0))
	defer cancel()
	unlock, e := lock(ctx, j.root, "worker.lock")
	if e != nil {
		return result, e
	}
	defer unlock()
	var book *storage.MoveBook
	if j.plan.Profile.WriteMode == storage.WebDAVMoveMode {
		book, e = j.openMoveBook(ctx)
		if e != nil {
			return result, e
		}
		defer book.Close()
		ctx = storage.WithWriteAttempts(ctx, book)
	}
	if delay := time.Until(time.UnixMilli(j.plan.StartMillis)); delay > 0 {
		if e = sleep(ctx, delay); e != nil {
			return result, e
		}
	}
	// Require the exact recorded complete catalog and protect it before IO.
	// Payloads are verified when read or when auditing the target. A separate
	// full source scrub cannot be a prerequisite for every bounded retry.
	catalog, e := source.Catalog(ctx, j.plan.Generation)
	if e != nil {
		return result, e
	}
	if !bytes.Equal(catalog, j.plan.Catalog) {
		return result, storage.ErrIntegrity
	}
	pin := workerPin(j.planID, j.worker)
	if e = source.Pin(ctx, pin, j.plan.Generation, "generation"); e != nil {
		return result, e
	}
	defer func() {
		if err != nil {
			short, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = j.edit(short, func(s *State) error { s.Phase = "RETRYABLE"; return nil })
		}
	}()
	if j.plan.MissingRepair != nil {
		if e = j.repairMissingPart(ctx, source, b, key); e != nil {
			return result, e
		}
		return j.completeTarget(ctx, source, b, pin, nil)
	}
	if e = j.prepareMoveKeys(ctx, book); e != nil {
		return result, e
	}
	if e = b.Probe(ctx); e != nil {
		return result, e
	}
	binding, _ := json.Marshal(struct {
		Plan       string `json:"plan"`
		Operation  string `json:"operation"`
		Generation string `json:"generation"`
		Target     string `json:"target"`
	}{j.planID, j.plan.Operation, j.plan.Generation, j.plan.Profile.ID()})
	if e = b.EnsureBinding(ctx, "plan-"+j.plan.Operation, binding); e != nil {
		return result, e
	}
	audit, e := j.newAudit(ctx, b)
	if e != nil {
		return result, e
	}
	defer audit.close()
	tasks, e := j.plan.Tasks()
	if e != nil {
		return result, e
	}
	j.staggerScan(tasks)
	prepared := map[string]bool{}
	if e = j.edit(ctx, func(s *State) error {
		// The journal already binds these intents to the signed plan and
		// worker. Reopening must recheck admission and read the actual
		// target under a current lease. No claim or ACK is inferred here.
		for id, progress := range s.Parts {
			if !progress.Complete {
				prepared[id] = true
			}
		}
		s.Phase = "TRANSFERRING"
		return nil
	}); e != nil {
		return result, e
	}
	var cache sourceObjectCache
	var claims partClaimCache
	var hint publicationHint
	pending := make([]partAcknowledgement, 0, maxProgressBatch)
	pendingComplete := map[string]bool{}
	clearProgress := func() {
		pending = pending[:0]
		clear(pendingComplete)
	}
	flushProgress := func() error {
		if len(pending) == 0 {
			return nil
		}
		if err := j.doneParts(ctx, pending); err != nil {
			return err
		}
		clearProgress()
		return nil
	}
	var budget partSlotBudget
	immediateCheckUsed := false
	slot := time.Duration(j.plan.SlotMillis) * time.Millisecond
	idleDelay := 50 * time.Millisecond
	previousRound := int64(-1)
	for {
		if e = ctx.Err(); e != nil {
			return result, e
		}
		// A target marker is only a hint until the whole generation is read back.
		if e = j.verifyComplete(ctx, b, audit); e == nil {
			if e = flushProgress(); e != nil {
				return result, e
			}
			return j.completeTarget(ctx, source, b, pin, audit)
		} else if !storage.Missing(e) && !errors.Is(e, storage.ErrUnavailable) {
			return result, e
		}
		observed := e
		state, e := j.Status(ctx)
		if e != nil {
			return result, e
		}
		pending, e = j.resetMissingPart(ctx, observed, state, prepared, pendingComplete, pending)
		if e != nil {
			return result, e
		}
		// This bounded overlay belongs only to the current invocation. Status
		// callers still see durable intents until the acknowledgement flush.
		for id := range pendingComplete {
			p := state.Parts[id]
			p.Complete = true
			state.Parts[id] = p
		}
		round, end := j.plan.round(time.Now())
		if round != previousRound {
			idleDelay, previousRound = 50*time.Millisecond, round
		}
		madeProgress := false
		var waitUntil, lastLeaseEnd time.Time
		for _, task := range tasks {
			progress := state.Parts[task.Part.ID]
			if progress.Complete || j.plan.owner(task.Part.ID, round) != j.worker {
				continue
			}
			if audit != nil {
				reuse, e := audit.reusable(ctx, task.Object.ID)
				if e != nil {
					return result, e
				}
				if reuse {
					continue
				}
			}
			// Completion belongs to immutable bytes, not to an assignment slot.
			// Rechecking every completed prefix on slot rotation can starve the
			// remaining parts on slow links. Publication detects vanished parts.
			if e = ctx.Err(); e != nil {
				return result, e
			}
			if !time.Now().Before(end) {
				break
			}
			// Local durable preparation may outlive this assignment slot. It
			// authorizes no remote IO: select and check the actual owner again
			// after the journal is durable, before starting its network lease.
			if prepared[task.Part.ID] {
				// No new intents to combine. Flush before the next retry.
				if len(pending) == maxProgressBatch {
					if e = flushProgress(); e != nil {
						return result, e
					}
				}
				e = j.checkPreparedPart(ctx, task.Part.ID, round)
			} else {
				ids := []string{task.Part.ID}
				for _, next := range tasks {
					if len(ids) == maxProgressBatch {
						break
					}
					if next.Part.ID != task.Part.ID && !prepared[next.Part.ID] && !state.Parts[next.Part.ID].Complete && j.plan.owner(next.Part.ID, round) == j.worker {
						ids = append(ids, next.Part.ID)
					}
				}
				if len(pending) == maxProgressBatch {
					e = j.commitParts(ctx, pending, ids, round)
					if e == nil {
						clearProgress()
					}
				} else {
					e = j.beginParts(ctx, ids, round)
				}
				if e == nil {
					for _, id := range ids {
						prepared[id] = true
					}
				}
			}
			// A local guard or admission callback may itself report a missing
			// resource. Only the remote read below can establish a missing part.
			if e != nil {
				return result, e
			}
			nextRound, nextEnd, owned := j.currentPartLease(task.Part.ID, time.Now())
			if nextRound != round && len(j.plan.Workers) > 1 {
				// Starting midway through a new assignment skips the prefix
				// just handed to us. Rescan without sleeping on the old slot.
				lastLeaseEnd = end
				break
			}
			round, end = nextRound, nextEnd
			if !owned {
				continue
			}
			bounded, stop := context.WithDeadline(ctx, end)
			lastLeaseEnd = end
			sent := int64(0)
			_, e = b.ReadPart(bounded, task.Part)
			if storage.Missing(e) {
				claimed := claims.round == round && claims.ready[task.Part.ID]
				if !budget.start(round, time.Until(end), slot, claimed) {
					waitUntil = end
					stop()
					break
				}
				started := time.Now()
				e = claims.ensure(bounded, b, j, tasks, state, task.Part, round, end, key)
				if !claimed && (e == nil || bounded.Err() == context.DeadlineExceeded && ctx.Err() == nil) {
					budget.claim = slotEstimate(budget.claim, time.Since(started), slot)
				}
				if e == nil {
					started = time.Now()
					var data []byte
					data, e = cache.read(bounded, source, j.plan.Generation, task.Object)
					if e == nil {
						endOffset := task.Offset + task.Part.Bytes
						if task.Offset < 0 || endOffset > len(data) {
							e = ErrDenied
						} else {
							part := data[task.Offset:endOffset]
							if storage.Hash(part) != task.Part.ID {
								e = storage.ErrIntegrity
							} else {
								sent = int64(len(part))
								e = b.PutPart(bounded, task.Part, part)
							}
						}
					}
					if e == nil || bounded.Err() == context.DeadlineExceeded && ctx.Err() == nil {
						budget.payload = slotEstimate(budget.payload, time.Since(started), slot)
					}
				}
			}
			if e == nil {
				// A verified immutable acknowledgement remains valid after its
				// network slot. Saving it performs no new remote IO. Cancellation
				// and the signed plan deadline still bound the local write.
				pending = append(pending, partAcknowledgement{id: task.Part.ID, round: round, submitted: sent})
				pendingComplete[task.Part.ID] = true
				// Audit reuse may perform IO before the next preparation.
				// Otherwise keep a full batch only across local task selection.
				if len(pending) == maxProgressBatch && audit != nil {
					if e = flushProgress(); e != nil {
						stop()
						return result, e
					}
				}
				madeProgress = true
				progress.Complete = true
				state.Parts[task.Part.ID] = progress
			}
			stop()
			if e != nil && !errors.Is(e, context.DeadlineExceeded) && !errors.Is(e, context.Canceled) && !errors.Is(e, storage.ErrUnavailable) {
				return result, e
			}
		}
		// Exhaustion or an expired lease must not carry a full batch into
		// publication, a wait or the next target read.
		if len(pending) == maxProgressBatch {
			if e = flushProgress(); e != nil {
				return result, e
			}
		}
		round, end = j.plan.round(time.Now())
		if round != previousRound {
			idleDelay, previousRound = 50*time.Millisecond, round
		}
		readyToPublish := j.assignmentReady(tasks, state, audit, round)
		deadline, _ := ctx.Deadline() // Run always installs the signed plan deadline.
		if readyToPublish || len(pending) > 0 && checkpointAtSlot(audit, len(j.plan.Workers), pending[0].round, round, end, deadline, slot) {
			// A part slot's end does not invalidate verified immutable bytes.
			// Expose our completed assignment durably even while another worker
			// owns publication. No publication or COMPLETE precedes this flush.
			if e = flushProgress(); e != nil {
				return result, e
			}
			beforeFlush := round
			round, end = j.plan.round(time.Now())
			if round != beforeFlush {
				// The new assignment may include unfinished parts.
				continue
			}
		}
		// A peer may have published while we were reading or flushing this
		// assignment. Check once immediately after real progress. The next
		// empty pass still backs off and a deferred write keeps its deadline.
		if readyToPublish && madeProgress && waitUntil.IsZero() && j.plan.owner("publication", round) != j.worker {
			idleDelay = 50 * time.Millisecond
			continue
		}
		if readyToPublish && j.plan.owner("publication", round) == j.worker {
			// Full-generation audit may outlive a part slot. A successor can
			// audit concurrently; immutable publication makes the duplicate safe.
			if audit != nil {
				e = audit.publish(ctx, j.plan.Catalog, j.authority.Generation)
			} else {
				e = hint.publish(ctx, j, b)
			}
			if e == nil && !immediateCheckUsed {
				// Publication finished. Verify the target immediately instead of
				// sleeping through the tail of the old assignment.
				immediateCheckUsed = true
				idleDelay = 50 * time.Millisecond
				continue
			}
			madeProgress = madeProgress || e == nil
			if e != nil && !storage.Missing(e) && !errors.Is(e, storage.ErrUnavailable) && !errors.Is(e, context.DeadlineExceeded) && !errors.Is(e, context.Canceled) {
				return result, e
			}
			pending, e = j.resetMissingPart(ctx, e, state, prepared, pendingComplete, pending)
			if e != nil {
				return result, e
			}
		}
		// Workers waiting for peers must not poll the target at the active-work
		// cadence indefinitely. No completion evidence is cached or weakened:
		// the next iteration still verifies the full closure before COMPLETE.
		if madeProgress {
			idleDelay = 50 * time.Millisecond
		} else {
			idleDelay = min(2*idleDelay, time.Second)
		}
		// Wake at the next assignment boundary even after a long idle period.
		// Cancellation and the plan deadline interrupt the bounded wait.
		pause := min(idleDelay, time.Until(end))
		if !waitUntil.IsZero() {
			if remaining := time.Until(waitUntil); remaining > 0 {
				pause = remaining
			} else if !readyToPublish {
				continue
			}
		} else if !lastLeaseEnd.IsZero() && !time.Now().Before(lastLeaseEnd) && !readyToPublish {
			// Active retries do not spend the beginning of the new assignment
			// on peer-wait backoff. Idle peers retain the bounded backoff below.
			continue
		}
		if pause <= 0 {
			continue
		}
		if e = sleep(ctx, pause); e != nil {
			return result, e
		}
	}
}

func workerPin(plan, worker string) string {
	return storage.Hash([]byte(Format + "/pin/" + plan + "/" + worker))
}

func (j *Journal) completeTarget(ctx context.Context, source *generation.Replica, b *storage.Backend, pin string, audit *cloudAudit) (Result, error) {
	receipt := Receipt{b.Profile().ID(), j.plan.Generation, j.plan.Operation, j.worker, "full-target-readback", time.Now().Unix()}
	if audit != nil {
		var err error
		receipt.Verification, receipt.ObservedUnix, err = audit.evidence(ctx)
		if err != nil {
			return Result{}, err
		}
	}
	if err := j.edit(ctx, func(s *State) error {
		// Whole-target evidence resolves parts whose acknowledgment missed the slot.
		for id, p := range s.Parts {
			p.Complete = true
			s.Parts[id] = p
		}
		s.Phase = "COMPLETE"
		s.Receipt = &receipt
		return nil
	}); err != nil {
		return Result{}, err
	}
	return Result{Receipt: receipt, CleanupPending: source.ReleasePin(ctx, pin) != nil}, nil
}
