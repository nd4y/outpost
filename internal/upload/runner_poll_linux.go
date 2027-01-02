package upload

import (
	"bytes"
	"context"
)

// A single Run owns this read-only snapshot. Large queues use the normal
// decode path to bound retained memory. No snapshot survives a runner restart.
const maxPollSnapshot = 256 << 10

type runnerPoll struct {
	queue *Queue
	raw   []byte
	state QueueState
}

// Always take the queue lock and reopen the bounded file. Only identical
// bytes from the same queue may reuse the verified state. Neither revision
// nor timestamps detect a damaged file with otherwise unchanged metadata.
// Job deadlines and eligibility are evaluated by Run on every pass.
func (p *runnerPoll) read(ctx context.Context, q *Queue) (QueueState, error) {
	unlock, err := lock(ctx, q.root, "queue.lock")
	if err != nil {
		return QueueState{}, err
	}
	defer unlock()
	raw, err := regular(q.root, "queue.json", maxQueueBytes)
	if err != nil {
		return QueueState{}, err
	}
	if err = ctx.Err(); err != nil {
		return QueueState{}, err
	}
	if p.queue == q && bytes.Equal(raw, p.raw) {
		return p.state, nil
	}
	*p = runnerPoll{}
	s, err := q.decodeState(ctx, raw, nil)
	if err != nil {
		return QueueState{}, err
	}
	if len(raw) <= maxPollSnapshot {
		*p = runnerPoll{queue: q, raw: raw, state: s}
	}
	return s, nil
}
