package worker

import (
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// One route is unique within a verified configuration. The executor is always
// this worker. These hints never grant authority or change an operation ID.
type peerLane struct{ domain, kind, peer string }

func laneFor(j control.Job) peerLane { return peerLane{j.Domain, j.Kind, j.Peer} }

// This is called after validating a strictly increasing inventory, before
// admitting its jobs. A view keeps at most one operation ID per route.
func (v *view) rememberCurrent(rule control.Replication, jobs []control.Job) {
	lane := peerLane{rule.Domain, rule.Mode, rule.Peer()}
	if len(jobs) == 0 {
		v.peerHeads.Delete(lane)
		return
	}
	v.peerHeads.Store(lane, jobs[len(jobs)-1].Operation)
}

type peerChoice struct {
	head                    string
	first, current, history int
}

// Only the scheduler goroutine owns turns. A route that used its turn for
// the current generation owes a turn to history if both are ready again.
type peerTurns map[peerLane]bool

func (turns peerTurns) prefer(v *view, s Status, derived []control.Job, running map[string]bool, now time.Time) map[peerLane]*peerChoice {
	if len(derived) < 2 || len(running) >= v.cfg.Limits.Parallel || len(v.cfg.Replication) == 0 {
		return nil
	}
	choices := make(map[peerLane]*peerChoice)
	for i, j := range derived {
		if j.Kind != "push" && j.Kind != "pull" || j.Repair != "" || running[j.Operation] || s.Rejected[j.Operation] != "" {
			continue
		}
		state := s.Jobs[j.Operation]
		if state.Phase != "QUEUED" && state.Phase != "RETRY_WAIT" || state.NextMillis > now.UnixMilli() ||
			v.paused(j.Domain, j.Operation) || s.Controls.paused(j.Domain, j.Operation) {
			continue
		}
		lane := laneFor(j)
		c := choices[lane]
		if c == nil {
			head, ok := v.peerHeads.Load(lane)
			if !ok {
				continue
			}
			c = &peerChoice{head: head.(string), first: i, history: -1, current: -1}
			choices[lane] = c
		}
		if j.Operation == c.head {
			c.current = i
			continue
		}
		if c.history < 0 {
			c.history = i
			continue
		}
		prev := derived[c.history].Operation
		oldest := s.Jobs[prev].UpdatedUnix
		if state.UpdatedUnix < oldest || state.UpdatedUnix == oldest && j.Operation < prev {
			c.history = i
		}
	}
	// Permute only runnable slots of the same route. Other routes, repairs,
	// owner requests and external uploads keep their original positions.
	for lane, c := range choices {
		if c.current < 0 || c.history < 0 {
			continue
		}
		i := c.current
		if turns[lane] {
			i = c.history
		}
		derived[c.first], derived[i] = derived[i], derived[c.first]
	}
	return choices
}

func (turns peerTurns) started(choices map[peerLane]*peerChoice, j control.Job) {
	lane := laneFor(j)
	if c := choices[lane]; c != nil && j.Repair == "" {
		// A hint alone consumes no turn. Charge only actual autonomous starts.
		turns[lane] = c.history >= 0 && j.Operation == c.head
	}
}
