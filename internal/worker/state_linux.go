// Package worker joins signed configuration, peer replication and durable cloud
// upload into a cancellable, keyless Linux worker.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

const LegacyFormat = "outpost-worker-1"
const Format = "outpost-worker-2"
const ScheduledFormat = "outpost-worker-3"
const RecoveryFormat = "outpost-worker-4"
const MaxJobs = 4096

var ErrDenied = errors.New("worker operation denied")
var ErrCapacity = errors.New("worker state capacity reached")

type JobState struct {
	Job         control.Job     `json:"job"`
	Binding     string          `json:"binding"`
	Phase       string          `json:"phase"`
	Attempts    uint64          `json:"attempts"`
	NextMillis  int64           `json:"nextMillis"`
	UpdatedUnix int64           `json:"updatedUnix"`
	ErrorCode   string          `json:"errorCode,omitempty"`
	Receipt     json.RawMessage `json:"receipt,omitempty"`
}
type Status struct {
	Format      string                `json:"format"`
	Node        string                `json:"node"`
	Revision    uint64                `json:"configurationRevision"`
	Phase       string                `json:"phase"`
	UpdatedUnix int64                 `json:"updatedUnix"`
	Jobs        map[string]JobState   `json:"jobs"`
	Rejected    map[string]string     `json:"rejectedJobs,omitempty"`
	Controls    *Controls             `json:"controls,omitempty"`
	Scrubs      map[string]ScrubState `json:"scrubs,omitempty"`
}

func binding(j control.Job) string        { b, _ := json.Marshal(j); return storage.Hash(b) }
func publicJob(j control.Job) control.Job { j.Plan = nil; return j }
func (w *Worker) load() (Status, error) {
	var s Status
	raw, e := w.state.Read("worker.json")
	if e != nil {
		return s, e
	}
	if storage.Decode(raw, &s, 32<<20) != nil || (s.Format != Format && s.Format != LegacyFormat && s.Format != ScheduledFormat && s.Format != RecoveryFormat) || s.Node != w.node || s.Jobs == nil || len(s.Jobs) > MaxJobs {
		return s, ErrDenied
	}
	if s.Format == LegacyFormat && s.Controls != nil || s.Format != LegacyFormat && w.validateControls(s.Controls) != nil {
		return s, ErrDenied
	}
	if s.Format != RecoveryFormat && s.Controls != nil {
		for _, op := range s.Controls.Operations {
			if op.Kind == "restore" {
				return s, ErrDenied
			}
		}
	}
	if validateScrubs(s) != nil {
		return s, ErrDenied
	}
	if len(s.Rejected) > 64 {
		return s, ErrDenied
	}
	for op, code := range s.Rejected {
		if !storage.ID(op) || code != "OPERATION_CONFLICT" {
			return s, ErrDenied
		}
	}
	for id, j := range s.Jobs {
		if id != j.Job.Operation || !storage.ID(id) || !storage.ID(j.Binding) || !storage.ID(j.Job.Generation) || !storage.ID(j.Job.Domain) || j.Job.Executor != w.node || len(j.Job.Plan) != 0 || len(j.Receipt) > 1<<20 {
			return s, ErrDenied
		}
		if r := j.Job.MissingRepair; r != nil && (j.Job.Kind != "upload" || !storage.ID(j.Job.Delegation) || !storage.ID(j.Job.Target) ||
			!r.Valid(1, 1<<40) || id != upload.RepairOperation(j.Job.Delegation, j.Job.Generation, *r) || j.Binding != binding(j.Job)) {
			return s, ErrDenied
		}
		switch j.Phase {
		case "QUEUED", "WITHDRAWN":
			// Older workers persisted never-started jobs without an admission
			// time. Pin the last durable observation on the next normal save,
			// without touching an attempt, a receipt or the time on disk here.
			if j.UpdatedUnix == 0 && j.Attempts == 0 && len(j.Receipt) == 0 && s.UpdatedUnix > 0 {
				j.UpdatedUnix = s.UpdatedUnix
				s.Jobs[id] = j
			}
		case "RUNNING", "RETRY_WAIT", "BLOCKED", "COMPLETE":
		default:
			return s, ErrDenied
		}
	}
	return s, nil
}
func (w *Worker) save(s Status) error {
	if s.Format == Format || s.Format == ScheduledFormat || s.Format == RecoveryFormat {
		if e := w.signControls(s.Controls); e != nil {
			return e
		}
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return w.state.Write("worker.json", b)
}
func (w *Worker) update(ctx context.Context, fn func(*Status) error) error {
	return w.updateObserved(ctx, fn, nil)
}

// observe may record optional diagnostics under the same lock only after the
// authoritative worker state has been written successfully.
func (w *Worker) updateObserved(ctx context.Context, fn func(*Status) error, observe func(Status)) error {
	return w.state.WithLock(ctx, func() error {
		s, e := w.load()
		if e != nil {
			return e
		}
		if e = fn(&s); e != nil {
			return e
		}
		s.UpdatedUnix = time.Now().Unix()
		if e = w.save(s); e != nil {
			return e
		}
		if observe != nil {
			observe(s)
		}
		return nil
	})
}
func (w *Worker) Status(ctx context.Context) (Status, error) {
	var s Status
	e := w.state.WithLock(ctx, func() error { var e error; s, e = w.load(); return e })
	return s, e
}

// requeue records a real transition. Reapplying the same configuration must
// not make a long wait look recent.
func (j *JobState) requeue(now int64) {
	j.Phase = "QUEUED"
	j.ErrorCode = ""
	j.NextMillis = 0
	j.UpdatedUnix = now
}

// Reflect only applied holds on jobs waiting to start. The durable queue
// keeps its original retry, reason, timestamp and attempt count.
func (s Status) observedJob(j JobState) JobState {
	waiting := j.Phase == "QUEUED" || j.Phase == "RETRY_WAIT"
	if waiting && s.Controls != nil && s.Controls.Applied == s.Controls.Revision &&
		s.Controls.paused(j.Job.Domain, j.Job.Operation) {
		j.Phase = "PAUSED"
	}
	return j
}

func (w *Worker) admit(ctx context.Context, c control.Config) error {
	return w.admitWithWindows(ctx, c, nil)
}
func (w *Worker) admitWithWindows(ctx context.Context, c control.Config, windows map[string][]string) error {
	autonomy, e := c.CompileAutonomy()
	if e != nil {
		return e
	}
	return w.update(ctx, func(s *Status) error {
		now := time.Now().Unix()
		s.Rejected = map[string]string{}
		current := map[string]bool{}
		for _, j := range c.Jobs {
			if j.Executor != w.node {
				continue
			}
			current[j.Operation] = true
			old, ok := s.Jobs[j.Operation]
			if ok && old.Binding != binding(j) {
				s.Rejected[j.Operation] = "OPERATION_CONFLICT"
				continue
			}
			if !ok {
				if len(s.Jobs) >= MaxJobs {
					return ErrCapacity
				}
				old = JobState{Job: publicJob(j), Binding: binding(j), Phase: "QUEUED", UpdatedUnix: now}
			}
			if old.Phase == "RUNNING" || old.Phase == "WITHDRAWN" {
				old.requeue(now)
			}
			s.Jobs[j.Operation] = old
		}
		for op, j := range s.Jobs {
			window, known := windows[j.Job.Domain]
			retained := j.Job.MissingRepair == nil || (known && slices.Contains(window, j.Job.Generation)) || (!known && j.Phase != "WITHDRAWN")
			if retained && autonomy.Permits(j.Job) && j.Binding == binding(j.Job) {
				current[op] = true
				if j.Phase == "RUNNING" || j.Phase == "WITHDRAWN" {
					j.requeue(now)
					s.Jobs[op] = j
				}
			}
			if !current[op] && j.Phase != "COMPLETE" && j.Phase != "WITHDRAWN" {
				j.Phase = "WITHDRAWN"
				j.ErrorCode = "POLICY_WITHDRAWN"
				j.UpdatedUnix = now
				j.NextMillis = 0
				s.Jobs[op] = j
			}
		}
		s.Revision = c.Revision
		s.Phase = "ACTIVE"
		return nil
	})
}

func errorCode(e error) string {
	switch {
	case e == nil:
		return ""
	case errors.Is(e, context.Canceled):
		return "CANCELED"
	case errors.Is(e, context.DeadlineExceeded):
		return "DEADLINE"
	case errors.Is(e, ErrCapacity), errors.Is(e, statefile.ErrCapacity), errors.Is(e, recovery.ErrCapacity):
		return "CAPACITY_BLOCKED"
	case errors.Is(e, control.ErrInactive):
		return "POLICY_EXPIRED"
	case errors.Is(e, peer.ErrDenied), errors.Is(e, upload.ErrDenied), errors.Is(e, storage.ErrDenied), errors.Is(e, ErrDenied), errors.Is(e, observation.ErrDenied):
		return "POLICY_BLOCKED"
	case peer.IsConflict(e), errors.Is(e, upload.ErrConflict):
		return "CONFLICT"
	case errors.Is(e, upload.ErrBlocked):
		var cause targetBlock
		if errors.As(e, &cause) {
			return string(cause)
		}
		return "TARGET_BLOCKED"
	case errors.Is(e, generation.ErrUpgradeRequired):
		return "UPGRADE_REQUIRED"
	case errors.Is(e, generation.ErrIncomplete):
		return "DATA_INCOMPLETE"
	default:
		return "RETRY_REQUIRED"
	}
}
func targetQueueCode(code string) bool {
	switch code {
	case "TARGET_AUTH", "TARGET_CAPACITY", "TARGET_INTEGRITY", "TARGET_CONFLICT", "TARGET_UNSUPPORTED", "TARGET_LOCAL":
		return true
	}
	return false
}
func blocked(code string) bool {
	switch code {
	case "CAPACITY_BLOCKED", "POLICY_BLOCKED", "CONFLICT", "TARGET_BLOCKED", "TARGET_CREDENTIALS_MISSING", "DATA_INCOMPLETE", "UPGRADE_REQUIRED":
		return true
	}
	return targetQueueCode(code)
}
func (w *Worker) initState(initialize bool) error {
	return w.state.WithLock(context.Background(), func() error {
		_, e := w.state.Read("worker.json")
		if !errors.Is(e, os.ErrNotExist) || !initialize {
			return e
		}
		commands, e := statefile.OpenAt(w.root, "commands/poll", 4096, true)
		if e != nil {
			return e
		}
		if e = commands.Close(); e != nil {
			return e
		}
		return w.save(Status{Format: Format, Node: w.node, Phase: "NO_CONFIGURATION", Jobs: map[string]JobState{}, Controls: newControls(w.node)})
	})
}
