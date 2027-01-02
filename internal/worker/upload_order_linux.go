package worker

import (
	"encoding/json"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// Read only the scheduling fields once per verified configuration. An explicit
// job can carry a derived repair plan even when the job has no repair field.
type uploadWindow struct {
	StartMillis   int64           `json:"startMillis"`
	ExpiresUnix   int64           `json:"expiresUnix"`
	MissingRepair json.RawMessage `json:"missingRepair"`
}

func uploadWindows(jobs []control.Job) map[string]uploadWindow {
	windows := make(map[string]uploadWindow)
	for _, j := range jobs {
		if j.Kind == "upload" && len(j.Plan) != 0 {
			var window uploadWindow
			if json.Unmarshal(j.Plan, &window) == nil {
				windows[j.Operation] = window
			}
		}
	}
	return windows
}

// Only reorder the scheduler's private slice. Request concurrency is a hint:
// a job can still prepare locally while another uses the target. Leave all jobs
// eligible for the usual dispatch checks, including when every target is busy.
func (w *Worker) preferUploadTargets(v *view, s Status, desired []control.Job, running map[string]bool, now time.Time, windows map[string]uploadWindow) {
	remaining := v.cfg.Limits.Parallel - len(running)
	if remaining <= 0 || len(desired) < 2 || len(v.cfg.Targets) < 2 {
		return
	}
	free := make(map[string]int, len(v.cfg.Targets))
	for _, target := range v.cfg.Targets {
		free[target.ID] = target.Profile.Concurrency
	}
	for op := range running {
		if j := s.Jobs[op].Job; j.Kind == "upload" {
			free[j.Target]--
		}
	}

	next := 0
	for i, j := range desired {
		state := s.Jobs[j.Operation]
		slots, known := free[j.Target]
		window := windows[j.Operation]
		// Autonomous jobs are admitted under the active delegation and only
		// acquire a plan during execution. An unreadable explicit plan has a
		// zero expiry, so it remains in its original position.
		if j.Kind != "upload" || !known || j.Executor != w.node || j.Repair != "" || j.MissingRepair != nil ||
			running[j.Operation] || s.Rejected[j.Operation] != "" || state.Phase != "QUEUED" ||
			state.Attempts != 0 || state.NextMillis != 0 || state.ErrorCode != "" ||
			v.paused(j.Domain, j.Operation) || s.Controls.paused(j.Domain, j.Operation) || !v.cfg.DomainActive(j.Domain, now) ||
			len(j.Plan) != 0 && (len(window.MissingRepair) != 0 || now.UnixMilli() < window.StartMillis || now.Unix() >= window.ExpiresUnix) {
			next = i + 1
			continue
		}
		if slots <= 0 {
			continue
		}
		// Move at most Parallel jobs forward within contiguous runs of fresh
		// uploads. The skipped jobs retain their order as immediate fallbacks.
		if next < i {
			copy(desired[next+1:i+1], desired[next:i])
			desired[next] = j
		}
		free[j.Target]--
		next++
		remaining--
		if remaining == 0 {
			return
		}
	}
}
