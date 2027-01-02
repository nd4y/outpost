package worker

import (
	"bytes"
	"errors"
	"os"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

// Retained queues preserve their original resource identity. Opening tries only
// the two known ceilings; it never initializes, migrates or broadens old state.
// A new long queue requires the explicit signed operation window. Its effective
// lifetime is still bounded by the caller's operation/configuration context.
func openExternalQueue(parent *os.Root, dir, node string, authority upload.Authority, initialize bool, operationMillis int64, admit statefile.Admission) (*upload.Queue, error) {
	if operationMillis < 0 || operationMillis != 0 && operationMillis < 100 || operationMillis > upload.MaxAttemptMillis {
		return nil, ErrDenied
	}
	limits := externalQueueLimits
	if !initialize {
		queue, err := upload.OpenQueueAt(parent, dir, node, authority, limits, false, admit)
		if err == nil || !errors.Is(err, upload.ErrConflict) {
			return queue, err
		}
		limits.AttemptMillis = upload.MaxAttemptMillis
		return upload.OpenQueueAt(parent, dir, node, authority, limits, false, admit)
	}
	if operationMillis > upload.DefaultAttemptMillis {
		limits.AttemptMillis = upload.MaxAttemptMillis
	}
	return upload.OpenQueueAt(parent, dir, node, authority, limits, true, admit)
}

type targetBlock string

func (targetBlock) Error() string { return upload.ErrBlocked.Error() }
func (targetBlock) Unwrap() error { return upload.ErrBlocked }

// Only refine a durable block with a matching failed attempt from this Run.
// A previous run, a different plan or a concurrent retry yields no detail.
func uploadBlockReason(j control.Job, last upload.HTTPAttempt, missing bool, state upload.QueueState) error {
	queued, ok := state.Jobs[j.Operation]
	if !ok || len(state.Jobs) != 1 || j.Kind != "upload" || len(j.Plan) == 0 ||
		queued.Phase != "BLOCKED" || queued.Receipt != nil || queued.Attempts == 0 ||
		last.Outcome != "FAILED" || last.Attempt != queued.Attempts || last.Operation != j.Operation ||
		last.Node != j.Executor || last.Domain != j.Domain || last.Target != j.Target ||
		last.Plan != storage.Hash(j.Plan) || !bytes.Equal(queued.Plan, j.Plan) {
		return upload.ErrBlocked
	}
	if missing {
		if queued.ErrorCode != "LOCAL" {
			return upload.ErrBlocked
		}
		return targetBlock("TARGET_CREDENTIALS_MISSING")
	}
	code := "TARGET_" + queued.ErrorCode
	if !targetQueueCode(code) {
		return upload.ErrBlocked
	}
	return targetBlock(code)
}
