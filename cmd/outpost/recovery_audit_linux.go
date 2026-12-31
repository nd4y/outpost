package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

// This is an operator-owned local journal. The identity is the effective
// process UID, not an assertion about a remote principal or a human user.
type recoveryAuditRecord struct {
	Format        int    `json:"format"`
	OperationID   string `json:"operationId"`
	ActorUID      int    `json:"actorUID"`
	Command       string `json:"command"`
	Reason        string `json:"reason"`
	Target        string `json:"target"`
	Scope         string `json:"scope"`
	StartedUnix   int64  `json:"startedUnix"`
	CompletedUnix int64  `json:"completedUnix,omitempty"`
	Result        string `json:"result"`
	FailureCode   string `json:"failureCode,omitempty"`
}

var errAuditUnconfirmed = errors.New("recovery audit outcome unconfirmed")

type recoveryAudit struct {
	dir, reason string
	record      recoveryAuditRecord
}

func directRestore(name string) bool {
	return name == "restore-kit" || name == "restore-replica" || name == "restore-external"
}

func (a *recoveryAudit) configure(name, operation, generation, version, input string) error {
	if !directRestore(name) || a.dir == "" && a.reason == "" && operation == "" {
		return nil
	}
	if !filepath.IsAbs(a.dir) || filepath.Clean(a.dir) != a.dir || !storage.ID(operation) || !command.Reason(a.reason) {
		return errUsage
	}
	switch a.reason {
	case "OPERATOR_REQUEST", "INCIDENT_RESPONSE", "RECOVERY_DRILL":
	default:
		return errUsage
	}
	target, scope := generation, "WHOLE"
	if name == "restore-kit" {
		target, scope = version, "KIT"
	} else if version != "" || input != "" {
		scope = "SELECTED"
	}
	if !storage.ID(target) {
		return errUsage
	}
	a.record = recoveryAuditRecord{Format: 1, OperationID: operation, ActorUID: os.Geteuid(), Command: name,
		Reason: a.reason, Target: target, Scope: scope}
	return nil
}

// Admit once before opening owner material or contacting a remote store.
// Each transition holds the inter-process lock only for the local update.
// A crash leaves ADMITTED, which never authorizes a replay.
func (a recoveryAudit) run(ctx context.Context, store, output string, restore func() (any, error)) (any, error) {
	if a.dir == "" {
		return restore()
	}
	journal, err := openRecoveryAudit(ctx, a.dir, store, output)
	if err != nil {
		return nil, err
	}
	defer journal.Close()
	name := a.record.OperationID + ".json"
	a.record.Result = "ADMITTED"
	a.record.StartedUnix = time.Now().Unix()
	before, err := json.Marshal(a.record)
	if err != nil {
		return nil, err
	}
	if err = auditTransition(ctx, journal, name, nil, before); err != nil {
		return nil, err
	}
	var value any
	if err = ctx.Err(); err == nil {
		value, err = restore()
	}
	a.record.CompletedUnix = time.Now().Unix()
	a.record.Result = "COMPLETE"
	if err != nil {
		a.record.Result = "FAILED"
		a.record.FailureCode, _ = failure(err)
	}
	// An interrupt must still allow a short attempt to record the outcome.
	// Never claim success if the admission was lost, changed, or unwritable.
	after, encodeErr := json.Marshal(a.record)
	if encodeErr != nil || auditTransition(context.WithoutCancel(ctx), journal, name, before, after) != nil {
		return nil, errAuditUnconfirmed
	}
	return value, err
}

func auditTransition(ctx context.Context, journal *statefile.Store, name string, previous, next []byte) error {
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return journal.WithLock(bounded, func() error {
		entry, err := journal.Read(name)
		if previous == nil {
			if err == nil {
				return os.ErrExist
			}
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else if err != nil || !bytes.Equal(entry, previous) {
			return statefile.ErrInvalid
		}
		return journal.Write(name, next)
	})
}
