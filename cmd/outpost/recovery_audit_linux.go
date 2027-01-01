package main

import (
	"context"
	"errors"
	"os"

	"github.com/nd4y/outpost/internal/recoveryaudit"
)

var errAuditUnconfirmed = recoveryaudit.ErrUnconfirmed

type recoveryAudit struct {
	dir, reason string
	journal     recoveryaudit.Journal
	remoteRead  bool
}

func directRestore(name string) bool {
	return name == "restore-kit" || name == "restore-replica" || name == "restore-external" || name == "restore-peer" || name == "list-peer" || name == "list-external"
}

func (a *recoveryAudit) configure(name, operation, generation, version, input string) error {
	a.remoteRead = name == "restore-peer" || name == "list-peer" || name == "restore-external" || name == "list-external"
	if !directRestore(name) || a.dir == "" && a.reason == "" && operation == "" {
		return nil
	}
	target, scope := generation, "WHOLE"
	if name == "restore-kit" {
		target, scope = version, "KIT"
	} else if name == "list-peer" || name == "list-external" {
		scope = "METADATA"
	} else if version != "" || input != "" {
		scope = "SELECTED"
	}

	journal, err := recoveryaudit.New(recoveryaudit.Options{
		Directory: a.dir, OperationID: operation, Reason: a.reason,
		Command: name, Target: target, Scope: scope,
	})
	if err != nil {
		return errUsage
	}
	a.journal = journal
	return nil
}

func (a recoveryAudit) run(ctx context.Context, store, output string, restore func() (any, error)) (any, error) {
	return a.journal.Run(ctx, store, output, func(err error) string {
		code, _ := failure(err)
		return code
	}, func() (any, error) {
		value, err := restore()
		// An interrupted transport can return an availability error instead
		// of the caller's cancellation. Classify it before writing the audit.
		// Preserve success, filesystem errors (including the final sync), and
		// the higher-priority pending-release error in failure.
		var pathErr *os.PathError
		if a.remoteRead && err != nil && ctx.Err() == context.Canceled && !errors.As(err, &pathErr) {
			err = errors.Join(context.Canceled, err)
		}
		return value, err
	})
}
