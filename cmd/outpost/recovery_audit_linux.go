package main

import (
	"context"

	"github.com/nd4y/outpost/internal/recoveryaudit"
)

var errAuditUnconfirmed = recoveryaudit.ErrUnconfirmed

type recoveryAudit struct {
	dir, reason string
	journal     recoveryaudit.Journal
}

func directRestore(name string) bool {
	return name == "restore-kit" || name == "restore-replica" || name == "restore-external" || name == "restore-peer" || name == "list-peer" || name == "list-external"
}

func (a *recoveryAudit) configure(name, operation, generation, version, input string) error {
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
	}, restore)
}
