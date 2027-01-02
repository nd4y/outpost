package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/recoveryaudit"
)

type kitAuditFlags struct {
	dir, operation, reason string
	invalid                bool
}

func (a *kitAuditFlags) bind(fs *flag.FlagSet) {
	// Parse errors can echo supplied values. Only report a fixed error.
	fs.SetOutput(io.Discard)
	once := func(name, usage string, dest *string) {
		fs.Func(name, usage, func(value string) error {
			if *dest != "" || value == "" {
				a.invalid = true
			}
			*dest = value
			return nil
		})
	}
	once("audit-dir", "existing private recovery journal directory", &a.dir)
	once("operation", "new operation ID in 64 lowercase hexadecimal digits", &a.operation)
	once("reason", "OPERATOR_REQUEST, INCIDENT_RESPONSE or RECOVERY_DRILL", &a.reason)
}

func (a kitAuditFlags) restore(ctx context.Context, command, key, store, version, dest string) (any, error) {
	if a.invalid || a.dir != "" && (!filepath.IsAbs(key) || !filepath.IsAbs(store) || !filepath.IsAbs(dest)) {
		return nil, errKitUsage
	}
	scope := "KIT"
	if command == "restore-store" {
		scope = "STORE"
	}
	journal, err := recoveryaudit.New(recoveryaudit.Options{
		Directory: a.dir, Reason: a.reason, OperationID: a.operation,
		Command: command, Target: version, Scope: scope,
	})
	if err != nil {
		return nil, errKitUsage
	}
	result, err := journal.Run(ctx, store, dest, kitFailureCode, func() (any, error) {
		owner, err := filekit.ReadOwner(key)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(store) {
			return nil, filekit.ErrInvalid
		}
		s, err := filekit.OpenStore(store, owner, false)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		var d filekit.Descriptor
		if command == "restore" {
			d, err = s.Restore(ctx, version, dest)
		} else {
			d, err = s.RestoreVersion(ctx, version, dest)
		}
		if err != nil {
			return nil, err
		}
		return struct {
			IO      filekit.Stats `json:"io"`
			Size    int64         `json:"size"`
			Aliases int           `json:"aliases"`
		}{s.Stats, d.Size, len(d.Names)}, nil
	})
	if err != nil && a.dir != "" {
		return nil, kitAuditError{err}
	}
	return result, err
}

// Keep errors.Is available to callers without printing filesystem details.
type kitAuditError struct{ cause error }

func (e kitAuditError) Is(target error) bool { return errors.Is(e.cause, target) }
func (e kitAuditError) Error() string        { return kitFailureCode(e.cause) }

func kitFailureCode(err error) string {
	switch {
	case errors.Is(err, recoveryaudit.ErrUnconfirmed):
		return "AUDIT_UNCONFIRMED"
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.Is(err, errKitUsage):
		return "INVALID_ARGUMENT"
	case errors.Is(err, filekit.ErrInvalid):
		return "INCOMPLETE_OR_CORRUPT"
	case errors.Is(err, os.ErrExist):
		return "CONFLICT"
	default:
		return "UNAVAILABLE"
	}
}

func kitExitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, recoveryaudit.ErrUnconfirmed):
		return 7
	default:
		return 1
	}
}
