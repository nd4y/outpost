// Package recoveryaudit journals an explicit restore operation on local disk.
// It needs no worker, network, signing authority or shared repository.
package recoveryaudit

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
)

// This is an operator-owned local journal. The identity is the effective
// process UID, not an assertion about a remote principal or a human user.
type Record struct {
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

var (
	ErrUnconfirmed = errors.New("recovery audit outcome unconfirmed")
	ErrInvalid     = errors.New("invalid recovery audit request")
)

// Options carries only the identifiers and labels needed for the journal.
// Directory, OperationID and Reason are either all supplied or all absent.
type Options struct {
	Directory, OperationID, Reason string
	Command, Target, Scope         string
}

type Journal struct {
	dir    string
	record Record
}

func opaque(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

func New(o Options) (Journal, error) {
	if o.Directory == "" && o.OperationID == "" && o.Reason == "" {
		return Journal{}, nil
	}
	if !filepath.IsAbs(o.Directory) || filepath.Clean(o.Directory) != o.Directory || !opaque(o.OperationID) || !opaque(o.Target) {
		return Journal{}, ErrInvalid
	}
	switch o.Reason {
	case "OPERATOR_REQUEST", "INCIDENT_RESPONSE", "RECOVERY_DRILL":
	default:
		return Journal{}, ErrInvalid
	}
	switch o.Command {
	case "restore-kit", "restore":
		if o.Scope != "KIT" {
			return Journal{}, ErrInvalid
		}
	case "restore-store":
		if o.Scope != "STORE" {
			return Journal{}, ErrInvalid
		}
	case "list-peer", "list-external":
		if o.Scope != "METADATA" {
			return Journal{}, ErrInvalid
		}
	case "restore-peer":
		if o.Scope != "SELECTED" {
			return Journal{}, ErrInvalid
		}
	case "restore-replica", "restore-external":
		if o.Scope != "WHOLE" && o.Scope != "SELECTED" {
			return Journal{}, ErrInvalid
		}
	default:
		return Journal{}, ErrInvalid
	}
	return Journal{dir: o.Directory, record: Record{Format: 1, OperationID: o.OperationID, ActorUID: os.Geteuid(), Command: o.Command, Reason: o.Reason, Target: o.Target, Scope: o.Scope}}, nil
}

func failureCode(err error, classify func(error) string) string {
	if classify == nil {
		return "UNAVAILABLE"
	}
	code := classify(err)
	if len(code) < 1 || len(code) > 48 {
		return "UNAVAILABLE"
	}
	for _, c := range code {
		if c != '_' && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return "UNAVAILABLE"
		}
	}
	return code
}

// Run admits the operation once before opening owner material or contacting a remote store.
// Each transition holds the inter-process lock only for the local update.
// A crash leaves ADMITTED, which never authorizes a replay.
func (a Journal) Run(ctx context.Context, store, output string, classify func(error) string, restore func() (any, error)) (any, error) {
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
		a.record.FailureCode = failureCode(err, classify)
	}
	// An interrupt must still allow a short attempt to record the outcome.
	// Never claim success if the admission was lost, changed, or unwritable.
	after, encodeErr := json.Marshal(a.record)
	if encodeErr != nil || auditTransition(context.WithoutCancel(ctx), journal, name, before, after) != nil {
		return nil, ErrUnconfirmed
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
