package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const replicaLossInputFormat = "outpost-replica-loss-input-1"
const maxReplicaLossInput = 128 << 10

var (
	errReplicaLossInput     = errors.New("invalid or unavailable private replica loss input")
	errReplicaLossOutput    = errors.New("could not write new private replica loss report")
	errReplicaLossConfirmed = errors.New("unrecoverable object loss in declared scope")
)

type replicaLossInput struct {
	Format     string              `json:"format"`
	Exhaustive bool                `json:"exhaustive"`
	Catalog    string              `json:"catalog"`
	Holders    []replicaLossHolder `json:"holders"`
}

type replicaLossHolder struct {
	Holder    string `json:"holder"`
	Directory string `json:"directory,omitempty"`
}

func lossAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func decodeReplicaLossInput(raw []byte, checksum string) (replicaLossInput, error) {
	var input replicaLossInput
	if len(raw) == 0 || len(raw) > maxReplicaLossInput || !storage.ID(checksum) || generation.Hash(raw) != checksum {
		return input, errReplicaLossInput
	}
	// Allow JSON whitespace while keeping one unambiguous encoding of fields.
	// The owner's separately retained digest always covers the original bytes.
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || storage.Decode(compact.Bytes(), &input, maxReplicaLossInput) != nil ||
		input.Format != replicaLossInputFormat || !input.Exhaustive || !lossAbsolutePath(input.Catalog) ||
		len(input.Holders) < 1 || len(input.Holders) > generation.MaxLossViews {
		return replicaLossInput{}, errReplicaLossInput
	}
	for _, holder := range input.Holders {
		if !storage.ID(holder.Holder) || holder.Directory != "" && !lossAbsolutePath(holder.Directory) {
			return replicaLossInput{}, errReplicaLossInput
		}
	}
	return input, nil
}

func replicaLossFlagsAllowed(flags *flag.FlagSet) bool {
	allowed := true
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "input", "sha256", "trust", "generation", "output":
		default:
			allowed = false
		}
	})
	return allowed
}

func lossOutputOutsideViews(ctx context.Context, output string, parent *os.Root, holders []replicaLossHolder) error {
	for _, holder := range holders {
		dir := holder.Directory
		if dir == "" {
			continue
		}
		rel, err := filepath.Rel(dir, output)
		if err != nil || (rel != ".." && !strings.HasPrefix(rel, "../")) {
			return errReplicaLossOutput
		}
		for _, evidencePath := range []string{dir, filepath.Join(dir, "catalogs"), filepath.Join(dir, "objects")} {
			evidence, err := localfs.OpenRoot(evidencePath)
			if err != nil {
				continue
			}
			inside, err := localfs.Contains(ctx, evidence, parent)
			evidence.Close()
			if canceled := ctx.Err(); canceled != nil {
				return canceled
			}
			if err != nil || inside {
				return errReplicaLossOutput
			}
		}
	}
	return ctx.Err()
}

func assessReplicaLoss(ctx context.Context, input, checksum, trustFile, expected, output string) (any, error) {
	return assessDeclaredLoss(ctx, input, checksum, trustFile, expected, output, false)
}
func assessDeclaredLoss(ctx context.Context, input, checksum, trustFile, expected, output string, external bool) (any, error) {
	if !lossAbsolutePath(input) || !lossAbsolutePath(trustFile) || !lossAbsolutePath(output) ||
		!storage.ID(checksum) || !storage.ID(expected) {
		return nil, errUsage
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := worker.ReadPrivate(input, maxReplicaLossInput)
	if err != nil {
		return nil, errReplicaLossInput
	}
	var scope replicaLossInput
	var readers []replicaLossReader
	if external {
		scope, readers, err = decodeExternalLossInput(raw, checksum)
	} else {
		scope, err = decodeReplicaLossInput(raw, checksum)
	}
	if err != nil {
		return nil, err
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return nil, errReplicaLossOutput
	}
	defer parent.Close()
	if err := lossOutputOutsideViews(ctx, output, parent, scope.Holders); err != nil {
		return nil, err
	}
	raw, err = worker.ReadPrivate(trustFile, 65536)
	if err != nil {
		return nil, errReplicaLossInput
	}
	var trust generation.Trust
	if worker.DecodeInput(raw, &trust, 65536) != nil {
		return nil, errReplicaLossInput
	}
	catalog, err := worker.ReadPrivate(scope.Catalog, generation.MaxCatalog)
	if err != nil {
		return nil, errReplicaLossInput
	}
	views := make([]generation.LossView, 0, len(scope.Holders))
	for _, holder := range scope.Holders {
		views = append(views, generation.LossView{Holder: holder.Holder, Directory: holder.Directory})
	}
	var report generation.LossAssessment
	if external {
		report, err = checkExternalSurvivors(ctx, expected, catalog, trust, views, readers)
	} else {
		report, err = generation.AssessMaterializedLoss(ctx, expected, catalog, trust, views)
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}
	if err != nil {
		return nil, errReplicaLossInput
	}
	var outcome error
	switch report.State {
	case "LOSS_CONFIRMED_IN_DECLARED_SCOPE":
		outcome = errReplicaLossConfirmed
	case "UNKNOWN":
		outcome = generation.ErrIncomplete
	case "ALL_REQUIRED_OBJECTS_FOUND":
	default:
		return nil, generation.ErrInvalid
	}
	result := struct {
		generation.LossAssessment
		ScopeSHA256 string    `json:"scopeSHA256"`
		ObservedAt  time.Time `json:"observedAt"`
	}{LossAssessment: report, ScopeSHA256: checksum, ObservedAt: time.Now().UTC()}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, errReplicaLossOutput
	}
	if err := lossOutputOutsideViews(ctx, output, parent, scope.Holders); err != nil {
		return nil, err
	}
	if err := writeNewAt(parent, name, encoded); err != nil {
		return nil, errReplicaLossOutput
	}
	return result, outcome
}
