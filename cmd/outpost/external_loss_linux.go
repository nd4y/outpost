package main

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const externalLossInputFormat = "outpost-external-loss-input-1"

type replicaLossReader struct {
	Target  string `json:"target"`
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
}

// This format is admitted only by the explicit online command. The offline
// assessor must never interpret a new field as permission for HTTP.
func decodeExternalLossInput(raw []byte, checksum string) (replicaLossInput, []replicaLossReader, error) {
	var input struct {
		replicaLossInput
		Readers []replicaLossReader `json:"readers"`
	}
	var compact bytes.Buffer
	if len(raw) == 0 || len(raw) > maxReplicaLossInput || !storage.ID(checksum) || storage.Hash(raw) != checksum ||
		json.Compact(&compact, raw) != nil || storage.Decode(compact.Bytes(), &input, maxReplicaLossInput) != nil ||
		input.Format != externalLossInputFormat || !input.Exhaustive || !lossAbsolutePath(input.Catalog) ||
		input.Holders == nil || len(input.Readers) == 0 || len(input.Readers)+len(input.Holders) > generation.MaxLossViews {
		return replicaLossInput{}, nil, errReplicaLossInput
	}
	seen := map[string]bool{}
	for _, holder := range input.Holders {
		if !storage.ID(holder.Holder) || seen[holder.Holder] || holder.Directory != "" && !lossAbsolutePath(holder.Directory) {
			return replicaLossInput{}, nil, errReplicaLossInput
		}
		seen[holder.Holder] = true
	}
	for _, reader := range input.Readers {
		if !storage.ID(reader.Target) || seen[reader.Target] || !storage.ID(reader.SHA256) || !lossAbsolutePath(reader.Profile) {
			return replicaLossInput{}, nil, errReplicaLossInput
		}
		seen[reader.Target] = true
	}
	return input.replicaLossInput, input.Readers, nil
}

func checkExternalSurvivors(ctx context.Context, expected string, catalog []byte, trust generation.Trust, local []generation.LossView, inputs []replicaLossReader) (generation.LossAssessment, error) {
	var result generation.LossAssessment
	err := withExternalReaders(ctx, trust, inputs, func(readers []generation.ExternalLossReader, _ context.Context) error {
		var err error
		result, err = generation.AssessExternalLoss(ctx, expected, catalog, trust, local, readers)
		return err
	})
	return result, err
}

func withExternalReaders(ctx context.Context, trust generation.Trust, inputs []replicaLossReader, action func([]generation.ExternalLossReader, context.Context) error) error {
	live, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// Inspect every frozen profile and credential binding before a single
	// request. Decode the pinned bytes directly, never reopen the profile by
	// name after hashing it. Clients issue no requests during construction.
	readers := make([]generation.ExternalLossReader, 0, len(inputs))
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := worker.ReadPrivate(input.Profile, 65536)
		if err != nil || storage.Hash(raw) != input.SHA256 || !uniqueRecoveryProfileKeys(json.NewDecoder(bytes.NewReader(raw)), 0) {
			return errReplicaLossInput
		}
		p, err := decodeExternalReader(raw)
		if err != nil || p.Target != input.Target || p.Archive != nil ||
			p.Profile.Namespace != storage.Hash([]byte(trust.Domain+"/"+trust.Repository)) ||
			!lossAbsolutePath(p.CredentialFile) || p.CAFile != "" && !lossAbsolutePath(p.CAFile) {
			return errReplicaLossInput
		}
		// Profile admission is mandatory. A missing credential for an
		// admitted target makes only that copy unavailable. Keep its slot
		// so an inability to read it can never turn into proof of loss.
		b, err := p.open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			readers = append(readers, generation.ExternalLossReader{
				Target:   p.Target,
				Catalog:  func(context.Context, string, generation.Trust) ([]byte, error) { return nil, storage.ErrDenied },
				ReadBlob: func(context.Context, generation.Object) ([]byte, error) { return nil, storage.ErrDenied },
			})
			continue
		}
		defer b.Close()
		// Only a reader that supplied an object can bound a pause.
		// Each backend separately enforces the deadline of every request.
		var once sync.Once
		var timer *time.Timer
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		readers = append(readers, generation.ExternalLossReader{Target: p.Target, Catalog: b.Catalog,
			ReadBlob: func(active context.Context, ref generation.Object) ([]byte, error) {
				data, e := b.ReadBlob(active, ref)
				if e == nil {
					once.Do(func() {
						remaining := time.Until(b.CredentialExpiry())
						if remaining <= 0 {
							cancel(storage.ErrCredentialsExpired)
							return
						}
						timer = time.AfterFunc(remaining, func() { cancel(storage.ErrCredentialsExpired) })
					})
				}
				return data, e
			},
		})
	}
	return action(readers, live)
}
