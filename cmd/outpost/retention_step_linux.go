package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// Packaging is offline. It has no key, bootstrap, service or network options.
type retentionStepFiles struct {
	owner, signed, hold string
}

func (f *retentionStepFiles) register(flags *flag.FlagSet) {
	flags.StringVar(&f.owner, "owner-public", "", "pinned owner public key file")
	flags.StringVar(&f.signed, "signed", "", "signed retention protection or retirement permit")
	flags.StringVar(&f.hold, "hold", "", "original signed HOLD for RELEASE")
}

// The console and key tools produce compact, typed documents. Reject duplicate
// keys, case variants and other ambiguous encodings. Allow a single final LF
// only on the unsigned input and public reference files.
func readRetentionInput(path string, value any, limit int) error {
	raw, err := worker.ReadPrivate(path, limit+1)
	if err != nil {
		return err
	}
	if storage.Decode(bytes.TrimSuffix(raw, []byte{'\n'}), value, limit) != nil {
		return errUsage
	}
	return nil
}

func (f retentionStepFiles) build(ctx context.Context, input, trust, output string) (any, error) {
	for _, path := range []string{input, trust, f.owner, f.signed, output} {
		if !bootstrapPath(path) {
			return nil, errUsage
		}
	}
	var in management.RetentionStepInput
	if err := readRetentionInput(input, &in, 256<<10); err != nil {
		return nil, err
	}
	if (in.Action == "RELEASE") != (f.hold != "") || f.hold != "" && !bootstrapPath(f.hold) {
		return nil, errUsage
	}
	var t generation.Trust
	if err := readRetentionInput(trust, &t, 65536); err != nil {
		return nil, err
	}
	var owner struct {
		PublicKey ed25519.PublicKey `json:"publicKey"`
	}
	if err := readRetentionInput(f.owner, &owner, 4096); err != nil {
		return nil, err
	}
	limit := generation.MaxRetentionProtection
	if in.Action == "RETIRE" {
		limit = generation.MaxPermit
	}
	signed, err := worker.ReadPrivate(f.signed, limit)
	if err != nil {
		return nil, err
	}
	var hold []byte
	if f.hold != "" {
		if hold, err = worker.ReadPrivate(f.hold, generation.MaxRetentionProtection); err != nil {
			return nil, err
		}
	}
	step, err := management.BuildRetentionStep(in, signed, hold, t, owner.PublicKey, time.Now())
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(step)
	if err != nil {
		return nil, err
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	info, err := parent.Stat(".")
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, worker.ErrDenied
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = writeNewAt(parent, name, raw); err != nil {
		return nil, err
	}
	return map[string]string{"format": step.Format, "action": in.Action, "operationId": step.Command.Operation, "digest": storage.Hash(raw)}, nil
}
