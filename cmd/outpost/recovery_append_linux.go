package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/worker"
)

const recoveryAppendPresetsUsage = "recovery-append-presets --input CURRENT_PRIVATE_PROFILE --next NEW_PRIVATE_PROFILE"

func runRecoveryAppendPresets(ctx context.Context, args []string) (any, error) {
	if len(args) != 4 {
		return nil, errUsage
	}
	if args[0] == "--next" {
		args = []string{args[2], args[3], args[0], args[1]}
	}
	current, next := args[1], args[3]
	if args[0] != "--input" || args[2] != "--next" || current == next ||
		!filepath.IsAbs(current) || filepath.Clean(current) != current ||
		!filepath.IsAbs(next) || filepath.Clean(next) != next {
		return nil, errUsage
	}
	previousProfile, err := readRecoveryAppendProfile(current)
	if err != nil {
		return nil, err
	}
	nextProfile, err := readRecoveryAppendProfile(next)
	if err != nil {
		return nil, err
	}
	receipt, err := recovery.AppendPresets(ctx, previousProfile, nextProfile)
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func readRecoveryAppendProfile(path string) (recovery.Profile, error) {
	const limit = 1 << 20 // Same private input limit as recovery-init.
	var profile recovery.Profile
	raw, err := worker.ReadPrivate(path, limit)
	if err != nil {
		return profile, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !uniqueRecoveryProfileKeys(decoder, 0) {
		return profile, worker.ErrDenied
	}
	if err := worker.DecodeInput(raw, &profile, limit); err != nil {
		return recovery.Profile{}, err
	}
	return profile, nil
}

// The typed decoder rejects unknown fields. Check duplicates first, including
// names that would resolve to the same field under case-insensitive matching.
func uniqueRecoveryProfileKeys(decoder *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		var names []string
		for decoder.More() {
			token, err := decoder.Token()
			name, ok := token.(string)
			if err != nil || !ok || len(names) >= 64 {
				return false
			}
			for _, prior := range names {
				if strings.EqualFold(name, prior) {
					return false
				}
			}
			names = append(names, name)
			if !uniqueRecoveryProfileKeys(decoder, depth+1) {
				return false
			}
		}
	case json.Delim('['):
		for decoder.More() {
			if !uniqueRecoveryProfileKeys(decoder, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = decoder.Token()
	return err == nil
}
