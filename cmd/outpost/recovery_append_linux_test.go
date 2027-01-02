package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

func TestCLIRecoveryAppendPresetsAndReplay(t *testing.T) {
	ctx := t.Context()
	base := teststore.Root(t)
	root := filepath.Join(base, "private recovery volume")
	containerMust(t, os.Mkdir(root, 0700))
	node := storage.Hash([]byte("recovering node"))
	observed, err := volume.Probe(ctx, root)
	containerMust(t, err)
	binding, err := volume.Enroll(ctx, root, observed, node, 1)
	containerMust(t, err)
	preset := func(label string, epoch uint64) recovery.Preset {
		return recovery.Preset{
			ID: storage.Hash([]byte(label + " preset")), Domain: storage.Hash([]byte(label + " domain")),
			Repository: storage.Hash([]byte(label + " repository")), Epoch: epoch,
			OwnerFile: filepath.Join(base, label+" deliberately absent signing material.json"),
		}
	}
	previous := recovery.Profile{
		Format: recovery.ProfileFormat, Node: node, Directory: filepath.Join(root, "recovery"),
		Volume: binding, Limits: recovery.Limits{Bytes: 32 << 20, Entries: 256, FreeBytes: 1 << 20, FreeInodes: 32},
		Presets: []recovery.Preset{preset("previous", 1)},
	}
	next := previous
	next.Presets = append(slices.Clone(previous.Presets), preset("added", 2))
	input := filepath.Join(base, "private current profile.json")
	nextPath := filepath.Join(base, "private next profile.json")
	containerJSON(t, input, previous)
	containerJSON(t, nextPath, next)
	_, err = run(ctx, []string{"recovery-init", "--input", input})
	containerMust(t, err)

	args := []string{"recovery-append-presets", "--input", input, "--next", nextPath}
	result, err := run(ctx, args)
	containerMust(t, err)
	receipt, ok := result.(recovery.PresetAppendReceipt)
	// Only the profile was initialized. There are no terminal recovery
	// operations yet, even though we are keeping one existing preset.
	if !ok || receipt.Format != recovery.PresetAppendFormat || receipt.Node != node || receipt.Added != 1 || receipt.Preserved != 0 ||
		!storage.ID(receipt.Operation) || !storage.ID(receipt.PreviousScope) || !storage.ID(receipt.Scope) ||
		receipt.PreviousScope == receipt.Scope || receipt.AppliedUnix <= 0 {
		t.Fatal("invalid preset append receipt")
	}
	raw, err := json.Marshal(receipt)
	containerMust(t, err)
	if bytes.Contains(raw, []byte(base)) || bytes.Contains(raw, []byte("deliberately absent signing material")) ||
		bytes.Contains(raw, []byte("ownerFile")) {
		t.Fatal("preset append receipt exposed private paths")
	}
	var fields map[string]json.RawMessage
	containerMust(t, json.Unmarshal(raw, &fields))
	wantFields := []string{"format", "operation", "node", "previousScope", "scope", "added", "preserved", "appliedUnix"}
	if len(fields) != len(wantFields) {
		t.Fatal("unexpected preset append receipt fields")
	}
	for _, field := range wantFields {
		if _, ok := fields[field]; !ok {
			t.Fatalf("receipt missing %s", field)
		}
	}

	executor, err := recovery.OpenExecutor(ctx, next, false)
	containerMust(t, err)
	if !executor.PresetDomain(previous.Presets[0].ID, previous.Presets[0].Domain) ||
		!executor.PresetDomain(next.Presets[1].ID, next.Presets[1].Domain) {
		executor.Close()
		t.Fatal("append did not preserve the old preset and admit the new one")
	}
	containerMust(t, executor.Close())
	outdated, err := recovery.OpenExecutor(ctx, previous, false)
	if outdated != nil {
		outdated.Close()
	}
	if !errors.Is(err, recovery.ErrConflict) {
		t.Fatal("superseded profile still opens recovery state", err)
	}

	retried, err := run(ctx, []string{"recovery-append-presets", "--next", nextPath, "--input", input})
	containerMust(t, err)
	if !reflect.DeepEqual(retried, result) {
		t.Fatal("identical append replay returned a different receipt")
	}
}

func TestCLIRecoveryAppendPresetsRejectsAmbiguousInput(t *testing.T) {
	ctx := t.Context()
	base := teststore.Root(t)
	current := filepath.Join(base, "current.json")
	next := filepath.Join(base, "next.json")
	for _, args := range [][]string{
		{"--input", current},
		{"--input", current, "--input", next},
		{"--input", current, "--next", current},
		{"--input", "relative.json", "--next", next},
		{"--input", current, "--next", next, "--key", next},
		{"--input", current, "--next", next, next},
		{"--input=" + current, "--next=" + next},
	} {
		result, err := run(ctx, append([]string{"recovery-append-presets"}, args...))
		if !errors.Is(err, errUsage) || result != nil {
			t.Fatal("ambiguous CLI arguments did not return an argument error")
		}
	}
	containerMust(t, os.WriteFile(current, []byte("{}"), 0600))
	for _, input := range []string{
		`{"format":"first","format":"second"}`,
		`{"presets":[{"ownerFile":"/first","OwnerFile":"/second"}]}`,
		`{"presets":[{"ownerFile":"/first","\u006fwnerFile":"/second"}]}`,
	} {
		containerMust(t, os.WriteFile(next, []byte(input), 0600))
		result, err := run(ctx, []string{"recovery-append-presets", "--input", current, "--next", next})
		if !errors.Is(err, worker.ErrDenied) || result != nil {
			t.Fatal("ambiguous recovery profile did not fail before applying changes")
		}
	}
	containerMust(t, os.WriteFile(next, []byte("{}"), 0600))
	containerMust(t, os.Chmod(next, 0644))
	result, err := run(ctx, []string{"recovery-append-presets", "--input", current, "--next", next})
	if !errors.Is(err, worker.ErrDenied) || result != nil {
		t.Fatal("append accepted a group-readable recovery profile")
	}

	help, err := run(ctx, []string{"--help"})
	containerMust(t, err)
	resultMap, ok := help.(map[string]any)
	if !ok {
		t.Fatal("CLI help is not structured")
	}
	commands, ok := resultMap["commands"].([]string)
	if !ok || !slices.Contains(commands, "recovery-append-presets --input CURRENT_PRIVATE_PROFILE --next NEW_PRIVATE_PROFILE") {
		t.Fatal("CLI help does not list the exact preset append parameters")
	}
}
