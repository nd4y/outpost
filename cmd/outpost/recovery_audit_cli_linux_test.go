package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func recoveryAuditArgs(dir, operation string) []string {
	return []string{"--audit-dir", dir, "--reason", "RECOVERY_DRILL", "--operation", operation}
}

func TestCLIRecoveryAuditRequiresCompleteFlags(t *testing.T) {
	root := teststore.Root(t)
	audit := filepath.Join(root, "audit")
	containerMust(t, os.Mkdir(audit, 0700))
	id := storage.Hash([]byte("checkpoint"))
	op := storage.Hash([]byte("operation"))
	key, output := filepath.Join(root, "absent-key"), filepath.Join(root, "output")
	flags := recoveryAuditArgs(audit, op)
	reject := func(args []string) {
		t.Helper()
		if _, err := run(t.Context(), args); !errors.Is(err, errUsage) {
			t.Fatalf("%s did not reject audit arguments before reading inputs", args[0])
		}
	}
	for _, base := range [][]string{
		{"restore-kit", "--store", filepath.Join(root, "store"), "--key", key, "--version", id, "--output", output},
		{"restore-replica", "--store", filepath.Join(root, "store"), "--key", key, "--trust", key, "--generation", id, "--output", output},
		{"restore-external", "--bootstrap", key, "--key", key, "--trust", key, "--generation", id, "--output", output},
		{"list-external", "--bootstrap", key, "--key", key, "--trust", key, "--generation", id, "--output", output},
	} {
		for i := 0; i < len(flags); i += 2 {
			reject(append(base, flags[i:i+2]...))
			reject(append(base, slices.Delete(slices.Clone(flags), i, i+2)...))
			reject(append(append(base, flags...), flags[i], flags[i+1]))
			bad := slices.Clone(flags)
			bad[i+1] = []string{"relative", "private/free-text", "A" + op[1:]}[i/2]
			reject(append(base, bad...))
		}
	}
	reject(append([]string{"verify-kit", "--store", filepath.Join(root, "store"), "--key", key, "--version", id}, flags...))
	for _, path := range []string{output, filepath.Join(audit, op+".json")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid audit request had a persistent effect")
		}
	}
}

// Check the persisted CLI contract independently of the writer's Go types.
// A pointer distinguishes an omitted actor from UID zero.
func readRecoveryAuditEvent(t *testing.T, dir, key, operation, command, target, scope, result string, private ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, operation+".json"))
	containerMust(t, err)
	var entry struct {
		Format                                 int    `json:"format"`
		Operation                              string `json:"operationId"`
		Actor                                  *int   `json:"actorUID"`
		Command, Reason, Target, Scope, Result string
		StartedUnix, CompletedUnix             int64
	}
	containerMust(t, json.Unmarshal(raw, &entry))
	if entry.Format != 1 || entry.Operation != operation || entry.Actor == nil || *entry.Actor != os.Geteuid() ||
		entry.Command != command || entry.Reason != "RECOVERY_DRILL" || entry.Target != target ||
		entry.Scope != scope || entry.Result != result || entry.StartedUnix <= 0 || entry.CompletedUnix < entry.StartedUnix ||
		entry.CompletedUnix > time.Now().Unix() {
		t.Fatal("missing or inconsistent restore audit fields")
	}
	owner, err := filekit.ReadOwner(key)
	containerMust(t, err)
	if len(owner.SigningKey) != 0 {
		t.Fatal("offline reader received signing authority")
	}
	private = append(private, filepath.Dir(dir), filepath.Base(key), base64.StdEncoding.EncodeToString(owner.Master),
		hex.EncodeToString(owner.Master), base64.StdEncoding.EncodeToString(owner.VerifyKey))
	for _, data := range private {
		if data != "" && bytes.Contains(raw, []byte(data)) {
			t.Fatal("restore audit exposed a private value")
		}
	}
	return raw
}

func TestCLIRecoveryAuditDetachedKitAndReplay(t *testing.T) {
	root := teststore.Root(t)
	audit, key := filepath.Join(root, "audit"), filepath.Join(root, "private-owner.json")
	kit := filepath.Join(root, "detached-private-kit")
	containerMust(t, os.Mkdir(audit, 0700))
	const body = "audit test private payload"
	current, _, absent := exportDetachedCLIKit(t, root, kit, key, []byte(body))
	args := func(out, version string) []string {
		return []string{"restore-kit", "--key", key, "--store", kit, "--version", version, "--output", out}
	}
	// The producer is already gone. Enabling local audit must preserve the
	// same successful result returned to existing offline readers.
	legacy, err := run(t.Context(), args(filepath.Join(root, "plain"), current.Version))
	containerMust(t, err)
	op := storage.Hash([]byte("kit restore"))
	out := filepath.Join(root, "private-destination")
	value, err := run(t.Context(), append(args(out, current.Version), recoveryAuditArgs(audit, op)...))
	containerMust(t, err)
	got, err := os.ReadFile(filepath.Join(out, "sample.bin"))
	containerMust(t, err)
	if string(got) != body || !reflect.DeepEqual(value, legacy) {
		t.Fatal("auditing changed detached kit recovery")
	}
	verify := func(id, version, result string) []byte {
		t.Helper()
		return readRecoveryAuditEvent(t, audit, key, id, "restore-kit", version, "KIT", result, body, "sample.bin", filepath.Base(kit), filepath.Base(out))
	}
	first := verify(op, current.Version, "COMPLETE")
	// A new destination removes the ordinary no-overwrite check as a reason
	// for refusal. Only the previously consumed operation ID is reused.
	refuse := func(id, version, path string) {
		t.Helper()
		if _, err := run(t.Context(), append(args(path, version), recoveryAuditArgs(audit, id)...)); err == nil {
			t.Fatal("unexpected success for a repeated operation or missing version")
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refusal published a restored file")
		}
	}
	refuse(op, current.Version, filepath.Join(root, "replay"))
	if !bytes.Equal(first, verify(op, current.Version, "COMPLETE")) {
		t.Fatal("replay overwrote the original restore event")
	}
	other := storage.Hash([]byte("kit failure"))
	refuse(other, absent, filepath.Join(root, "failed"))
	failed := verify(other, absent, "FAILED")
	refuse(other, current.Version, filepath.Join(root, "failed-replay"))
	if !bytes.Equal(failed, verify(other, absent, "FAILED")) {
		t.Fatal("replay changed a failed operation")
	}
}

func TestCLIRecoveryAuditWholeAndSelectedReplica(t *testing.T) {
	root := teststore.Root(t)
	audit := filepath.Join(root, "audit")
	key, trustFile := filepath.Join(root, "private-owner.json"), filepath.Join(root, "trust.json")
	mirror := filepath.Join(root, "private-mirror")
	containerMust(t, os.Mkdir(audit, 0700))
	containerMust(t, os.Mkdir(mirror, 0700))
	owner, err := filekit.NewOwner()
	containerMust(t, err)
	material, err := owner.RecoveryMaterial()
	containerMust(t, err)
	containerMust(t, filekit.WriteOwner(key, material))
	writer, signer := containerKey(t)
	maintenance, _ := containerKey(t)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("repository")), Epoch: 1, Writer: writer, Maintenance: maintenance}
	containerJSON(t, trustFile, trust)
	producer := filepath.Join(root, "private-producer")
	containerMust(t, os.Mkdir(producer, 0700))
	source, err := filekit.OpenStore(filepath.Join(producer, "cache"), owner, true)
	containerMust(t, err)
	const body = "private recovery content"
	const selected = "sensitive/fichier.bin"
	const alias = "another-private-name"
	path := filepath.Join(producer, "input")
	containerMust(t, os.WriteFile(path, []byte(body), 0600))
	stats, err := source.Backup(t.Context(), path, filekit.BackupOptions{Names: []string{selected, alias}})
	containerMust(t, err)
	replica, err := generation.Open(mirror, trust, true)
	containerMust(t, err)
	id, err := generation.Seal(t.Context(), source, []string{stats.Version}, replica, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1,
	}, signer)
	containerMust(t, err)
	containerMust(t, replica.Close())
	containerMust(t, source.Close())
	containerMust(t, os.RemoveAll(producer))
	containerMust(t, os.Remove(filepath.Join(mirror, "state.json")))
	selection := filepath.Join(root, "private-selector.json")
	containerJSON(t, selection, generation.RecoverySelection{Directory: "sensitive"})
	for _, scope := range []string{"WHOLE", "SELECTED"} {
		dst := filepath.Join(root, "private-output-"+scope)
		op := storage.Hash([]byte("offline " + scope))
		args := []string{"restore-replica", "--key", key, "--trust", trustFile, "--store", mirror, "--generation", id, "--output", dst}
		aliases := 1
		if scope == "SELECTED" {
			args = append(args, "--input", selection)
			aliases = 0
		}
		value, err := run(t.Context(), append(args, recoveryAuditArgs(audit, op)...))
		containerMust(t, err)
		receipt, ok := value.(generation.RecoveryReceipt)
		if !ok || !receipt.CheckpointMatch || receipt.Generation != id || receipt.Epoch != 1 || receipt.Sequence != 1 ||
			receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(body)) || receipt.Restored.Aliases != aliases {
			t.Fatal("changed replica recovery receipt", scope)
		}
		got, err := os.ReadFile(filepath.Join(dst, selected))
		containerMust(t, err)
		if string(got) != body {
			t.Fatal("wrong restored content", scope)
		}
		other, err := os.ReadFile(filepath.Join(dst, alias))
		if aliases == 0 && !errors.Is(err, os.ErrNotExist) || aliases == 1 && (err != nil || string(other) != body) {
			t.Fatal("restored alias does not match the selected scope", scope)
		}
		readRecoveryAuditEvent(t, audit, key, op, "restore-replica", id, scope, "COMPLETE",
			"sensitive", "fichier.bin", alias, body, filepath.Base(selection), filepath.Base(mirror), filepath.Base(dst))
	}
}
