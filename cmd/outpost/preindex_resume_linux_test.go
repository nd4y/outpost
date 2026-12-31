package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// The crash boundary lives only in the generation test process. Recovery and
// rollback must work with the downloaded program and its normal worker lease.
func TestSelectedCLIResumesHistoricalMigration(t *testing.T) {
	child := os.Getenv("OUTPOST_MIGRATION_CHILD")
	if child == "" && os.Getenv("OUTPOST_MIGRATION_CHILD_SHA256") == "" {
		t.Skip("requires the native migration fixture and independently selected CLI")
	}
	digest := os.Getenv("OUTPOST_MIGRATION_CHILD_SHA256")
	info, err := os.Lstat(child)
	if err != nil || !filepath.IsAbs(child) || !info.Mode().IsRegular() || info.Mode()&0111 == 0 || info.Size() <= 0 || info.Size() > 64<<20 || !storage.ID(digest) {
		t.Fatal("missing or invalid migration test process")
	}
	raw, err := os.ReadFile(child)
	containerMust(t, err)
	if storage.Hash(raw) != digest {
		t.Fatal("migration test executable changed")
	}
	if os.Getenv("OUTPOST_PREINDEX_ROOT") == "" || os.Getenv("OUTPOST_SELECTED_REPLICA_CLI") == "" {
		t.Fatal("missing selected migration inputs")
	}
	_, cli := priorAndSelectedCLIs(t)
	for _, slot := range []string{"first", "last"} {
		for _, point := range []string{"migration-before-switch", "state-durable"} {
			if !t.Run(slot+"/"+point, func(t *testing.T) {
				historyMigration(t, cli, child, slot, point)
			}) {
				return
			}
		}
	}
	fmt.Printf("OUTPOST_CLI_MIGRATION_PASS current=%s writers=2 boundaries=2 histories=4 currentRestores=8 historicalRestores=8 rollback=true\n", cli.revision)
}

func killBeforeCLIResume(t *testing.T, child, dir, point string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, child, "-test.run=^TestIndexMigrationCrashChild$", "-test.timeout=15s")
	cmd.Env = []string{"OUTPOST_INDEX_CHILD=1", "OUTPOST_INDEX_DIR=" + dir, "OUTPOST_INDEX_POINT=" + point}
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) {
		t.Fatal("migration did not stop at the required boundary")
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || !bytes.Contains(out, []byte("migration boundary "+point+"\n")) {
		t.Fatal("unexpected migration interruption")
	}
}

func historyMigration(t *testing.T, cli priorWriterCLI, child, slot, point string) {
	t.Helper()
	dir, bootstrap, b, meta, writer := enrolledReplicaFixture(t)
	owner, err := filekit.ReadOwner(filepath.Join(dir, "recovery-private", "owner.json"))
	containerMust(t, err)
	home := worker.DomainDirectory(b.Directory, meta.Trust)
	containerMust(t, os.MkdirAll(home, 0700))
	var history priorHistory
	historicalIndex(t, home, slot, meta, owner, writer, &history)
	clear(writer)
	clear(owner.SigningKey)
	owner.SigningKey = nil
	recovery := filepath.Join(dir, "read-only.json")
	containerMust(t, filekit.WriteOwner(recovery, owner))
	trustPath := filepath.Join(home, "trust.json")
	containerJSON(t, trustPath, meta.Trust)
	replica := filepath.Join(home, "replica")
	index := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(replica, name))
		containerMust(t, err)
		return raw
	}
	before := index("state.json")
	killBeforeCLIResume(t, child, replica, point)
	if !bytes.Equal(index("state.v1.json"), before) || bytes.Equal(index("state.json"), before) != (point == "migration-before-switch") {
		t.Fatal("historical state at the crash boundary changed")
	}
	action := func(name string) {
		t.Helper()
		var reply struct {
			Action, Domain string
			Completed      bool
		}
		cli.run(t, &reply, name, "--bootstrap", bootstrap, "--domain", meta.Trust.Domain)
		if !reply.Completed || reply.Action != name || reply.Domain != meta.Trust.Domain {
			t.Fatal("operator command did not confirm the requested domain")
		}
	}
	action("replica-migrate")
	current := index("state.json")
	var state struct{ Format string }
	containerMust(t, json.Unmarshal(current, &state))
	if state.Format != generation.StateFormat {
		t.Fatal("embedded catalogs were not migrated")
	}
	action("replica-migrate")
	if !bytes.Equal(index("state.json"), current) || !bytes.Equal(index("state.v1.json"), before) {
		t.Fatal("replaying migration changed the index or rollback copy")
	}
	r, err := generation.Open(replica, meta.Trust, false)
	containerMust(t, err)
	status, err := r.Status(t.Context())
	containerMust(t, r.Close())
	containerMust(t, err)
	pin := storage.Hash([]byte("retained restore"))
	if len(status.Complete) != 2 || status.LatestComplete != history.IDs[1] || len(status.Pins) != 1 || status.Pins[pin] != (generation.Pin{Generation: history.IDs[0], Kind: "restore"}) {
		t.Fatal("migration lost a complete generation or the historical restore pin")
	}
	for i, id := range history.IDs {
		out := filepath.Join(dir, "restored-"+id)
		var receipt generation.RecoveryReceipt
		cli.run(t, &receipt, "restore-replica", "--store", replica, "--generation", id, "--trust", trustPath, "--key", recovery, "--output", out)
		want := bytes.Repeat([]byte("retained"), 2048)
		if i == 1 {
			copy(want[8192:], []byte("modified"))
		}
		if !receipt.CheckpointMatch || receipt.Generation != id || receipt.Sequence != uint64(i+1) || receipt.Epoch != meta.Trust.Epoch || receipt.Restored != (filekit.RecoverySummary{Files: 1, Aliases: 1, Bytes: int64(len(want))}) {
			t.Fatal("downloaded CLI reported a different generation")
		}
		path := filepath.Join(out, "input.bin")
		a, err := os.Lstat(path)
		containerMust(t, err)
		alias, err := os.Lstat(filepath.Join(out, "alias.bin"))
		containerMust(t, err)
		got, err := os.ReadFile(path)
		containerMust(t, err)
		if a.Mode() != 0640 || !os.SameFile(a, alias) || !bytes.Equal(got, want) {
			t.Fatal("restored bytes, mode or hard link differ from the historical file")
		}
	}
	action("replica-rollback")
	if !bytes.Equal(before, index("state.json")) {
		t.Fatal("CLI rollback changed original state")
	}
	historicalIndex(t, home, slot, meta, owner, nil, &history)
	if !bytes.Equal(before, index("state.json")) {
		t.Fatal("historical reader rewrote the rolled-back state")
	}
}
