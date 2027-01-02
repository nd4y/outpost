package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

const interruptStatusChild = "--outpost-test-interrupt-status"

// Run the actual CLI entry point in a child, before the Go test harness
// processes flags or emits any output of its own.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == interruptStatusChild {
		os.Args = []string{os.Args[0], "worker-replica-media-status", "--bootstrap", os.Args[2], "--domain", os.Args[3]}
		main()
		return
	}
	os.Exit(m.Run())
}

func TestCLIInterruptOneShotReplicaStatus(t *testing.T) {
	_, bootstrap, b, meta, _ := enrolledReplicaFixture(t)
	dir := filepath.Join(worker.DomainDirectory(b.Directory, meta.Trust), "replica")
	containerMust(t, os.MkdirAll(dir, 0700))
	replica, err := generation.Open(dir, meta.Trust, true)
	containerMust(t, err)
	containerMust(t, replica.Close())
	index := filepath.Join(dir, "state.json")
	before, err := os.ReadFile(index)
	containerMust(t, err)

	// The command reads the recorded index under a shared lock. Keep it
	// excluded until it has handled SIGINT, even on a very fast filesystem.
	path := filepath.Join(dir, ".lock")
	lock, err := os.OpenFile(path, os.O_RDWR, 0)
	containerMust(t, err)
	defer lock.Close()
	containerMust(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	containerMust(t, err)
	events := os.NewFile(uintptr(fd), "replica-lock-events")
	defer events.Close()
	watch, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN|unix.IN_ONESHOT)
	containerMust(t, err)

	binaryPath, err := os.Executable()
	containerMust(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := func() *exec.Cmd {
		return exec.CommandContext(ctx, binaryPath, interruptStatusChild, bootstrap, meta.Trust.Domain)
	}
	cmd := command()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	containerMust(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()

	// Opening this exact inode comes after main installed the signal handler
	// and authenticated the synthetic local worker and selected domain.
	deadline, _ := ctx.Deadline()
	containerMust(t, events.SetReadDeadline(deadline))
	var event [unix.SizeofInotifyEvent]byte
	n, err := events.Read(event[:])
	containerMust(t, err)
	if n != len(event) || binary.NativeEndian.Uint32(event[:4]) != uint32(watch) || binary.NativeEndian.Uint32(event[4:8])&unix.IN_OPEN == 0 {
		t.Fatal("expected the replica reader to open the watched lock")
	}
	containerMust(t, cmd.Process.Signal(os.Interrupt))
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !exit.Exited() || exit.ExitCode() != 130 {
		t.Fatal("SIGINT did not produce the CLI cancellation exit", err)
	}
	const canceled = `{"error":{"code":"CANCELED","exitCode":130},"format":"outpost-cli-1"}`
	if stdout.Len() != 0 || stderr.String() != canceled+"\n" {
		t.Fatal("interrupted status emitted a result or an unexpected error envelope")
	}
	after, err := os.ReadFile(index)
	containerMust(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("interrupted status changed the replica index")
	}

	containerMust(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
	raw, err := command().Output()
	containerMust(t, err)
	var response struct {
		Format string
		Result generation.RecordedMedia
	}
	containerMust(t, json.Unmarshal(raw, &response))
	if response.Format != "outpost-cli-1" || response.Result.Format != generation.RecordedMediaFormat || response.Result.State != "NO_RECORDED_EVIDENCE" {
		t.Fatal("unlocked retry did not read the recorded media state")
	}
}
