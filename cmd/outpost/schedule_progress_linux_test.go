package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSourceScheduleProgressSocketScope(t *testing.T) {
	help, err := run(t.Context(), []string{"help"})
	if err != nil || help.(map[string]any)["scheduleProgress"] != "outpost-source-progress-1" {
		t.Fatal("scheduled capture progress capability missing", err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	fd := strconv.Itoa(pair[1])
	dir := t.TempDir()
	profile, pass := filepath.Join(dir, "profile"), filepath.Join(dir, "pass")
	const command = "source-schedule-pass"
	const flag = "--capture-progress-fd"
	for _, args := range [][]string{
		{command, "--bootstrap", profile, "--input", pass},
		{command, "--bootstrap", profile, "--input", pass, flag, fd},
	} {
		// With either valid invocation the first failure is opening the
		// missing private bootstrap, before the agent can start a capture.
		if _, err := run(t.Context(), args); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("schedule pass did not reach bootstrap lookup: %v", err)
		}
	}
	for _, args := range [][]string{
		{command, "--bootstrap", profile, flag, fd},
		{command, "--input", pass, flag, fd},
		{command, "--bootstrap", profile, "--input", "relative", flag, fd},
		{command, "--bootstrap", profile, "--input", pass, flag, "1"},
		{command, "--bootstrap", profile, "--input", pass, flag, fd, flag, fd},
		{command, "--bootstrap=" + profile, "--input=" + pass, flag, fd, "--input", pass},
		{command, "--bootstrap", profile, "--input", pass, flag, fd, "--output", pass},
		{"source-schedule-observe", "--bootstrap", profile, "--input", pass, flag, fd},
		{"source-loop", "--bootstrap", profile, flag, fd},
	} {
		if _, err := run(t.Context(), args); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected progress argument result for %s: %v", args[0], err)
		}
	}
	if _, _, err := unix.Recvfrom(pair[0], make([]byte, 256), unix.MSG_DONTWAIT); !errors.Is(err, unix.EAGAIN) {
		t.Fatal("expected an empty progress channel before capture")
	}
}
