package peer

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPeerCapacityResponsesKeepProtocolAndDenialDistinct(t *testing.T) {
	for _, test := range []struct {
		cause  error
		status int
	}{
		{ErrCapacity, http.StatusInsufficientStorage},
		{syscall.ENOSPC, http.StatusInsufficientStorage},
		{syscall.EDQUOT, http.StatusInsufficientStorage},
		{errors.Join(ErrDenied, syscall.ENOSPC), http.StatusForbidden},
		{ErrConflict, http.StatusConflict},
		{ErrProtocol, http.StatusBadRequest},
	} {
		w := httptest.NewRecorder()
		fail(w, &os.PathError{Op: "write", Path: "synthetic-private-path", Err: test.cause})
		if w.Code != test.status || w.Body.String() != http.StatusText(test.status)+"\n" {
			t.Fatal("wrong public peer error", w.Code, test.status)
		}
	}
}

// This opt-in test only uses an empty, private, fixed-size RAM filesystem
// supplied to the isolated test container. Never fill the replica volume.
func TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck(t *testing.T) {
	if os.Getenv("OUTPOST_PEER_ACK_TMPFS") != "1" {
		t.Skip("requires a dedicated empty 1 MiB test tmpfs")
	}
	const mount = "/outpost-ack-fixture"
	const size = 1 << 20
	info, e := os.Lstat(mount)
	must(t, e)
	if !info.IsDir() || info.Mode().Perm() != 0700 || os.Geteuid() == 0 || os.Getenv("OUTPOST_TEST_ROOT") == "" {
		t.Fatal("isolated non-root journal fixture required")
	}
	data, e := os.ReadFile("/proc/self/mountinfo")
	must(t, e)
	found := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[4] != mount {
			continue
		}
		flags := "," + fields[5] + ","
		if fields[3] != "/" || !strings.Contains(line, " - tmpfs ") ||
			!strings.Contains(flags, ",nodev,") || !strings.Contains(flags, ",nosuid,") ||
			!strings.Contains(flags, ",noexec,") || !strings.Contains(flags, ",rw,") {
			t.Fatal("expected a restricted private tmpfs")
		}
		found++
	}
	entries, e := os.ReadDir(mount)
	must(t, e)
	var fs unix.Statfs_t
	must(t, unix.Statfs(mount, &fs))
	if found != 1 || fs.Type != unix.TMPFS_MAGIC || fs.Bsize <= 0 ||
		fs.Blocks != uint64(size)/uint64(fs.Bsize) || fs.Blocks == 0 || fs.Blocks != fs.Bavail || len(entries) != 0 {
		t.Fatal("refusing any volume except the empty 1 MiB journal fixture")
	}
	dir := filepath.Join(mount, "journal")
	must(t, os.Mkdir(dir, 0700))
	hold, err := os.CreateTemp(mount, "reservation-")
	must(t, err)
	// Keep an unnamed private file only until the failed atomic save finishes.
	defer hold.Close()
	must(t, os.Remove(hold.Name()))
	var observed atomic.Bool
	checkPeerCompleteJournalNoSpace(t, dir, func(name string, n int) (func(bool) error, error) {
		var before, full unix.Statfs_t
		if name != "jobs.json" || n <= 0 || unix.Fstatfs(int(hold.Fd()), &before) != nil ||
			before.Fsid != fs.Fsid || before.Bsize != fs.Bsize || before.Blocks != fs.Blocks ||
			before.Bavail == 0 || before.Bavail > fs.Blocks {
			return nil, ErrProtocol
		}
		amount := int(before.Bavail) * int(before.Bsize)
		if written, e := hold.Write(bytes.Repeat([]byte{1}, amount)); e != nil || written != amount ||
			unix.Fstatfs(int(hold.Fd()), &full) != nil || full.Bavail != 0 {
			return nil, ErrProtocol
		}
		// Admission succeeds. The real write to the journal now fails in the kernel.
		return func(committed bool) error {
			if err := hold.Truncate(0); err != nil {
				return err
			}
			var restored unix.Statfs_t
			if committed || unix.Fstatfs(int(hold.Fd()), &restored) != nil || restored.Bavail != before.Bavail {
				return ErrProtocol
			}
			observed.Store(true)
			return nil
		}, nil
	})
	if !observed.Load() {
		t.Fatal("journal write failure and space recovery were not observed")
	}
}
