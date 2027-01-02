package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

func TestCLIRestoreControlSocketScope(t *testing.T) {
	_, fd := restoreProgressPair(t)
	_, second := restoreProgressPair(t)
	id := storage.Hash([]byte("selected version"))
	for _, args := range [][]string{
		{"list-peer"}, {"list-external"}, {"restore-replica"}, {"release-peer-restore"}, {"restore-kit"},
		{"restore-peer"}, {"restore-external"}, {"restore-external", "--input", "selection"},
		{"restore-external", "--input", "selection", "--version", id},
		{"restore-external", "--version", id, "--restore-control-fd", second},
		{"restore-external", "--version", id, "--restore-progress-fd", second},
		{"restore-peer", "--version", id, "--restore-progress-fd", second},
	} {
		if _, err := run(t.Context(), append(args, "--restore-control-fd", fd)); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected control admission for %s: %v", args[0], err)
		}
	}
	for _, bad := range []string{"", "0", "2", "0" + fd, fd + " ", "1048577"} {
		if _, err := run(t.Context(), []string{"restore-external", "--version", id, "--restore-control-fd", bad}); !errors.Is(err, errUsage) {
			t.Fatal("invalid control socket accepted")
		}
	}
	help, err := run(t.Context(), []string{"help"})
	containerMust(t, err)
	var documented int
	for _, line := range help.(map[string]any)["commands"].([]string) {
		if strings.Contains(line, "--restore-control-fd") {
			if !(strings.HasPrefix(line, "restore-peer ") || strings.HasPrefix(line, "restore-external ")) ||
				!strings.Contains(line, "[--restore-progress-fd FD | --restore-control-fd FD]") {
				t.Fatal("wrong control scope in CLI help")
			}
			documented++
		}
	}
	if documented != 2 {
		t.Fatal("missing selected restore controls")
	}
}

func sendRestoreCommand(t *testing.T, fd int, commands ...string) {
	t.Helper()
	for _, command := range commands {
		containerMust(t, unix.Send(fd, []byte(command), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL))
	}
}

func checkControlSample(t *testing.T, fd, checked, total, sequence int, paused bool) {
	t.Helper()
	var raw [256]byte
	n, _, err := unix.Recvfrom(fd, raw[:], unix.MSG_DONTWAIT)
	containerMust(t, err)
	want := fmt.Sprintf(`{"format":"outpost-restore-progress-1","checked":%d,"total":%d,"control":%d,"paused":%t}`, checked, total, sequence, paused)
	if string(raw[:n]) != want {
		t.Fatal("incorrect restore control acknowledgement")
	}
}

func TestCLIRestoreControlPauseResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fd, value := restoreProgressPair(t)
		var o restoreObservation
		containerMust(t, o.control.set(value))
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		observe := o.observer(ctx)
		containerMust(t, observe(0, 3))
		checkControlSample(t, fd, 0, 3, 0, false)
		for block := 1; block <= 2; block++ {
			sequence := 2*block - 1
			sendRestoreCommand(t, fd, "pause "+strconv.Itoa(sequence))
			done := make(chan error, 1)
			go func() { done <- observe(block, 3) }()
			synctest.Wait()
			checkControlSample(t, fd, block, 3, sequence, true)

			// A repeated pause, a delayed earlier resume or a future number
			// cannot advance this block. A heartbeat repeats the same state.
			sendRestoreCommand(t, fd, "pause 1", "resume 02", "resume 6")
			if block == 2 {
				sendRestoreCommand(t, fd, "resume 2")
			}
			time.Sleep(260 * time.Millisecond) // virtual clock
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("read resumed without its matching command")
			default:
			}
			checkControlSample(t, fd, block, 3, sequence, true)
			sendRestoreCommand(t, fd, "resume "+strconv.Itoa(sequence+1))
			containerMust(t, <-done)
			checkControlSample(t, fd, block, 3, sequence+1, false)
		}
		sendRestoreCommand(t, fd, "pause 5")
		containerMust(t, observe(3, 3))
		checkControlSample(t, fd, 3, 3, 4, false)
		var buf [32]byte
		n, _, err := unix.Recvfrom(int(o.control), buf[:], unix.MSG_DONTWAIT)
		containerMust(t, err)
		if string(buf[:n]) != "pause 5" {
			t.Fatal("command consumed after last block")
		}
	})
}

func TestCLIRestoreControlDeadlinesAndDisconnect(t *testing.T) {
	for _, reason := range []string{"live", "credential", "interrupt", "disconnect"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
				containerMust(t, err)
				defer unix.Close(pair[1])
				defer func() {
					if pair[0] >= 0 {
						unix.Close(pair[0])
					}
				}()
				var o restoreObservation
				containerMust(t, o.control.set(strconv.Itoa(pair[1])))
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				observe := o.observer(ctx)
				want, elapsed := context.DeadlineExceeded, time.Second
				if reason == "credential" {
					want, elapsed = storage.ErrCredentialsExpired, 125*time.Millisecond
					var end context.CancelFunc
					observe, end = o.externalObserver(ctx, start.Add(elapsed))
					defer end()
				}
				// Even a pre-queued pause must report the initial state first.
				sendRestoreCommand(t, pair[0], "pause 1")
				done := make(chan error, 1)
				go func() { done <- observe(0, 2) }()
				synctest.Wait()
				checkControlSample(t, pair[0], 0, 2, 0, false)
				checkControlSample(t, pair[0], 0, 2, 1, true)
				switch reason {
				case "interrupt":
					cancel()
					want, elapsed = context.Canceled, 0
				case "disconnect":
					containerMust(t, unix.Close(pair[0]))
					pair[0] = -1
					want, elapsed = context.Canceled, 250*time.Millisecond
				}
				if err := <-done; !errors.Is(err, want) || time.Since(start) != elapsed {
					t.Fatalf("incorrect pause termination: %v after %v", err, time.Since(start))
				}
			})
		})
	}
}

func TestCLIRestoreControlBoundedInput(t *testing.T) {
	fd, value := restoreProgressPair(t)
	var o restoreObservation
	containerMust(t, o.control.set(value))
	p := restoreControl{fd: int(o.control)}
	sendRestoreCommand(t, fd, "resume 1", "pause 0", "pause 01", "pause +1", "pause  1",
		"pause 1\n", "pause 1\x00", "pause 2", "pause 3", "pause 1"+strings.Repeat("x", 256))
	if p.advance() || p.sequence != 0 {
		t.Fatal("accepted a malformed or out-of-order command")
	}
	for range 16 {
		sendRestoreCommand(t, fd, "invalid")
	}
	sendRestoreCommand(t, fd, "pause 1")
	if p.advance() || !p.advance() || p.sequence != 1 {
		t.Fatal("failed to bound invalid input or discarded the next command")
	}
	p.sequence = 1<<31 - 4
	sendRestoreCommand(t, fd, "pause 2147483645", "resume 2147483646", "pause 2147483647")
	if !p.advance() || !p.advance() || p.advance() || p.sequence != 1<<31-2 || p.paused() {
		t.Fatal("control sequence overflow")
	}
	// A non-reading controller cannot block an active restore.
	containerMust(t, unix.SetsockoptInt(int(o.control), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096))
	observe := o.observer(t.Context())
	for i := 0; i <= 512; i++ {
		containerMust(t, observe(i, 512))
	}
	if err := unix.Send(int(o.control), []byte{0}, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); !errors.Is(err, unix.EAGAIN) {
		t.Fatal("control queue did not saturate", err)
	}
}
