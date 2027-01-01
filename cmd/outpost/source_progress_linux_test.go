package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
	"golang.org/x/sys/unix"
)

func TestSourceProgressSocketScope(t *testing.T) {
	help, err := run(context.Background(), []string{"help"})
	if err != nil || help.(map[string]any)["sourceProgress"] != "outpost-source-progress-1" {
		t.Fatal("source progress capability missing")
	}
	var p captureProgressSocket
	for _, value := range []string{"", "0", "2", "-1", "010", " 3", "1048577"} {
		if p.set(value) == nil {
			t.Fatal("accepted invalid observer argument")
		}
	}
	stream, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(stream[0])
	defer unix.Close(stream[1])
	if p.set(strconv.Itoa(stream[0])) == nil {
		t.Fatal("accepted stream socket")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	bound, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(bound[0])
	defer unix.Close(bound[1])
	// An explicit address on either endpoint removes it from scope.
	if err = unix.Bind(bound[0], &unix.SockaddrUnix{Name: ""}); err != nil {
		t.Fatal(err)
	}
	for _, fd := range bound {
		if p.set(strconv.Itoa(fd)) == nil {
			t.Fatal("accepted explicitly bound datagram endpoint")
		}
	}
	value := strconv.Itoa(pair[1])
	if p.set(value) != nil || p.set(value) == nil {
		t.Fatal("missing or duplicate progress observer")
	}
	for _, args := range [][]string{
		{"source-status", "--capture-progress-fd", value},
		{"source-next", "--capture-progress-fd", value},
		{"source-run", "--capture-progress-fd", value, "--input", "/private/relay"},
		{"source-run", "--capture-progress-fd", value, "--observe-direct-source-bodies"},
		{"source-run", "--capture-progress-fd", value, "--capture-progress-fd", value},
	} {
		if _, err := run(context.Background(), args); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected result for %q: %v", args[0], err)
		}
	}
}

func TestSourceProgressSocketDoesNotBlockTheWriter(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	var p captureProgressSocket
	if err = p.set(strconv.Itoa(pair[1])); err != nil {
		t.Fatal(err)
	}
	sample := capture.Progress{Phase: "CAPTURING", CompletedFiles: 3, TotalFiles: 4, ObservedUnix: 110}
	p.sample(sample)
	var raw [257]byte
	n, _, err := unix.Recvfrom(pair[0], raw[:], unix.MSG_DONTWAIT)
	if err != nil || n < 1 || n > 256 {
		t.Fatalf("progress size %d: %v", n, err)
	}
	var fields map[string]any
	if json.Unmarshal(raw[:n], &fields) != nil || len(fields) != 5 || fields["format"] != "outpost-source-progress-1" ||
		fields["phase"] != "CAPTURING" || fields["completedFiles"] != float64(3) ||
		fields["totalFiles"] != float64(4) || fields["observedUnix"] != float64(110) {
		t.Fatal("unexpected progress fields")
	}
	sample.CurrentFileBytes, sample.CurrentFileSize = 128<<30, 128<<30
	p.sample(sample)
	n, _, err = unix.Recvfrom(pair[0], raw[:], unix.MSG_DONTWAIT)
	if err != nil || n < 1 || n > 256 || json.Unmarshal(raw[:n], &fields) != nil || len(fields) != 7 ||
		fields["currentFileBytes"] != float64(128<<30) || fields["currentFileSize"] != float64(128<<30) {
		t.Fatalf("unexpected read sample of %d bytes: %v", n, err)
	}
	if err = unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 512; i++ {
		p.sample(sample)
	}
	if err = unix.Send(pair[1], []byte{0}, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("did not saturate receiver: %v", err)
	}
	if err = unix.Close(pair[0]); err != nil {
		t.Fatal(err)
	}
	p.sample(sample)
}
