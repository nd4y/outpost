package main

import (
	"encoding/json"
	"os"
	"strconv"

	"github.com/nd4y/outpost/internal/capture"
	"golang.org/x/sys/unix"
)

// Each source-run or source-schedule-pass process gets one end of a new unnamed
// socket pair. Keeping samples off stdout/stderr preserves the CLI contract.
// A stalled or closed observer must never delay a durable state transition.
type captureProgressSocket int

func (p *captureProgressSocket) set(value string) error {
	fd, err := strconv.Atoi(value)
	if err != nil || fd < 3 || fd > 1<<20 || strconv.Itoa(fd) != value || *p != 0 {
		return errUsage
	}
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_DGRAM {
		return errUsage
	}
	for _, address := range []func(int) (unix.Sockaddr, error){unix.Getsockname, unix.Getpeername} {
		addr, err := address(fd)
		local, ok := addr.(*unix.SockaddrUnix)
		// x/sys represents an unnamed Linux endpoint as "@". It also
		// renders abstract addresses this way, so check the peer below.
		if err != nil || !ok || (local.Name != "" && local.Name != "@") {
			return errUsage
		}
	}
	// Linux provides peer credentials for datagrams created with
	// socketpair, not arbitrary independently connected datagram sockets.
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Pid <= 0 || int(peer.Uid) != os.Geteuid() ||
		(int(peer.Pid) != os.Getpid() && int(peer.Pid) != os.Getppid()) {
		return errUsage
	}
	*p = captureProgressSocket(fd)
	return nil
}

func (p captureProgressSocket) sample(s capture.Progress) {
	b, err := json.Marshal(struct {
		Format           string `json:"format"`
		Phase            string `json:"phase"`
		CompletedFiles   int    `json:"completedFiles"`
		TotalFiles       int    `json:"totalFiles"`
		ObservedUnix     int64  `json:"observedUnix"`
		CurrentFileBytes int64  `json:"currentFileBytes,omitempty"`
		CurrentFileSize  int64  `json:"currentFileSize,omitempty"`
	}{"outpost-source-progress-1", s.Phase, s.CompletedFiles, s.TotalFiles, s.ObservedUnix, s.CurrentFileBytes, s.CurrentFileSize})
	if err == nil && len(b) <= 256 {
		_ = unix.Send(int(p), b, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	}
}
