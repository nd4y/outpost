//go:build linux

// Command guest-user runs exactly one unprivileged test from the disposable
// Btrfs lifecycle initramfs. PID 1 checks its verbose output for RUN and PASS.
package main

import (
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const (
	user     = 65534
	launcher = "/tools/guest-user"
	tests    = "/tools/sourceagent.test"
	cli      = "/tools/outpost"
	tmp      = "/mnt/data/user-tmp"
)

func owned(path string, mode, id uint32) bool {
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && st.Mode == mode && st.Uid == id && st.Gid == id
}

func inGuest() bool {
	if os.Getppid() != 1 || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	self, err := os.Executable()
	if err != nil || self != launcher || !owned("/tools", syscall.S_IFDIR|0755, 0) {
		return false
	}
	for _, path := range []string{launcher, tests, cli} {
		if !owned(path, syscall.S_IFREG|0755, 0) {
			return false
		}
	}
	raw, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return false
	}
	if !matchesBoot(string(raw)) {
		return false
	}
	serial, err := os.ReadFile("/sys/block/vda/serial")
	var fs syscall.Statfs_t
	return err == nil && strings.TrimSpace(string(serial)) == "outpost-data-1" &&
		syscall.Statfs("/mnt/data", &fs) == nil && uint32(fs.Type) == 0x9123683e // BTRFS_SUPER_MAGIC
}

func matchesBoot(raw string) bool {
	var markers []string
	for _, arg := range strings.Fields(raw) {
		if strings.HasPrefix(arg, "outpost_vm_") {
			markers = append(markers, arg)
		}
	}
	return strings.Join(markers, " ") == "outpost_vm_fixture=1 outpost_vm_mode=btrfs-lifecycle outpost_vm_stage=btrfs-lifecycle"
}

func fixtureCommand(stage string) (*exec.Cmd, string) {
	var test, root, prefix string
	switch stage {
	case "prepared":
		test = "TestPreparedBtrfsSnapshotRestoresIndependentVersions"
		root, prefix = "/mnt/data/prepared", "OUTPOST_BTRFS_TEST_"
	case "release":
		test = "TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease"
		root, prefix = "/mnt/data/release", "OUTPOST_BTRFS_RELEASE_"
	default:
		return nil, ""
	}
	origin := os.Getenv(prefix + "ORIGIN")
	id, err := hex.DecodeString(origin)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != origin || origin == strings.Repeat("0", 32) {
		return nil, ""
	}
	cmd := exec.Command(tests, "-test.run=^"+test+"$", "-test.v", "-test.count=1", "-test.timeout=2m")
	cmd.Dir = tmp
	cmd.Env = []string{
		"GOMAXPROCS=1", "GOMEMLIMIT=96MiB", "TMPDIR=" + tmp, "OUTPOST_TEST_ROOT=" + tmp,
		"OUTPOST_BTRFS_CLI=" + cli, prefix + "ROOT=" + root, prefix + "ORIGIN=" + origin,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: user, Gid: user, Groups: []uint32{},
	}}
	return cmd, root
}

func main() {
	if len(os.Args) != 2 || os.Args[0] != launcher || !inGuest() {
		os.Exit(1)
	}
	cmd, root := fixtureCommand(os.Args[1])
	if cmd == nil || !owned(root, syscall.S_IFDIR|0700, user) || !owned(tmp, syscall.S_IFDIR|0700, user) {
		os.Exit(1)
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if cmd.Run() != nil {
		os.Exit(1)
	}
}
