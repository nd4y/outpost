//go:build linux

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestGuestUserBootSelection(t *testing.T) {
	const markers = "outpost_vm_fixture=1 outpost_vm_mode=btrfs-lifecycle outpost_vm_stage=btrfs-lifecycle"
	if !matchesBoot("console=ttyS0 quiet " + markers + " panic=-1") {
		t.Fatal("missing lifecycle marker set")
	}
	for _, raw := range []string{"", strings.TrimPrefix(markers, "outpost_vm_fixture=1 "),
		markers + " outpost_vm_fixture=1", markers + " outpost_vm_other=x", strings.Replace(markers, "lifecycle", "other", 1),
		strings.ReplaceAll(markers, "btrfs-lifecycle", "btrfs")} {
		if matchesBoot(raw) {
			t.Fatal("wrong guest mode was accepted")
		}
	}
}

func TestGuestUserSourceCommands(t *testing.T) {
	const origin = "aa313e38bfe890698e3123b4cadf00eb"
	t.Setenv("OUTPOST_GUEST_UNUSED", "value")
	if c, root := fixtureCommand("other"); c != nil || root != "" {
		t.Fatal("unexpected guest command")
	}
	for _, v := range []struct{ stage, key, test string }{
		{"prepared", "OUTPOST_BTRFS_TEST_", "TestPreparedBtrfsSnapshotRestoresIndependentVersions"},
		{"release", "OUTPOST_BTRFS_RELEASE_", "TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease"},
	} {
		t.Run(v.stage, func(t *testing.T) {
			for _, bad := range []string{"", strings.Repeat("0", 32), strings.ToUpper(origin), origin + "ff", origin[:30], "g" + origin[1:]} {
				t.Setenv(v.key+"ORIGIN", bad)
				if cmd, _ := fixtureCommand(v.stage); cmd != nil {
					t.Fatal("unexpected subvolume origin")
				}
			}
			t.Setenv(v.key+"ORIGIN", origin)
			cmd, root := fixtureCommand(v.stage)
			if cmd == nil || root != "/mnt/data/"+v.stage || cmd.Path != "/tools/sourceagent.test" || cmd.Dir != "/mnt/data/user-tmp" || cmd.SysProcAttr == nil {
				t.Fatal("unexpected program, path or process attributes")
			}
			wantArgs := []string{cmd.Path, "-test.run=^" + v.test + "$", "-test.v", "-test.count=1", "-test.timeout=2m"}
			wantEnv := []string{"GOMAXPROCS=1", "GOMEMLIMIT=96MiB", "TMPDIR=" + cmd.Dir, "OUTPOST_TEST_ROOT=" + cmd.Dir, "OUTPOST_BTRFS_CLI=/tools/outpost", v.key + "ROOT=" + root, v.key + "ORIGIN=" + origin}
			cred := cmd.SysProcAttr.Credential
			if !slices.Equal(cmd.Args, wantArgs) || !slices.Equal(cmd.Env, wantEnv) || cred == nil || cred.Uid != 65534 || cred.Gid != 65534 || cred.NoSetGroups || len(cred.Groups) != 0 {
				t.Fatal("guest test, environment or unprivileged user changed")
			}
		})
	}
}
