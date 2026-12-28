package worker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/volume"
	"golang.org/x/sys/unix"
)

// TestVMUnlockFixture only observes the filesystem view prepared by guest
// /init. The two negative phases exercise the same CLI against an absent mount.
func TestVMUnlockFixture(t *testing.T) {
	if os.Getenv("OUTPOST_VM_GUEST") != "1" {
		t.Skip("explicit isolated unlock guest required")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	must(t, err)
	words := strings.Fields(string(cmdline))
	if os.Getuid() != 0 || os.Geteuid() != 0 || !slices.Contains(words, "outpost_vm_fixture=1") ||
		!slices.Contains(words, "outpost_vm_mode=unlock") {
		t.Fatal("refusing to operate outside the marked unlock guest")
	}
	phase := os.Getenv("OUTPOST_VM_PHASE")
	switch phase {
	case "unlock-enroll", "unlock-locked", "unlock-unmounted", "unlock-status":
	default:
		t.Fatal("unknown unlock phase")
	}

	private, err := localfs.OpenRoot("/private")
	must(t, err)
	defer private.Close()
	data, err := localfs.OpenRoot("/mnt/data")
	must(t, err)
	defer data.Close()
	enroll := phase == "unlock-enroll"
	identity, err := volume.InspectRoot(t.Context(), private)
	must(t, err)
	if identity.Filesystem != unix.EXT4_SUPER_MAGIC || identity.ReadOnly == enroll {
		t.Fatal("expected a dedicated ext4 identity volume writable only at enrollment")
	}
	vmUnlockCheckPrivateDir(t, private)
	parent, err := localfs.OpenDirectory("/mnt")
	must(t, err)
	defer parent.Close()
	parentMount, err := localfs.MountID(parent)
	must(t, err)
	dataDir, err := data.Open(".")
	must(t, err)
	defer dataDir.Close()
	dataMount, err := localfs.MountID(dataDir)
	must(t, err)
	mounted := enroll || phase == "unlock-status"
	if (dataMount != parentMount) != mounted || identity.MountID == dataMount || identity.MountID == parentMount {
		t.Fatal("unexpected data or identity mount for unlock phase")
	}
	if mounted {
		observed, err := volume.InspectRoot(t.Context(), data)
		must(t, err)
		if observed.ReadOnly || observed.FSID == identity.FSID {
			t.Fatal("expected a separate writable guest data filesystem")
		}
	}

	files := []string{"bootstrap.json", "node.crt", "node.key", "ca.crt"}
	if enroll {
		vmUnlockEnroll(t, data, private, files)
	} else {
		for _, name := range files {
			vmUnlockRead(t, private, name)
		}
	}
	bootstrap, err := LoadBootstrap("/private/bootstrap.json")
	must(t, err)
	if bootstrap.Volume.Root != "/mnt/data/volume" || bootstrap.Directory != "/mnt/data/volume/worker" ||
		bootstrap.CertificateFile != "/private/node.crt" || bootstrap.PrivateKeyFile != "/private/node.key" || bootstrap.CAFile != "/private/ca.crt" {
		t.Fatal("unexpected bootstrap paths")
	}
	switch phase {
	case "unlock-enroll":
		vmFixtureVolume(t, "volume-initialize")
	case "unlock-locked", "unlock-unmounted":
		before := vmUnlockEmptyVolume(t, data)
		vmFixtureVolume(t, "volume-refuse")
		after := vmUnlockEmptyVolume(t, data)
		if (before == nil) != (after == nil) || before != nil && !os.SameFile(before, after) {
			t.Fatal("refused initialization changed the fallback directory")
		}
	case "unlock-status":
		vmFixtureVolume(t, "volume-status")
	}
	fmt.Printf("OUTPOST_GUEST_WORKER phase=%s\n", phase)
}

func vmUnlockCheckPrivateDir(t *testing.T, root *os.Root) {
	t.Helper()
	info, err := root.Stat(".")
	must(t, err)
	if info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("expected a private root-owned directory")
	}
}

func vmUnlockRead(t *testing.T, root *os.Root, name string) []byte {
	t.Helper()
	info, err := localfs.Stat(root, name)
	must(t, err)
	st := info.Sys().(*syscall.Stat_t)
	if info.Mode() != 0600 || st.Uid != 0 || st.Nlink != 1 {
		t.Fatal("unexpected identity file type, owner, mode or link count")
	}
	raw, err := ReadPrivateAt(root, name, 65536)
	must(t, err)
	return raw
}

func vmUnlockEnroll(t *testing.T, data, private *os.Root, files []string) {
	t.Helper()
	dir, err := private.Open(".")
	must(t, err)
	defer dir.Close()
	entries, err := dir.ReadDir(2)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "lost+found" || !entry.IsDir() {
			t.Fatal("identity volume is not fresh")
		}
	}
	vmFixtureBootIdentity(t)
	source, err := localfs.OpenAt(data, "boot-private", false)
	must(t, err)
	defer source.Close()
	vmUnlockCheckPrivateDir(t, source)
	for _, name := range files {
		raw := vmUnlockRead(t, source, name)
		out, err := localfs.OpenFile(private, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		must(t, err)
		_, err = out.Write(raw)
		must(t, errors.Join(err, out.Sync(), out.Close()))
		if !bytes.Equal(raw, vmUnlockRead(t, private, name)) {
			t.Fatal("guest identity readback mismatch")
		}
	}
	must(t, dir.Sync())
}

func vmUnlockEmptyVolume(t *testing.T, data *os.Root) os.FileInfo {
	t.Helper()
	dir, err := localfs.OpenFile(data, "volume", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	must(t, err)
	defer dir.Close()
	entries, err := dir.ReadDir(1)
	if len(entries) != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("unexpected fallback state in the unmounted volume directory")
	}
	info, err := dir.Stat()
	must(t, err)
	return info
}
