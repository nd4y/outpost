package volume

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

func TestFencedVolumeRejectsTmpfsBeforeEnrollment(t *testing.T) {
	base := os.Getenv("OUTPOST_TEST_ROOT")
	required := os.Getenv("OUTPOST_FENCED_VOLUME_FIXTURE") != ""
	if base == "" {
		if required {
			t.Fatal("isolated volume check requires OUTPOST_TEST_ROOT on tmpfs")
		}
		base = "/dev/shm"
	}
	parent, err := localfs.OpenDirectory(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { parent.Close() })
	fd := int(parent.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.TMPFS_MAGIC {
		if !required && os.Getenv("OUTPOST_TEST_ROOT") != "" {
			t.Skip("requires tmpfs inside the explicitly admitted test root")
		}
		t.Fatal("expected a tmpfs test root")
	}
	if fs.Flags&unix.ST_RDONLY != 0 {
		t.Fatal("expected a writable tmpfs")
	}

	// Only create and remove our own empty directory on the checked mount.
	name := "outpost-volume-" + rand.Text()
	if err := unix.Mkdirat(fd, name, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unlinkat(fd, name, unix.AT_REMOVEDIR); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(base, name)
	dir, err := localfs.OpenDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var before unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &before); err != nil {
		t.Fatal(err)
	}
	mount, err := localfs.MountID(dir)
	if err != nil {
		t.Fatal(err)
	}
	if parentMount, err := localfs.MountID(parent); err != nil || parentMount != mount {
		t.Fatal("fixture directory is outside the checked tmpfs mount", err)
	}
	// Supply the actual identity independently. Passing Probe's zero value
	// would let an observation mismatch mask an erroneous tmpfs admission.
	expected := Observation{Filesystem: fs.Type, FSID: fs.Fsid.Val, RootInode: before.Ino, MountID: mount}
	unchanged := func() {
		t.Helper()
		var after unix.Stat_t
		if err := unix.Fstatat(fd, name, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			t.Fatal(err)
		}
		if after.Dev != before.Dev || after.Ino != before.Ino || after.Mode != before.Mode ||
			after.Mtim != before.Mtim || after.Ctim != before.Ctim {
			t.Fatal("tmpfs directory changed")
		}
		if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
			t.Fatal("expected an empty tmpfs directory", err)
		}
	}
	unchanged()
	if got, err := Probe(t.Context(), path); !errors.Is(err, ErrUnavailable) || got != (Observation{}) {
		t.Fatal("tmpfs probe did not refuse the volume", err)
	}
	unchanged()
	if got, err := Enroll(t.Context(), path, expected, storage.Hash([]byte("worker")), 1); !errors.Is(err, ErrUnavailable) || got != (Binding{}) {
		t.Fatal("tmpfs enrollment did not refuse the volume", err)
	}
	unchanged()
}
