package sourceagent

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/nd4y/outpost/internal/teststore"
	"golang.org/x/sys/unix"
)

const operationalTag = "user.outpost-operational"
const operationalACL = "system.posix_acl_access"

// The oracle is independent of the captured descriptor and holds no file data.
type operationalAttrs struct {
	uid, gid uint32
	mtime    unix.Timespec
	tag, acl string
}

func stampOperationalAttrs(t *testing.T, path string, version int, kind string) operationalAttrs {
	t.Helper()
	if (version != 1 && version != 2) || (kind != "sqlite" && kind != "file") {
		t.Fatal("invalid operational metadata selection")
	}
	var st unix.Stat_t
	must(t, unix.Lstat(path, &st))
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		t.Fatal("expected a single regular export file")
	}
	slot := uint32(2*version - 1)
	if kind == "file" {
		slot++
	}
	// A named user keeps the Linux access ACL distinct from the mode bits.
	// Neither the named entry nor the mask grants any additional access.
	named := slot
	if named == st.Uid {
		named += 4
	}
	const none = ^uint32(0)
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{
		{1, 6, none}, {2, 0, named}, {4, 0, none}, {16, 0, none}, {32, 0, none},
	} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[1]))
		acl = binary.LittleEndian.AppendUint32(acl, entry[2])
	}
	a := operationalAttrs{
		uid: st.Uid, gid: st.Gid, mtime: unix.NsecToTimespec(1_700_000_000_123_456_700 + int64(slot)),
		tag: kind + "-" + strconv.Itoa(version), acl: string(acl),
	}
	must(t, unix.Lsetxattr(path, operationalACL, acl, 0))
	must(t, unix.Lsetxattr(path, operationalTag, []byte(a.tag), 0))
	must(t, unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{a.mtime, a.mtime}, unix.AT_SYMLINK_NOFOLLOW))
	file, err := os.Open(path)
	must(t, err)
	syncErr := file.Sync()
	must(t, file.Close())
	must(t, syncErr)
	a.verify(t, path)
	return a
}

func (a operationalAttrs) matches(path string) bool {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 ||
		st.Uid != a.uid || st.Gid != a.gid || st.Mtim != a.mtime {
		return false
	}
	same := func(key, want string) bool {
		buf := make([]byte, len(want))
		n, err := unix.Lgetxattr(path, key, buf)
		return err == nil && n == len(buf) && string(buf) == want
	}
	return same(operationalTag, a.tag) && same(operationalACL, a.acl)
}

func (a operationalAttrs) verify(t *testing.T, path string) {
	t.Helper()
	if !a.matches(path) {
		t.Fatal("operational file attributes differ from the source export")
	}
}

func TestOperationalMetadataRejectsDrift(t *testing.T) {
	dir := teststore.Root(t)
	path := filepath.Join(dir, "sample")
	must(t, os.WriteFile(path, nil, 0600))
	var stamps []operationalAttrs
	for _, kind := range []string{"sqlite", "file"} {
		for _, version := range []int{1, 2} {
			a := stampOperationalAttrs(t, path, version, kind)
			for _, prior := range stamps {
				if prior.tag == a.tag || prior.acl == a.acl || prior.mtime == a.mtime {
					t.Fatal("ambiguous operational role or version")
				}
			}
			stamps = append(stamps, a)
		}
	}
	a := stamps[3]
	reject := func(want operationalAttrs, field string) {
		t.Helper()
		if want.matches(path) {
			t.Fatalf("missed operational %s drift", field)
		}
	}
	// Exercise ownership mismatches without requiring chown privileges.
	other := a
	other.uid++
	reject(other, "uid")
	other = a
	other.gid++
	reject(other, "gid")

	must(t, unix.Lremovexattr(path, operationalTag))
	reject(a, "missing tag")
	must(t, unix.Lsetxattr(path, operationalTag, []byte(stamps[2].tag), 0))
	reject(a, "tag")
	must(t, unix.Lsetxattr(path, operationalTag, []byte(a.tag), 0))
	a.verify(t, path)
	must(t, unix.Lremovexattr(path, operationalACL))
	reject(a, "missing ACL")
	must(t, unix.Lsetxattr(path, operationalACL, []byte(stamps[2].acl), 0))
	reject(a, "access ACL with identical permissions")
	must(t, unix.Lsetxattr(path, operationalACL, []byte(a.acl), 0))
	a.verify(t, path)
	must(t, unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{a.mtime, stamps[2].mtime}, unix.AT_SYMLINK_NOFOLLOW))
	reject(a, "nanosecond timestamp")
	must(t, unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{a.mtime, a.mtime}, unix.AT_SYMLINK_NOFOLLOW))
	a.verify(t, path)
	must(t, os.Chmod(path, 0400))
	reject(a, "mode")
	must(t, os.Chmod(path, 0600))
	a.verify(t, path)
	link := filepath.Join(dir, "symlink")
	must(t, os.Symlink(path, link))
	if a.matches(link) {
		t.Fatal("followed a symbolic link to the export")
	}
	must(t, os.Link(path, filepath.Join(dir, "alias")))
	reject(a, "link count")
}
