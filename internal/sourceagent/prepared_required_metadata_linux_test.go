package sourceagent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

const preparedRequiredUserXattr = "user.outpost"

func TestPreparedSQLiteRequiredMetadataRestoresBothGenerations(t *testing.T) {
	runPreparedSQLiteRecovery(t, []string{operationalACL, preparedRequiredUserXattr}, stampRequiredSQLiteAttrs)
}

func stampRequiredSQLiteAttrs(t *testing.T, path string, version int) func(string) {
	t.Helper()
	const absentID = ^uint32(0)
	// Linux keeps an extended ACL with a mask even without a named user.
	// Vary GROUP_OBJ while the mask keeps effective group permissions zero.
	// The encoding uses only object entries, so no additional UID mapping
	// is needed inside the test user namespace.
	const (
		aclUserObj  = 0x01
		aclGroupObj = 0x04
		aclMask     = 0x10
		aclOther    = 0x20
	)
	wantACL := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][2]uint16{
		{aclUserObj, 6}, {aclGroupObj, uint16(version)}, {aclMask, 0}, {aclOther, 0},
	} {
		wantACL = binary.LittleEndian.AppendUint16(wantACL, entry[0])
		wantACL = binary.LittleEndian.AppendUint16(wantACL, entry[1])
		wantACL = binary.LittleEndian.AppendUint32(wantACL, absentID)
	}
	wantTag := []byte(fmt.Sprintf("prepared-sqlite-%d", version))
	wantTime := unix.NsecToTimespec(1_700_000_000_123_456_700 + int64(version))
	var original unix.Stat_t
	must(t, unix.Lstat(path, &original))
	must(t, unix.Lsetxattr(path, operationalACL, wantACL, 0))
	must(t, unix.Lsetxattr(path, preparedRequiredUserXattr, wantTag, 0))
	must(t, unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{wantTime, wantTime}, unix.AT_SYMLINK_NOFOLLOW))
	f, err := os.Open(path)
	must(t, err)
	syncErr := f.Sync()
	must(t, f.Close())
	must(t, syncErr)

	verify := func(path string) {
		t.Helper()
		var st unix.Stat_t
		must(t, unix.Lstat(path, &st))
		if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != original.Uid || st.Gid != original.Gid || st.Mtim != wantTime {
			t.Fatalf("SQLite version %d did not preserve type, mode, nlink, UID/GID or nanosecond mtime", version)
		}
		for _, xattr := range []struct {
			name string
			want []byte
		}{
			{operationalACL, wantACL},
			{preparedRequiredUserXattr, wantTag},
		} {
			value := make([]byte, len(xattr.want))
			n, err := unix.Lgetxattr(path, xattr.name, value)
			if err != nil || n != len(xattr.want) || !bytes.Equal(value, xattr.want) {
				t.Fatalf("SQLite version %d has a missing or different %s: %v", version, xattr.name, err)
			}
		}
	}
	// The kernel may canonicalize or drop an ACL. Verify the fixture itself
	// before signing rather than trusting that setxattr stored these bytes.
	verify(path)
	return verify
}
