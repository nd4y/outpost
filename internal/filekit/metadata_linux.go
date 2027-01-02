package filekit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func validateMetadata(m Metadata) error {
	if m.Mode & ^uint32(07777) != 0 || m.UID == ^uint32(0) || m.GID == ^uint32(0) || len(m.Xattrs) > 256 {
		return ErrInvalid
	}
	total := 0
	for name, value := range m.Xattrs {
		if name == "" || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || len(value) > 65536 {
			return ErrInvalid
		}
		total += len(name) + len(value)
	}
	if total > 1<<20 {
		return ErrInvalid
	}
	return nil
}
func fdPath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }
func readXattrs(f *os.File) (map[string][]byte, error) {
	defer runtime.KeepAlive(f)
	fd := int(f.Fd())
	return readAttributeSet(func(b []byte) (int, error) { return unix.Flistxattr(fd, b) }, func(name string, b []byte) (int, error) { return unix.Fgetxattr(fd, name, b) })
}
func readAttributeSet(list func([]byte) (int, error), get func(string, []byte) (int, error)) (map[string][]byte, error) {
	n, err := list(nil)
	if err != nil {
		return nil, err
	}
	if n > 65536 {
		return nil, ErrInvalid
	}
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	n, err = list(b)
	if err != nil {
		return nil, err
	}
	// The sizing call can include names filtered out of the caller's view.
	// Only the successful data call determines the visible attribute list.
	if n == 0 {
		return nil, nil
	}
	if n < 0 || n > len(b) || b[n-1] != 0 {
		return nil, ErrInvalid
	}
	names := strings.Split(string(b[:n-1]), "\x00")
	if len(names) > 256 {
		return nil, ErrInvalid
	}
	attrs := make(map[string][]byte, len(names))
	total := 0
	for _, name := range names {
		if name == "" || len(name) > 255 || !utf8.ValidString(name) {
			return nil, ErrInvalid
		}
		size, err := get(name, nil)
		if err != nil {
			return nil, err
		}
		if size > 65536 {
			return nil, ErrInvalid
		}
		value := make([]byte, size)
		got, err := get(name, value)
		if err != nil {
			return nil, err
		}
		if got != size {
			return nil, ErrInvalid
		}
		total += len(name) + size
		if total > 1<<20 {
			return nil, ErrInvalid
		}
		attrs[name] = value
	}
	return attrs, nil
}
func captureMetadata(f *os.File) (Metadata, error) {
	var m Metadata
	st, err := f.Stat()
	if err != nil {
		return m, err
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		return m, ErrInvalid
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return m, ErrInvalid
	}
	m = Metadata{Mode: s.Mode & 07777, UID: s.Uid, GID: s.Gid, MtimeNS: st.ModTime().UnixNano()}
	m.Xattrs, err = readXattrs(f)
	if err != nil {
		return m, err
	}
	return m, validateMetadata(m)
}

// FileMetadataDigest measures the same metadata that capture preserves. It
// includes all visible attributes, even those not required by enrollment.
// The caller checks file identity through the complete scan and capture.
func FileMetadataDigest(f *os.File, required []string) (string, error) {
	before, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || st.Nlink != 1 {
		return "", ErrInvalid
	}
	m, err := captureMetadata(f)
	if err != nil {
		return "", err
	}
	for _, name := range required {
		if _, ok := m.Xattrs[name]; !ok {
			return "", ErrInvalid
		}
	}
	after, err := f.Stat()
	if err != nil || !sameInodeSnapshot(before, after) {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func sameInodeSnapshot(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, yes := b.Sys().(*syscall.Stat_t)
	return ok && yes && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}
func sameMetadata(a, b Metadata) bool {
	return a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.MtimeNS == b.MtimeNS && maps.EqualFunc(a.Xattrs, b.Xattrs, bytes.Equal)
}
func applyMetadata(f *os.File, m Metadata) error {
	if err := validateMetadata(m); err != nil {
		return err
	}
	old, err := captureMetadata(f)
	if err != nil {
		return err
	}
	if old.UID != m.UID || old.GID != m.GID {
		if err = syscall.Fchown(int(f.Fd()), int(m.UID), int(m.GID)); err != nil {
			return err
		}
	}
	if err = syscall.Fchmod(int(f.Fd()), m.Mode); err != nil {
		return err
	}
	for name := range old.Xattrs {
		if _, ok := m.Xattrs[name]; !ok {
			if err = unix.Fremovexattr(int(f.Fd()), name); err != nil {
				return err
			}
		}
	}
	for name, value := range m.Xattrs {
		if err = unix.Fsetxattr(int(f.Fd()), name, value, 0); err != nil {
			return err
		}
	}
	// A standalone reader may have only the kit and recovery key in its
	// filesystem root. Preserve nanoseconds without resolving /proc/self/fd.
	stamp := unix.NsecToTimespec(m.MtimeNS)
	err = unix.UtimesNanoAt(int(f.Fd()), "", []unix.Timespec{stamp, stamp}, unix.AT_EMPTY_PATH)
	if err == unix.EINVAL || err == unix.ENOENT || err == unix.ENOSYS {
		// Keep the existing path on kernels without AT_EMPTY_PATH for utimensat.
		t := time.Unix(0, m.MtimeNS)
		err = os.Chtimes(fdPath(f), t, t)
	}
	if err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	actual, err := captureMetadata(f)
	if err != nil {
		return err
	}
	if !sameMetadata(actual, m) {
		return fmt.Errorf("restored attributes differ: %w", ErrInvalid)
	}
	return nil
}
