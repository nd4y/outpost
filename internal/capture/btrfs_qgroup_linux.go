package capture

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"unsafe"

	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

// ErrQuotaUnavailable means the producer cannot establish a stable hard limit
// and comparable usage counters. It says nothing about backup integrity.
var ErrQuotaUnavailable = errors.New("Btrfs quota accounting unavailable")

// Linux btrfs.h and btrfs_tree.h UAPI on amd64 and arm64.
const (
	nativeQuotaTreeSearch = 0xd0009411 // BTRFS_IOC_TREE_SEARCH v1
	nativeQuotaStatusKey  = 240
	nativeQuotaInfoKey    = 242
	nativeQuotaLimitKey   = 244
	nativeQuotaArgsSize   = 4096
	nativeQuotaKeySize    = 104
	nativeQuotaHeaderSize = 32
)

type nativeQuotaUsage struct {
	referenced, exclusive uint64
}

type nativeQuotaItem struct {
	generation        uint64
	usage             nativeQuotaUsage
	limit, limitFlags uint64
}

func nativeQuotaStatus(f *os.File) (uint64, error) {
	item, err := readNativeQuota(f, nativeQuotaStatusKey, 0)
	return item.generation, err
}

func nativeQuotaFor(f *os.File, subvol uint64) (nativeQuotaUsage, error) {
	item, err := readNativeQuota(f, nativeQuotaInfoKey, subvol)
	return item.usage, err
}

func nativeQuotaLimit(f *os.File, subvol uint64) (nativeQuotaItem, error) {
	return readNativeQuota(f, nativeQuotaLimitKey, subvol)
}

func readNativeQuota(f *os.File, kind uint32, offset uint64) (nativeQuotaItem, error) {
	args, err := nativeQuotaRequest(kind, offset)
	if err != nil || f == nil {
		return nativeQuotaItem{}, ErrInvalid
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), nativeQuotaTreeSearch, uintptr(unsafe.Pointer(&args[0])))
	runtime.KeepAlive(f)
	return nativeQuotaResult(args[:], kind, offset, errno)
}

func nativeQuotaResult(args []byte, kind uint32, offset uint64, errno unix.Errno) (nativeQuotaItem, error) {
	switch errno {
	case 0:
		item, err := nativeQuotaResponse(args, kind, offset)
		if err != nil {
			return nativeQuotaItem{}, errors.Join(ErrQuotaUnavailable, err)
		}
		return item, nil
	case unix.EACCES, unix.EPERM:
		return nativeQuotaItem{}, errors.Join(storage.ErrDenied, errno)
	case unix.ENOENT, unix.ENOTTY, unix.EOPNOTSUPP, unix.EINVAL:
		return nativeQuotaItem{}, errors.Join(ErrQuotaUnavailable, errno)
	default:
		return nativeQuotaItem{}, errno
	}
}

func validNativeQuotaKey(kind uint32, offset uint64) bool {
	switch kind {
	case nativeQuotaStatusKey:
		return offset == 0
	case nativeQuotaInfoKey, nativeQuotaLimitKey:
		// Only level-zero qgroups for dedicated subvolumes.
		return offset >= 256 && offset < 1<<48
	default:
		return false
	}
}

func nativeQuotaRequest(kind uint32, offset uint64) ([nativeQuotaArgsSize]byte, error) {
	var args [nativeQuotaArgsSize]byte
	if !validNativeQuotaKey(kind, offset) {
		return args, ErrInvalid
	}
	// Search exactly (objectid=0, type=kind, offset) in BTRFS_QUOTA_TREE_OBJECTID.
	order := binary.NativeEndian
	order.PutUint64(args[0:8], 8)
	order.PutUint64(args[24:32], offset)
	order.PutUint64(args[32:40], offset)
	order.PutUint64(args[48:56], ^uint64(0)) // max_transid
	order.PutUint32(args[56:60], kind)
	order.PutUint32(args[60:64], kind)
	order.PutUint32(args[64:68], 1) // nr_items
	return args, nil
}

func nativeQuotaResponse(args []byte, kind uint32, offset uint64) (nativeQuotaItem, error) {
	var empty nativeQuotaItem
	order := binary.NativeEndian
	if !validNativeQuotaKey(kind, offset) || len(args) < nativeQuotaKeySize+nativeQuotaHeaderSize ||
		len(args) > nativeQuotaArgsSize || order.Uint64(args[:8]) != 8 || order.Uint32(args[64:68]) != 1 {
		return empty, ErrInvalid
	}
	header := args[nativeQuotaKeySize : nativeQuotaKeySize+nativeQuotaHeaderSize]
	if order.Uint64(header[:8]) == 0 || order.Uint64(header[8:16]) != 0 ||
		order.Uint64(header[16:24]) != offset || order.Uint32(header[24:28]) != kind {
		return empty, ErrInvalid
	}
	size := order.Uint32(header[28:32])
	data := args[nativeQuotaKeySize+nativeQuotaHeaderSize:]
	// Older kernels omit the final enable_gen field in the status item.
	if (size != 40 && !(kind == nativeQuotaStatusKey && size == 32)) || uint32(len(data)) < size {
		return empty, ErrInvalid
	}
	// Only the ioctl envelope is native-endian. The items are on-disk bytes.
	word := binary.LittleEndian.Uint64
	switch kind {
	case nativeQuotaStatusKey:
		const on = 1
		generation := word(data[8:16])
		if word(data[:8]) != 1 || generation == 0 || word(data[16:24]) != on {
			return empty, ErrInvalid
		}
		return nativeQuotaItem{generation: generation}, nil
	case nativeQuotaInfoKey:
		usage := nativeQuotaUsage{referenced: word(data[8:16]), exclusive: word(data[24:32])}
		if word(data[:8]) == 0 || usage.referenced == 0 || usage.exclusive > usage.referenced ||
			// Do not compare a limit and usage reported on different accounting bases.
			word(data[16:24]) != usage.referenced || word(data[32:40]) != usage.exclusive {
			return empty, ErrInvalid
		}
		return nativeQuotaItem{usage: usage}, nil
	case nativeQuotaLimitKey:
		const maxReferenced, referencedCompressed = 1, 1 << 4
		flags, limit := word(data[:8]), word(data[8:16])
		if (flags != maxReferenced && flags != maxReferenced|referencedCompressed) || limit == 0 {
			return empty, ErrInvalid
		}
		return nativeQuotaItem{limit: limit, limitFlags: flags}, nil
	default:
		return empty, ErrInvalid
	}
}
