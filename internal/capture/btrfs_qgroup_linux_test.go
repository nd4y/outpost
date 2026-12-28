package capture

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

func TestNativeQuotaTreeRequest(t *testing.T) {
	order := binary.NativeEndian
	for kind, offset := range map[uint32]uint64{240: 0, 242: 256, 244: 1<<48 - 1} {
		got, err := nativeQuotaRequest(kind, offset)
		var want [4096]byte
		order.PutUint64(want[:8], 8)
		order.PutUint64(want[24:32], offset)
		order.PutUint64(want[32:40], offset)
		order.PutUint64(want[48:56], ^uint64(0))
		order.PutUint32(want[56:60], kind)
		order.PutUint32(want[60:64], kind)
		order.PutUint32(want[64:68], 1)
		if err != nil || got != want {
			t.Fatal("expected a single exact quota key with zero reserved bytes", kind, err)
		}
	}
	for _, key := range [][2]uint64{{240, 256}, {241, 0}, {242, 0}, {242, 5}, {244, 255}, {242, 1 << 48}, {244, 1<<48 + 256}} {
		if _, err := nativeQuotaRequest(uint32(key[0]), key[1]); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted an invalid quota key", key, err)
		}
	}
}

func TestNativeQuotaTreeResponse(t *testing.T) {
	const subvol = 1<<36 + 257
	order := binary.NativeEndian
	reply := func(kind uint32, offset uint64, fields ...uint64) []byte {
		raw := make([]byte, 136+8*len(fields))
		order.PutUint64(raw[:8], 8)
		order.PutUint32(raw[64:68], 1)
		order.PutUint64(raw[104:112], 99)
		order.PutUint64(raw[120:128], offset)
		order.PutUint32(raw[128:132], kind)
		order.PutUint32(raw[132:136], uint32(8*len(fields)))
		for i, value := range fields {
			binary.LittleEndian.PutUint64(raw[136+8*i:], value)
		}
		return raw
	}
	reject := func(label string, raw []byte, kind uint32, offset uint64) {
		t.Helper()
		got, err := nativeQuotaResponse(raw, kind, offset)
		if !errors.Is(err, ErrInvalid) || got != (nativeQuotaItem{}) {
			t.Fatal("accepted invalid quota response", label, got, err)
		}
	}
	for _, fields := range [][]uint64{{1, 81, 1, 0}, {1, 81, 1, 0, 0}} {
		got, err := nativeQuotaResponse(reply(240, 0, fields...), 240, 0)
		if err != nil || got.generation != 81 {
			t.Fatal("full-mode quota status", got, err)
		}
	}
	for _, flags := range []uint64{0, 3, 5, 9, 1 | 1<<40} {
		reject("inactive, rescanning, inconsistent or unsupported quotas", reply(240, 0, 1, 81, flags, 0, 0), 240, 0)
	}
	reject("version", reply(240, 0, 2, 81, 1, 0), 240, 0)
	reject("generation", reply(240, 0, 1, 0, 1, 0), 240, 0)
	for _, exclusive := range []uint64{0, 4096} {
		raw := reply(242, subvol, 77, 1<<35, 1<<35, exclusive, exclusive)
		got, err := nativeQuotaResponse(raw, 242, subvol)
		if err != nil || got.usage != (nativeQuotaUsage{referenced: 1 << 35, exclusive: exclusive}) {
			t.Fatal("unexpected qgroup usage", got, err)
		}
	}
	reject("inactive", reply(242, subvol, 0, 8, 8, 4, 4), 242, subvol)
	reject("empty", reply(242, subvol, 77, 0, 0, 0, 0), 242, subvol)
	reject("exclusive", reply(242, subvol, 77, 8, 8, 9, 4), 242, subvol)
	reject("different reference basis", reply(242, subvol, 77, 8, 6, 4, 4), 242, subvol)
	reject("different exclusive basis", reply(242, subvol, 77, 8, 8, 4, 3), 242, subvol)
	reject("compressed", reply(242, subvol, 77, 8, 4, 5, 5), 242, subvol)
	for _, flags := range []uint64{1, 17} {
		got, err := nativeQuotaResponse(reply(244, subvol, flags, 1<<42, 0, 0, 0), 244, subvol)
		if err != nil || got.limit != 1<<42 || got.limitFlags != flags {
			t.Fatal("unexpected referenced limit", got, err)
		}
	}
	for _, flags := range []uint64{0, 2, 16, 1 | 1<<40} {
		reject("unsupported limit", reply(244, subvol, flags, 4096, 0, 0, 0), 244, subvol)
	}
	reject("zero limit", reply(244, subvol, 1, 0, 0, 0, 0), 244, subvol)

	valid := reply(242, subvol, 77, 8, 8, 4, 4)
	for _, length := range []int{0, 67, 104, 135, 136, len(valid) - 1} {
		reject("truncated", valid[:length], 242, subvol)
	}
	reject("wrong offset", valid, 242, subvol+1)
	reject("wrong item type", valid, 244, subvol)
	reject("oversized buffer", append(valid, make([]byte, 4096)...), 242, subvol)
	for index, value := range map[int]uint32{64: 0, 132: 32} {
		bad := append([]byte(nil), valid...)
		order.PutUint32(bad[index:], value)
		reject("missing or short item", bad, 242, subvol)
	}
	bad := append([]byte(nil), valid...)
	order.PutUint32(bad[64:], 2)
	reject("extra item", bad, 242, subvol)
	order.PutUint64(valid[112:], 7)
	reject("foreign object ID", valid, 242, subvol)
}

func TestNativeQuotaAccountingUnavailable(t *testing.T) {
	for reason, want := range map[unix.Errno]error{
		0:          ErrQuotaUnavailable,
		unix.EPERM: storage.ErrDenied, unix.EACCES: storage.ErrDenied,
		unix.ENOENT: ErrQuotaUnavailable, unix.EOPNOTSUPP: ErrQuotaUnavailable,
		unix.ENOTTY: ErrQuotaUnavailable, unix.EINVAL: ErrQuotaUnavailable,
		unix.EIO: unix.EIO,
	} {
		got, err := nativeQuotaResult(nil, nativeQuotaStatusKey, 0, reason)
		if got != (nativeQuotaItem{}) || !errors.Is(err, want) || (reason != 0 && !errors.Is(err, reason)) {
			t.Fatal("accounting failure not preserved", reason, got, err)
		}
	}
}
