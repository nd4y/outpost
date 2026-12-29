package upload

import (
	"math"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExternalScaleCapacity(t *testing.T) {
	const block, pilot, full, entries uint64 = 4096, 128 << 20, 100 << 30, 16384
	// Deliberately leave a remainder when dividing total bytes by five.
	fs := unix.Statfs_t{Bsize: 4096, Blocks: 1<<30 + 3, Bfree: 1 << 30, Bavail: 1<<30 - 8, Files: 1 << 27, Ffree: 1 << 26}
	reserve := (fs.Blocks*block + 4) / 5
	accept := func(size, closure, count, histories, slots uint64, s unix.Statfs_t) externalScaleSpace {
		t.Helper()
		got, err := externalScaleBudget(size, closure, count, histories, slots, s)
		minimum := histories*max(size, closure) + slots*size + (1 << 30)
		if err != nil || got.Available != s.Bavail*block || got.Reserve != reserve || got.Needed < minimum ||
			got.Needed > got.Available-reserve || got.Inodes == 0 || got.Inodes > s.Ffree {
			t.Fatalf("capacity for %d histories and %d outputs: %+v, minimum %d, error %v", histories, slots, got, minimum, err)
		}
		return got
	}
	reject := func(reason string, size, closure, count, histories, slots uint64, s unix.Statfs_t) {
		t.Helper()
		if _, err := externalScaleBudget(size, closure, count, histories, slots, s); err == nil {
			t.Fatalf("accepted %s", reason)
		}
	}

	for _, profile := range []struct{ size, closure, count uint64 }{
		{pilot, 8 << 20, 4},                // Shared references cannot reduce the source floor.
		{full, full + (64 << 20), entries}, // The retained history includes the patch.
		{full, full + (20 << 30), entries}, // A larger input must be charged for every history.
	} {
		size, closure, count := profile.size, profile.closure, profile.count
		for _, slots := range []uint64{7, 1} {
			// Start at the first sufficient whole block. As holders and each
			// protocol pair materialize, those blocks cease to be available.
			start := accept(size, closure, count, 7, slots, fs)
			initialBlocks := (reserve + start.Needed + block - 1) / block
			previous := start
			for _, histories := range []uint64{7, 4, 2, 0} {
				s := fs
				s.Bavail = initialBlocks - (7-histories)*max(size, closure)/block
				got := accept(size, closure, count, histories, slots, s)
				if histories < 7 && got.Needed >= previous.Needed {
					t.Fatal("already materialized histories charged again")
				}
				previous = got
				edge := s
				edge.Bavail = (reserve + got.Needed + block - 1) / block
				edge.Ffree = got.Inodes
				accept(size, closure, count, histories, slots, edge)
				short := edge
				short.Bavail--
				reject("one block short", size, closure, count, histories, slots, short)
				short = edge
				short.Ffree--
				reject("one inode short", size, closure, count, histories, slots, short)
				if slots == 1 {
					edge.Ffree = fs.Ffree
					reject("seven outputs on a serial-only budget", size, closure, count, histories, 7, edge)
				}
			}
		}
	}
	reject("unsupported source size", full-1, full, entries, 7, 7, fs)
	reject("empty closure", full, 0, entries, 7, 7, fs)
	reject("missing entries", full, full, 3, 7, 7, fs)
	reject("eight histories", full, full, entries, 8, 7, fs)
	reject("no output", full, full, entries, 7, 0, fs)
	reject("undeclared parallelism", full, full, entries, 7, 2, fs)
	reject("history multiplication overflow", full, 1<<63, entries, 2, 7, fs)
	reject("output addition overflow", full, math.MaxUint64-full, entries, 1, 7, fs)
	reject("entry overhead overflow", full, full, math.MaxUint64, 7, 7, fs)
	bad := fs
	bad.Blocks = 1 << 52
	reject("filesystem byte size overflow", full, full, entries, 7, 7, bad)
	bad = fs
	bad.Bsize = 0
	reject("zero block size", full, full, entries, 7, 7, bad)
	bad = fs
	bad.Bavail = fs.Blocks + 1
	reject("impossible free space", full, full, entries, 7, 7, bad)
	bad = fs
	bad.Files = 0
	reject("unreported inode capacity", full, full, entries, 7, 7, bad)
}
