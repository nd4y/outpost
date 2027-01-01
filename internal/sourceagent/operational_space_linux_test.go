package sourceagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

// Sample the filesystem through the same retained directory descriptor on both
// visits. The freshly opened runtime must still refer to that directory and mount.
type operationalSpaceSample struct {
	unixMS int64
	disk   unix.Statfs_t
}

type operationalSpaceWindow struct {
	before, after operationalSpaceSample
}

func (v operationalVolume) sampleSpace(ctx context.Context, held *os.File, reopened *os.Root) (operationalSpaceSample, error) {
	if v.held == nil || held == nil || reopened == nil ||
		v.checkHandle(ctx) != nil || v.binding.CheckHandle(ctx, v.dir, reopened) != nil {
		return operationalSpaceSample{}, volume.ErrUnavailable
	}
	current, err := volume.InspectRoot(ctx, reopened)
	info, statErr := held.Stat()
	mount, mountErr := localfs.MountID(held)
	other, openErr := reopened.Stat(".")
	if err != nil || statErr != nil || mountErr != nil || openErr != nil ||
		!os.SameFile(info, other) || mount != current.MountID || current.ReadOnly {
		return operationalSpaceSample{}, volume.ErrUnavailable
	}
	var disk unix.Statfs_t
	if unix.Fstatfs(int(held.Fd()), &disk) != nil {
		return operationalSpaceSample{}, volume.ErrUnavailable
	}
	observed := time.Now().UnixMilli()
	if disk.Type != v.binding.Filesystem || disk.Fsid.Val != v.binding.FSID || disk.Flags&unix.ST_RDONLY != 0 ||
		v.checkHandle(ctx) != nil {
		return operationalSpaceSample{}, volume.ErrUnavailable
	}
	return operationalSpaceSample{observed, disk}, nil
}

// Positive values mean more space was free at the second sample. Other writes,
// snapshots and deferred cleanup can all affect this filesystem-wide difference.
type operationalSpaceDelta struct {
	freeBytes, availableBytes, freeInodes int64
}

func operationalSpaceDifference(before, after operationalSpaceSample) (operationalSpaceDelta, bool) {
	const maxSafe = 1<<53 - 1
	valid := func(sample operationalSpaceSample) bool {
		d := sample.disk
		return sample.unixMS > 0 && sample.unixMS <= maxSafe &&
			d.Bsize > 0 && d.Blocks > 0 && d.Blocks <= maxSafe/uint64(d.Bsize) &&
			d.Bavail <= d.Bfree && d.Bfree <= d.Blocks && d.Ffree <= maxSafe
	}
	a, b := before.disk, after.disk
	if !valid(before) || !valid(after) || after.unixMS < before.unixMS ||
		a.Type != b.Type || a.Fsid.Val != b.Fsid.Val || a.Bsize != b.Bsize || a.Blocks != b.Blocks {
		return operationalSpaceDelta{}, false
	}
	// Convert before subtracting. The total capacity bound also bounds each
	// signed byte delta, including a change from completely full to empty.
	return operationalSpaceDelta{
		freeBytes:      (int64(b.Bfree) - int64(a.Bfree)) * int64(a.Bsize),
		availableBytes: (int64(b.Bavail) - int64(a.Bavail)) * int64(a.Bsize),
		freeInodes:     int64(b.Ffree) - int64(a.Ffree),
	}, true
}

func TestOperationalSpaceDifference(t *testing.T) {
	before := operationalSpaceSample{100, unix.Statfs_t{Bsize: 4096, Blocks: 100, Bfree: 70, Bavail: 50, Ffree: 10}}
	after := before
	after.unixMS++
	after.disk.Bfree, after.disk.Bavail, after.disk.Ffree = 72, 47, 9
	if got, ok := operationalSpaceDifference(before, after); !ok || got != (operationalSpaceDelta{8192, -12288, -1}) {
		t.Fatal("signed free and available space changes disagree")
	}
	if got, ok := operationalSpaceDifference(before, before); !ok || got != (operationalSpaceDelta{}) {
		t.Fatal("unchanged counters within the same millisecond were rejected")
	}
	full := operationalSpaceSample{101, unix.Statfs_t{Bsize: 1, Blocks: 1<<53 - 1}}
	empty := full
	empty.disk.Bfree, empty.disk.Bavail, empty.disk.Ffree = full.disk.Blocks, full.disk.Blocks, full.disk.Blocks
	if got, ok := operationalSpaceDifference(empty, full); !ok || got.freeBytes != -(1<<53-1) ||
		got.freeBytes != got.availableBytes || got.freeBytes != got.freeInodes {
		t.Fatal("lost precision at the safe integer boundary")
	}
	for _, edit := range []func(*operationalSpaceSample){
		func(s *operationalSpaceSample) { s.unixMS-- },
		func(s *operationalSpaceSample) { s.unixMS = 1 << 53 },
		func(s *operationalSpaceSample) { s.disk.Fsid.Val[0]++ },
		func(s *operationalSpaceSample) { s.disk.Type++ },
		func(s *operationalSpaceSample) { s.disk.Bsize++ },
		func(s *operationalSpaceSample) { s.disk.Blocks++ },
		func(s *operationalSpaceSample) { s.disk.Bavail = s.disk.Bfree + 1 },
		func(s *operationalSpaceSample) { s.disk.Bfree = s.disk.Blocks + 1 },
		func(s *operationalSpaceSample) { s.disk.Ffree = 1 << 53 },
	} {
		bad := before
		edit(&bad)
		if _, ok := operationalSpaceDifference(before, bad); ok {
			t.Fatal("inconsistent observation accepted")
		}
	}
	for _, size := range []int64{0, -1, 4096} {
		bad := full
		bad.disk.Bsize = size
		bad.disk.Blocks = 1 << 41
		if _, ok := operationalSpaceDifference(bad, bad); ok {
			t.Fatal("invalid block size or unsafe byte product accepted")
		}
	}
}

func TestOperationalSpaceHeldDescriptor(t *testing.T) {
	ctx, dir := t.Context(), teststore.Root(t)
	var volumes operationalVolumes
	for i, name := range []string{"a", "b"} {
		volumes.enrollHolder(t, i, &worker.Options{Directory: filepath.Join(dir, name), Node: generation.Hash([]byte(name))})
	}
	a, b := volumes.holders[0], volumes.holders[1]
	current, err := b.binding.Open(ctx, b.dir, false)
	must(t, err)
	defer current.Close()
	file, err := b.held.Open(".")
	must(t, err)
	defer file.Close()
	other, err := a.held.Open(".")
	must(t, err)
	defer other.Close()
	sample, err := b.sampleSpace(ctx, file, current)
	must(t, err)
	if _, ok := operationalSpaceDifference(sample, sample); !ok {
		t.Fatal("invalid counters for admitted runtime")
	}
	if _, err := b.sampleSpace(ctx, other, current); err == nil {
		t.Fatal("accepted a different directory descriptor on the same filesystem")
	}
	if _, err := b.sampleSpace(ctx, file, a.held); err == nil {
		t.Fatal("accepted the wrong reopened runtime")
	}
}
