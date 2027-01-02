package capture

import (
	"context"
	"math"
	"strings"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

const BtrfsCapacityFormat = "outpost-btrfs-capacity-1"

// BtrfsCapacityReport is a point-in-time admission decision for an additional
// snapshot. Count each subvolume separately, even across shared extents.
type BtrfsCapacityReport struct {
	Format                     string `json:"format"`
	State                      string `json:"state"`
	BudgetMeasured             bool   `json:"budgetMeasured"`
	Retained                   int    `json:"retained"`
	MaxRetained                int    `json:"maxRetained"`
	FreeBytes                  uint64 `json:"freeBytes"`
	MinFreeBytes               uint64 `json:"minFreeBytes"`
	MaxSnapshotReferencedBytes uint64 `json:"maxSnapshotReferencedBytes"`
	SourceLimitBytes           uint64 `json:"sourceLimitBytes"`
	ReferencedBytes            uint64 `json:"referencedBytes"`
	ExclusiveBytes             uint64 `json:"exclusiveBytes"`
	GrowthReserveBytes         uint64 `json:"growthReserveBytes"`
}

func assessBtrfsCapacity(p BtrfsProducerProfile, count int, free, sourceLimit uint64, retained []nativeQuotaUsage) (BtrfsCapacityReport, error) {
	var zero BtrfsCapacityReport
	measured := p.MaxSnapshotReferencedBytes != 0
	if count < 0 || p.MaxRetained < 1 || p.MaxRetained > 16 ||
		(measured && (sourceLimit == 0 || len(retained) != count)) ||
		(!measured && (sourceLimit != 0 || len(retained) != 0)) {
		return zero, ErrInvalid
	}
	out := BtrfsCapacityReport{Format: BtrfsCapacityFormat, BudgetMeasured: measured, Retained: count, MaxRetained: p.MaxRetained,
		FreeBytes: free, MinFreeBytes: p.MinFreeBytes, MaxSnapshotReferencedBytes: p.MaxSnapshotReferencedBytes, SourceLimitBytes: sourceLimit}
	for _, q := range retained {
		if q.referenced == 0 || q.exclusive > q.referenced || q.referenced > math.MaxUint64-out.ReferencedBytes {
			return zero, ErrInvalid
		}
		out.ReferencedBytes += q.referenced
		out.ExclusiveBytes += q.exclusive
	}
	// Current usage can race a writer. Charge the source's enforced limit,
	// plus every retained extent that might still diverge on a future write.
	shared := out.ReferencedBytes - out.ExclusiveBytes
	if shared > math.MaxUint64-sourceLimit {
		return zero, statefile.ErrCapacity
	}
	out.GrowthReserveBytes = shared + sourceLimit
	switch {
	case count >= p.MaxRetained:
		out.State = "RETAINED_LIMIT"
	case out.ReferencedBytes > p.MaxSnapshotReferencedBytes || sourceLimit > p.MaxSnapshotReferencedBytes-out.ReferencedBytes:
		out.State = "SNAPSHOT_LIMIT"
	case free < p.MinFreeBytes || out.GrowthReserveBytes > free-p.MinFreeBytes:
		out.State = "FREE_RESERVE"
	default:
		out.State = "ADMISSIBLE"
	}
	return out, nil
}

// BtrfsSnapshotCapacity never creates a snapshot, opens a producer journal
// or changes qgroups. Enrollment and staging serialization match the producer.
func BtrfsSnapshotCapacity(ctx context.Context, p BtrfsProducerProfile) (BtrfsCapacityReport, error) {
	var out BtrfsCapacityReport
	err := withNativeTrees(ctx, p, func(t nativeTrees) error {
		return withNativeStagingLock(ctx, t.dst, func() error {
			if err := t.guard(); err != nil {
				return err
			}
			var err error
			out, err = measureNativeCapacity(ctx, t, p)
			if err != nil {
				return err
			}
			return t.guard()
		})
	})
	if err != nil {
		return BtrfsCapacityReport{}, err
	}
	return out, nil
}

func checkNativeSnapshotCapacity(ctx context.Context, t nativeTrees, p BtrfsProducerProfile) (int, error) {
	out, err := measureNativeCapacity(ctx, t, p)
	if err != nil {
		return 0, err
	}
	if out.State != "ADMISSIBLE" {
		return 0, statefile.ErrCapacity
	}
	return out.Retained, nil
}

func measureNativeCapacity(ctx context.Context, t nativeTrees, p BtrfsProducerProfile) (BtrfsCapacityReport, error) {
	var zero BtrfsCapacityReport
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	names, err := nativeSnapshotNames(t.staging)
	if err != nil {
		return zero, err
	}
	var limit uint64
	var retained []nativeQuotaUsage
	if p.MaxSnapshotReferencedBytes != 0 {
		if len(names) > 16 {
			return zero, statefile.ErrCapacity
		}
		limit, retained, err = measureSnapshotReferences(ctx, t, names)
		if err != nil {
			return zero, err
		}
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(t.dst.Fd()), &fs); err != nil {
		return zero, err
	}
	if fs.Bsize <= 0 || fs.Bavail > fs.Blocks || fs.Bavail > math.MaxUint64/uint64(fs.Bsize) {
		return zero, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return assessBtrfsCapacity(p, len(names), fs.Bavail*uint64(fs.Bsize), limit, retained)
}

func measureSnapshotReferences(ctx context.Context, t nativeTrees, names []string) (uint64, []nativeQuotaUsage, error) {
	// Both roots were matched to the same filesystem by withNativeTrees.
	before, err := nativeQuotaStatus(t.dst)
	if err != nil {
		return 0, nil, err
	}
	source, err := nativeQuotaLimit(t.src, t.tree)
	if err != nil {
		return 0, nil, err
	}
	current, err := nativeQuotaFor(t.src, t.tree)
	if err != nil {
		return 0, nil, err
	}
	if current.referenced > source.limit {
		return 0, nil, statefile.ErrCapacity
	}
	fsid, err := btrfsFilesystemID(t.dst)
	if err != nil {
		return 0, nil, err
	}
	values := make([]nativeQuotaUsage, 0, len(names))
	seen := map[uint64]bool{t.tree: true}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		if !storage.ID(strings.TrimPrefix(name, nativeSnapshotPrefix)) {
			return 0, nil, ErrInvalid
		}
		id, err := retainedTreeID(t, name, fsid)
		if err != nil {
			return 0, nil, err
		}
		if seen[id] {
			return 0, nil, ErrInvalid
		}
		seen[id] = true
		usage, err := nativeQuotaFor(t.dst, id)
		if err != nil {
			return 0, nil, err
		}
		values = append(values, usage)
	}
	bound, err := nativeQuotaLimit(t.src, t.tree)
	if err != nil {
		return 0, nil, err
	}
	after, err := nativeQuotaStatus(t.dst)
	if err != nil {
		return 0, nil, err
	}
	if before != after || bound != source {
		return 0, nil, ErrQuotaUnavailable
	}
	return source.limit, values, nil
}

func retainedTreeID(t nativeTrees, name string, fsid [16]byte) (uint64, error) {
	snapshot, err := localfs.OpenAt(t.staging, name, false)
	if err != nil {
		return 0, err
	}
	defer snapshot.Close()
	proof, err := inspectBtrfsSnapshot(snapshot)
	if err != nil {
		return 0, err
	}
	fd, err := snapshot.Open(".")
	if err != nil {
		return 0, err
	}
	defer fd.Close()
	actual, err := btrfsFilesystemID(fd)
	if err != nil || actual != fsid {
		return 0, ErrInvalid
	}
	return proof.subvolume, nil
}
