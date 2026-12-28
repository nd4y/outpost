package capture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

// This test leaves one read-only snapshot on a disposable, operator-prepared
// filesystem. It never sets qgroup limits or destroys any subvolume.
func TestNativeBtrfsMeasuredBudgetAndReplay(t *testing.T) {
	switch os.Getenv("OUTPOST_BTRFS_MEASURED") {
	case "":
		t.Skip("requires an explicitly admitted Btrfs qgroup fixture")
	case "1":
	default:
		t.Fatal("OUTPOST_BTRFS_MEASURED must be 1 for the isolated fixture")
	}
	base := os.Getenv("OUTPOST_BTRFS_MEASURED_ROOT")
	limit, err := strconv.ParseUint(os.Getenv("OUTPOST_BTRFS_MEASURED_LIMIT_BYTES"), 10, 64)
	if err != nil || limit == 0 || !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		t.Fatal("expected a dedicated fixture path and a positive source qgroup limit in bytes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	root, err := localfs.OpenRoot(base)
	must(t, err)
	defer root.Close()
	source, err := localfs.OpenAt(root, "source", false)
	must(t, err)
	defer source.Close()
	stage, err := localfs.OpenAt(root, "staging", false)
	must(t, err)
	defer stage.Close()
	_, err = readNativeDirectory(stage, 0)
	must(t, err)
	src, err := source.Open(".")
	must(t, err)
	defer src.Close()
	origin, err := btrfsOriginUUID(src)
	must(t, err)

	const sample = "outpost-btrfs-measured-v1\n"
	entries, err := readNativeDirectory(source, 1)
	if err != nil || len(entries) != 1 || entries[0].Name() != "sample" || !entries[0].Type().IsRegular() {
		t.Fatal("source must contain only the synthetic sample")
	}
	file, err := localfs.OpenFile(source, "sample", os.O_RDONLY, 0)
	must(t, err)
	defer file.Close()
	var st unix.Stat_t
	must(t, unix.Fstat(int(file.Fd()), &st))
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size != int64(len(sample)) {
		t.Fatal("unexpected sample metadata")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(len(sample))+1))
	if err != nil || string(data) != sample {
		t.Fatal("unexpected fixture contents")
	}

	// nativeTestProfile enrolls a temporary journal. Keep even its initialization
	// outside both trees and bind the profile to the inspected directory handles.
	tmp, err := localfs.OpenRoot(os.TempDir())
	must(t, err)
	defer tmp.Close()
	for _, tree := range []*os.Root{source, stage} {
		inside, err := localfs.Contains(ctx, tree, tmp)
		must(t, err)
		if inside {
			t.Fatal("temporary state must be outside source and staging")
		}
	}
	p, key := nativeTestProfile(t, filepath.Join(base, "source"), filepath.Join(base, "staging"))
	must(t, checkNativeTree(ctx, source, p.Source))
	must(t, checkNativeTree(ctx, stage, p.Staging))
	p.Trust.SnapshotOrigin = origin
	p.MaxSnapshotReferencedBytes = limit
	before, err := BtrfsSnapshotCapacity(ctx, p)
	must(t, err)
	if before.Format != BtrfsCapacityFormat || before.State != "ADMISSIBLE" || !before.BudgetMeasured ||
		before.SourceLimitBytes != limit || before.MaxSnapshotReferencedBytes != limit || before.FreeBytes < limit ||
		before.Retained != 0 || before.ReferencedBytes != 0 || before.ExclusiveBytes != 0 || before.GrowthReserveBytes != limit {
		t.Fatal("initial measurement did not admit exactly the source limit", before)
	}
	state, err := p.StateVolume.Open(ctx, p.StateDirectory, false)
	must(t, err)
	defer state.Close()
	_, err = readNativeDirectory(state, 0)
	must(t, err)
	_, err = readNativeDirectory(stage, 0)
	must(t, err)

	request := BtrfsProducerRequest{Profile: p, Operation: storage.Hash([]byte(t.Name() + "/initial")), Sequence: 1}
	first, err := ProduceBtrfsExport(ctx, request, key)
	must(t, err)
	m, err := VerifyPreparedExport(first, p.Trust, time.Now())
	must(t, err)
	if m.Root != nativeSnapshotPrefix+request.Operation || m.Sequence != 1 || len(m.Files) != 1 ||
		m.Files[0].Name != "sample" || m.Files[0].Bytes != int64(len(sample)) || m.Files[0].SHA256 != storage.Hash([]byte(sample)) {
		t.Fatal("signed manifest differs from the synthetic source")
	}
	inspect := func() btrfsSnapshot {
		t.Helper()
		entries, err := readNativeDirectory(stage, 1)
		if err != nil || len(entries) != 1 || entries[0].Name() != m.Root {
			t.Fatal("expected exactly the original snapshot in staging")
		}
		snapshot, err := localfs.OpenAt(stage, m.Root, false)
		must(t, err)
		defer snapshot.Close()
		proof, err := inspectBtrfsSnapshot(snapshot)
		must(t, err)
		if proof.id != m.SnapshotID || proof.parent != origin {
			t.Fatal("snapshot identity or parent did not match the manifest and source")
		}
		return proof
	}
	proof := inspect()
	usage, err := nativeQuotaFor(src, proof.subvolume)
	must(t, err)
	after, err := BtrfsSnapshotCapacity(ctx, p)
	must(t, err)
	if !after.BudgetMeasured || after.State != "SNAPSHOT_LIMIT" || after.Retained != 1 || after.MaxRetained <= after.Retained ||
		after.SourceLimitBytes != limit || after.ReferencedBytes != usage.referenced || after.ExclusiveBytes != usage.exclusive ||
		after.GrowthReserveBytes != limit+(usage.referenced-usage.exclusive) {
		t.Fatal("retained snapshot was not charged against the measured byte budget", after)
	}

	// A second allocation is blocked by bytes even with another count slot.
	// Refusing it must preserve the first operation's signed receipt and tree.
	next := BtrfsProducerRequest{Profile: p, Operation: storage.Hash([]byte(t.Name() + "/blocked")), Sequence: 2}
	if raw, err := ProduceBtrfsExport(ctx, next, key); !errors.Is(err, statefile.ErrCapacity) || len(raw) != 0 {
		t.Fatal("another snapshot was not refused at the measured boundary", err)
	}
	replay, err := ProduceBtrfsExport(ctx, request, key)
	must(t, err)
	if !bytes.Equal(first, replay) || inspect() != proof {
		t.Fatal("replay did not reuse the original signed export and kernel snapshot")
	}
}
