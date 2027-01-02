package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/volume"
	"golang.org/x/sys/unix"
)

const (
	pressureRoot    = "/mnt/data"
	pressureSource  = pressureRoot + "/source"
	pressureStaging = pressureRoot + "/staging"
	pressureLimit   = 64 << 20
	pressureSize    = 2 << 20
)

func pressureBoot(raw string) bool {
	var markers []string
	for _, part := range strings.Fields(raw) {
		if strings.HasPrefix(part, "outpost_vm_") {
			markers = append(markers, part)
		}
	}
	return strings.Join(markers, " ") == "outpost_vm_fixture=1 outpost_vm_mode=btrfs-pressure outpost_vm_stage=btrfs-pressure"
}

// Only the dedicated PID 1 fixture may opt in. Never take a device, mount,
// executable or input file from a user-supplied path.
func requirePressureGuest(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	must(t, err)
	if os.Getppid() != 1 || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 ||
		exe != "/tools/sourceagent.test" || os.TempDir() != pressureRoot+"/tmp" || os.Getenv("OUTPOST_TEST_ROOT") != pressureRoot {
		t.Fatal("expected the dedicated pressure guest")
	}
	read := func(name string) string {
		b, err := os.ReadFile(name)
		must(t, err)
		return strings.TrimSpace(string(b))
	}
	driver, err := filepath.EvalSymlinks("/sys/block/vda/device/driver")
	must(t, err)
	if !pressureBoot(read("/proc/cmdline")) || driver != "/sys/bus/virtio/drivers/virtio_blk" ||
		read("/sys/block/vda/size") != "4194304" || read("/sys/block/vda/ro") != "0" ||
		read("/sys/block/vda/serial") != "outpost-data-1" {
		t.Fatal("unexpected boot or disk")
	}
	interfaces, err := os.ReadDir("/sys/class/net")
	must(t, err)
	if len(interfaces) != 1 || interfaces[0].Name() != "lo" {
		t.Fatal("expected only the guest loopback")
	}
	var fs unix.Statfs_t
	must(t, unix.Statfs(pressureRoot, &fs))
	if uint32(fs.Type) != unix.BTRFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 {
		t.Fatal("expected writable Btrfs")
	}
	for _, dir := range []string{pressureSource, pressureStaging} {
		var st unix.Stat_t
		must(t, unix.Lstat(dir, &st))
		entries, err := os.ReadDir(dir)
		must(t, err)
		if st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || len(entries) != 0 {
			t.Fatal("expected empty private input trees")
		}
	}
}

func pressureTool(t *testing.T, ctx context.Context, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(ctx, "/tools/btrfs", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/bin:/sbin"}
	out, err := cmd.Output()
	must(t, err)
	if len(out) > 64<<10 {
		t.Fatal("unexpected tool output size")
	}
	return out
}

var pressureMeta = regexp.MustCompile(`^Metadata(?:, [A-Za-z0-9]+)?: total=([1-9][0-9]*), used=([1-9][0-9]*)$`)

// The disposable filesystem has a single metadata profile. Report its
// allocated usage separately from snapshot references and free space.
func pressureMetadata(raw string) (uint64, bool) {
	var result uint64
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "Metadata") {
			continue
		}
		matches := pressureMeta.FindStringSubmatch(line)
		if result != 0 || len(matches) != 3 {
			return 0, false
		}
		total, e1 := strconv.ParseUint(matches[1], 10, 64)
		used, e2 := strconv.ParseUint(matches[2], 10, 64)
		if e1 != nil || e2 != nil || used > total || total > 2<<30 {
			return 0, false
		}
		result = used
	}
	return result, result != 0
}

type pressureSample struct {
	report   capture.BtrfsCapacityReport
	metadata uint64
}

func (s pressureSample) String() string {
	r := s.report
	return fmt.Sprintf("%d,%d,%d,%d,%d", r.ReferencedBytes, r.ExclusiveBytes, r.GrowthReserveBytes, r.FreeBytes, s.metadata)
}

func measurePressure(t *testing.T, ctx context.Context, p capture.BtrfsProducerProfile, held bool) pressureSample {
	t.Helper()
	pressureTool(t, ctx, "filesystem", "sync", pressureRoot)
	r, err := capture.BtrfsSnapshotCapacity(ctx, p)
	must(t, err)
	if r.Format != capture.BtrfsCapacityFormat || !r.BudgetMeasured || r.SourceLimitBytes != pressureLimit ||
		r.MaxSnapshotReferencedBytes != pressureLimit || r.MaxRetained != 2 || r.ReferencedBytes > 2<<30 ||
		r.ExclusiveBytes > r.ReferencedBytes || r.GrowthReserveBytes != r.ReferencedBytes-r.ExclusiveBytes+pressureLimit ||
		r.FreeBytes > 2<<30 || r.FreeBytes < r.GrowthReserveBytes+p.MinFreeBytes {
		t.Fatal("invalid source or growth accounting")
	}
	if held {
		if r.State != "SNAPSHOT_LIMIT" || r.Retained != 1 || r.ReferencedBytes < pressureSize {
			t.Fatal("expected one retained snapshot to block the second on bytes")
		}
	} else if r.State != "ADMISSIBLE" || r.Retained != 0 || r.ReferencedBytes != 0 {
		t.Fatal("expected all snapshot slots to be free")
	}
	meta, ok := pressureMetadata(string(pressureTool(t, ctx, "filesystem", "df", "--raw", pressureRoot)))
	if !ok {
		t.Fatal("missing or ambiguous metadata accounting")
	}
	return pressureSample{r, meta}
}

func TestPressureBootAndMetadataRequireOneGuestProfile(t *testing.T) {
	const boot = "outpost_vm_fixture=1 outpost_vm_mode=btrfs-pressure outpost_vm_stage=btrfs-pressure"
	if !pressureBoot("quiet " + boot + " panic=-1") {
		t.Fatal("dedicated boot rejected")
	}
	for _, bad := range []string{"", boot + " outpost_vm_fixture=1", strings.Replace(boot, "pressure", "lifecycle", 1), boot + " outpost_vm_other=x"} {
		if pressureBoot(bad) {
			t.Fatal("invalid mode admitted")
		}
	}
	const line = "Metadata, DUP: total=134217728, used=163840"
	if got, ok := pressureMetadata("Data, single: total=1048576, used=4096\n" + line + "\n"); !ok || got != 163840 {
		t.Fatal("missing metadata")
	}
	for _, bad := range []string{"", line + "\n" + line, line + "KiB", "Metadata, DUP: total=1, used=2", "Metadata: total=8589934592, used=1", "Metadata: total=123, used=0"} {
		if _, ok := pressureMetadata(bad); ok {
			t.Fatal("unexpected metadata accepted")
		}
	}
}

func TestBtrfsReceiverOutageRetainsMeasuredSnapshot(t *testing.T) {
	switch os.Getenv("OUTPOST_BTRFS_PRESSURE") {
	case "":
		t.Skip("requires a disposable Btrfs guest with source quotas")
	case "1":
	default:
		t.Fatal("invalid Btrfs pressure request")
	}
	requirePressureGuest(t)
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	f := newFixture(t)
	must(t, f.a.Close())
	f.a = nil
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	source, err := capture.ProbeTree(ctx, pressureSource, f.b.Profile.Origin)
	must(t, err)
	staging, err := capture.ProbeTree(ctx, pressureStaging, f.b.Profile.Origin)
	must(t, err)
	state := filepath.Join(f.base, "producer-volume")
	must(t, os.Mkdir(state, 0700))
	observed, err := volume.Probe(ctx, state)
	must(t, err)
	binding, err := volume.Enroll(ctx, state, observed, f.b.Profile.ID, 1)
	must(t, err)
	journal := filepath.Join(state, "producer")
	must(t, os.Mkdir(journal, 0700))
	info := pressureTool(t, ctx, "subvolume", "show", pressureSource)
	pattern := regexp.MustCompile(`(?m)^[ \t]*UUID:[ \t]+([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})[ \t]*$`)
	rows := pattern.FindAllSubmatch(info, -1)
	if len(rows) != 1 {
		t.Fatal("missing source identity")
	}
	origin := strings.ReplaceAll(string(rows[0][1]), "-", "")
	trust := capture.PreparedTrust{Profile: f.b.Profile.ID, Origin: f.b.Profile.Origin, Method: capture.BtrfsSnapshotMethod,
		Producer: pub, SnapshotOrigin: origin, MaxFiles: 8, MaxBytes: 8 << 20}
	p := capture.BtrfsProducerProfile{Format: capture.BtrfsProducerFormat, Source: source, Staging: staging, StateVolume: binding, StateDirectory: journal, Trust: trust,
		MaxRetained: 2, MaxSnapshotReferencedBytes: pressureLimit, MinFreeBytes: 16 << 20}
	original := make([]byte, pressureSize)
	_, err = rand.Read(original)
	must(t, err)
	live := filepath.Join(pressureSource, "sample")
	file, err := os.OpenFile(live, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	must(t, err)
	_, err = file.Write(original)
	must(t, err)
	must(t, file.Close())
	before := measurePressure(t, ctx, p, false)
	request := capture.BtrfsProducerRequest{Profile: p, Operation: storage.Hash([]byte(t.Name() + "/frozen")), Sequence: 1}
	manifest, err := capture.ProduceBtrfsExport(ctx, request, key)
	must(t, err)
	first, err := capture.VerifyPreparedExport(manifest, trust, time.Now())
	must(t, err)
	if first.Sequence != 1 || len(first.Files) != 1 || first.Files[0].Name != "sample" || first.Files[0].SHA256 != storage.Hash(original) {
		t.Fatal("snapshot did not cover the initial data")
	}
	var held, changed pressureSample
	replacement := make([]byte, len(original))
	for i, b := range original {
		replacement[i] = ^b
	}
	next := capture.BtrfsProducerRequest{Profile: p, Operation: storage.Hash([]byte(t.Name() + "/blocked")), Sequence: 2}
	ticket := exerciseBtrfsReceiverOutage(t, ctx, f, p, manifest, original, func() {
		held = measurePressure(t, ctx, p, true)
		must(t, os.WriteFile(live, replacement, 0600))
		changed = measurePressure(t, ctx, p, true)
		if changed.report.ExclusiveBytes < held.report.ExclusiveBytes+pressureSize {
			t.Fatal("retained snapshot did not account for the full copy-on-write change")
		}
		if raw, err := capture.ProduceBtrfsExport(ctx, next, key); !errors.Is(err, statefile.ErrCapacity) || len(raw) != 0 {
			t.Fatal("second snapshot was not refused at the measured limit", err)
		}
		replay, err := capture.ProduceBtrfsExport(ctx, request, key)
		must(t, err)
		frozen, err := os.ReadFile(filepath.Join(pressureStaging, first.Root, "sample"))
		must(t, err)
		if !bytes.Equal(manifest, replay) || !bytes.Equal(frozen, original) {
			t.Fatal("producer retry changed the signed snapshot")
		}
	})
	if held.metadata == 0 || changed.metadata == 0 {
		t.Fatal("missing receiver outage observations")
	}
	disposed, err := capture.DisposeBtrfsSnapshot(ctx, p, manifest, ticket, f.grant.Trust, key)
	must(t, err)
	if disposed.Snapshot != first.SnapshotID || disposed.TicketSHA256 != storage.Hash(ticket) || disposed.Subvolume < 256 ||
		disposed.RemovedUnix == 0 || disposed.PathAbsentUnix < disposed.RemovedUnix {
		t.Fatal("missing disposal proof for held snapshot")
	}
	pressureTool(t, ctx, "subvolume", "sync", pressureRoot, strconv.FormatUint(disposed.Subvolume, 10))
	released := measurePressure(t, ctx, p, false)
	got, err := os.ReadFile(live)
	must(t, err)
	if !bytes.Equal(got, replacement) {
		t.Fatal("live data changed on release")
	}
	// A free slot in a report must also allow the previously refused operation.
	retried, err := capture.ProduceBtrfsExport(ctx, next, key)
	must(t, err)
	second, err := capture.VerifyPreparedExport(retried, trust, time.Now())
	must(t, err)
	if second.Sequence != next.Sequence || second.SnapshotID == first.SnapshotID ||
		len(second.Files) != 1 || second.Files[0].Name != "sample" || second.Files[0].SHA256 != storage.Hash(replacement) {
		t.Fatal("retry after disposal did not capture the updated source")
	}
	checkDynamicRecovery(t, ctx, f.base, replacement)
	t.Logf("OUTPOST_GUEST_BTRFS_USAGE before=%s held=%s changed=%s released=%s", before, held, changed, released)
}

// Exercise both recovery profiles on the same disposable Btrfs mount.
func checkDynamicRecovery(t *testing.T, ctx context.Context, parent string, sample []byte) {
	t.Helper()
	dir := filepath.Join(parent, "dynamic-output")
	must(t, os.Mkdir(dir, 0700))
	root, err := os.OpenRoot(dir)
	must(t, err)
	defer root.Close()
	limits := recovery.Limits{Bytes: 16 << 20, Entries: 128, FreeBytes: 1 << 20, FreeInodes: 32}
	guard := func(ctx context.Context) error { return ctx.Err() }
	if a, err := recovery.OpenAdmission(ctx, root, limits, true, guard); !errors.Is(err, recovery.ErrCapacity) {
		if a != nil {
			a.Close()
		}
		t.Fatal("numeric inode floor was not enforced", err)
	}
	limits.InodeMode, limits.FreeInodes = "btrfs-dynamic", 0
	a, err := recovery.OpenAdmission(ctx, root, limits, true, guard)
	must(t, err)
	defer a.Close()
	r := recovery.ReservationRequest{Operation: storage.Hash([]byte(t.Name())), Binding: storage.Hash(sample),
		Estimate: recovery.Estimate{Bytes: int64(len(sample)), Entries: 1}}
	must(t, a.WithReservation(ctx, r, func(lease *recovery.Lease) error {
		if err := lease.Guard(ctx); err != nil {
			return err
		}
		return root.WriteFile("sample", sample, 0600)
	}))
	state, err := a.Status(ctx)
	must(t, err)
	recovered, err := root.ReadFile("sample")
	must(t, err)
	if len(state.Pending) != 0 || state.Limits != limits || !bytes.Equal(recovered, sample) {
		t.Fatal("dynamic admission lost its limits, pending state or output")
	}
}
