package diskbudget

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
	"golang.org/x/sys/unix"
)

var testLimits = Limits{Capacity: 16 << 20, Reserve: 8 << 20, Spool: 4 << 20, Telemetry: 1 << 20}

func TestOpenExistingBudgetDoesNotWaitForOrClearActiveReservation(t *testing.T) {
	b, root := newBudget(t)
	finish, e := b.Reserve(context.Background(), "objects/inflight", 8192)
	must(t, e)
	defer func() { must(t, finish(false)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	other, e := Open(ctx, root, testLimits, false)
	must(t, e)
	defer other.Close()
	s, e := other.Status(ctx)
	must(t, e)
	if len(s.Pending) != 1 {
		t.Fatal("opening changed inflight accounting", s.Pending)
	}
	blocked, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	if e = other.Reconcile(blocked, testLimits); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("reconciliation bypassed reservation", e)
	}
}

func TestReconciliationUsesOpenedTreeAfterPathReplacement(t *testing.T) {
	b, root := newBudget(t)
	ctx := context.Background()
	must(t, os.WriteFile(filepath.Join(root, "objects", "retained"), make([]byte, 8192), 0600))
	held := root + "-held"
	must(t, os.Rename(root, held))
	must(t, os.Mkdir(root, 0700))
	t.Cleanup(func() { os.RemoveAll(held) })
	must(t, b.Reconcile(ctx, testLimits))
	state, e := b.Status(ctx)
	must(t, e)
	if state.Used["data"] < 8192 {
		t.Fatal("did not account retained tree", state.Used)
	}
	entries, e := os.ReadDir(root)
	must(t, e)
	if len(entries) != 0 {
		t.Fatal("replacement written", entries)
	}
}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func newBudget(t *testing.T) (*Budget, string) {
	t.Helper()
	root := teststore.Root(t)
	must(t, os.Mkdir(filepath.Join(root, "objects"), 0700))
	b, e := Open(context.Background(), root, testLimits, true)
	must(t, e)
	t.Cleanup(func() { b.Close() })
	return b, root
}
func TestConcurrentReservationsShareQuotaAndKeepSeparateSpool(t *testing.T) {
	b, root := newBudget(t)
	other, e := Open(context.Background(), root, testLimits, false)
	must(t, e)
	defer other.Close()
	finish, e := b.Reserve(context.Background(), "objects/first", 2<<20)
	must(t, e)
	if release, e := other.Reserve(context.Background(), "objects/second", 2<<20); !errors.Is(e, ErrCapacity) {
		if release != nil {
			release(false)
		}
		t.Fatal("independent process handle oversubscribed data quota", e)
	}
	meta, e := other.Reserve(context.Background(), "jobs.json", 512<<10)
	must(t, e)
	must(t, meta(false))
	must(t, finish(false))
	s, e := b.Status(context.Background())
	must(t, e)
	if len(s.Pending) != 0 || s.Used["data"] < 2<<20 || s.Used["spool"] < 512<<10 {
		t.Fatal("uncertain write released its accounting charge")
	}
	must(t, b.Reconcile(context.Background(), testLimits))
	s, e = b.Status(context.Background())
	must(t, e)
	if s.Used["data"] >= 2<<20 {
		t.Fatal("reconciliation did not measure actual retained files")
	}
}

func TestCheckWriteCountsPendingSpoolWithoutReserving(t *testing.T) {
	b, _ := newBudget(t)
	ctx := t.Context()
	must(t, b.CheckWrite(ctx, "registry.json", 1<<20))
	finish, err := b.Reserve(ctx, "pending.json", 1<<20)
	must(t, err)
	defer func() { must(t, finish(false)) }()
	before, err := b.Status(ctx)
	must(t, err)
	must(t, b.CheckWrite(ctx, "registry.json", 1024))
	if err = b.CheckWrite(ctx, "registry.json", 1<<20); !errors.Is(err, ErrCapacity) {
		t.Fatal("readiness ignored pending spool bytes", err)
	}
	after, err := b.Status(ctx)
	must(t, err)
	if after.Revision != before.Revision || len(after.Pending) != 1 {
		t.Fatal("readiness changed capacity accounting", before, after)
	}
}

func TestCheckPeakReportsConcurrentShortfallWithoutReservation(t *testing.T) {
	b, _ := newBudget(t)
	ctx := t.Context()
	need := Peak{Data: WriteCharge(2 << 20), Spool: WriteCharge(512 << 10)}
	must(t, b.CheckPeak(ctx, need))
	finish, err := b.Reserve(ctx, "objects/inflight", 1<<20)
	must(t, err)
	defer func() { must(t, finish(false)) }()
	before, err := b.Status(ctx)
	must(t, err)
	var short *PeakError
	err = b.CheckPeak(ctx, need)
	if !errors.Is(err, ErrCapacity) || !errors.As(err, &short) || short.Required != need || short.Available.Data >= need.Data || !short.Shortfall() {
		t.Fatal("peak estimate ignored outstanding data or omitted the shortfall", err)
	}
	after, err := b.Status(ctx)
	must(t, err)
	if before.Revision != after.Revision || len(after.Pending) != 1 {
		t.Fatal("peak observation changed the ledger", before, after)
	}
}
func TestReconciliationWaitsForActiveWriterAndNeverDeletesFiles(t *testing.T) {
	b, root := newBudget(t)
	finish, e := b.Reserve(context.Background(), "objects/keep", 1<<20)
	must(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if e = b.Reconcile(ctx, testLimits); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("reconciliation crossed active write lease", e)
	}
	must(t, os.WriteFile(filepath.Join(root, "objects", "keep"), make([]byte, 128<<10), 0600))
	must(t, finish(true))
	must(t, b.Reconcile(context.Background(), testLimits))
	s, e := b.Status(context.Background())
	must(t, e)
	if s.Used["data"] < 128<<10 || len(s.Pending) != 0 {
		t.Fatal(s)
	}
	info, e := os.Stat(filepath.Join(root, "objects", "keep"))
	must(t, e)
	if info.Size() != 128<<10 {
		t.Fatal("retained data changed")
	}
}
func TestCapacityCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_BUDGET_CHILD") != "1" {
		return
	}
	root := os.Getenv("OUTPOST_BUDGET_ROOT")
	b, e := Open(context.Background(), root, testLimits, false)
	must(t, e)
	defer b.Close()
	_, e = b.Reserve(context.Background(), "objects/crashed", 2<<20)
	must(t, e)
	f, e := os.OpenFile(filepath.Join(root, "objects", "crashed"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, e)
	_, e = f.Write(make([]byte, 128<<10))
	must(t, e)
	must(t, f.Sync())
	must(t, f.Close())
	fmt.Println("durable-reservation")
	for {
		time.Sleep(time.Hour)
	}
}
func TestSIGKILLReservationReconcilesWithoutDiscardingPayload(t *testing.T) {
	b, root := newBudget(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCapacityCrashChild$", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "OUTPOST_BUDGET_CHILD=1", "OUTPOST_BUDGET_ROOT="+root)
	pipe, e := cmd.StdoutPipe()
	must(t, e)
	must(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line := make(chan bool, 1)
	go func() { scan := bufio.NewScanner(pipe); line <- scan.Scan() && scan.Text() == "durable-reservation" }()
	select {
	case ok := <-line:
		if !ok {
			t.Fatal("child did not reserve")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("child startup timeout")
	}
	must(t, cmd.Process.Kill())
	if e = cmd.Wait(); e == nil {
		t.Fatal("child was not killed")
	}
	s, e := b.Status(context.Background())
	must(t, e)
	if len(s.Pending) != 1 {
		t.Fatal("crash reservation was forgotten")
	}
	must(t, b.Reconcile(context.Background(), testLimits))
	s, e = b.Status(context.Background())
	must(t, e)
	if len(s.Pending) != 0 || s.Used["data"] < 128<<10 {
		t.Fatal("restart accounting lost payload", s)
	}
	finish, e := b.Reserve(context.Background(), "objects/next", 2<<20)
	must(t, e)
	must(t, finish(false))
	info, e := os.Stat(filepath.Join(root, "objects", "crashed"))
	must(t, e)
	if info.Size() != 128<<10 {
		t.Fatal("reconciliation deleted the crashed payload")
	}
}
func TestBudgetRejectsTraversalAndPreservesOverLimitHistory(t *testing.T) {
	b, root := newBudget(t)
	for _, name := range []string{"../escape", "/absolute", ".capacity/ledger.json", "objects/../hidden"} {
		if finish, e := b.Reserve(context.Background(), name, 1); e == nil {
			finish(false)
			t.Fatal("invalid path admitted")
		}
	}
	must(t, os.WriteFile(filepath.Join(root, "objects", "retained"), make([]byte, 4<<20), 0600))
	must(t, b.Reconcile(context.Background(), testLimits))
	if finish, e := b.Reserve(context.Background(), "objects/new", 1); !errors.Is(e, ErrCapacity) {
		if finish != nil {
			finish(false)
		}
		t.Fatal("over-limit history admitted a new object")
	}
	if _, e := os.Stat(filepath.Join(root, "objects", "retained")); e != nil {
		t.Fatal("retained file removed", e)
	}
}

func TestBudgetFreeSpaceBtrfs(t *testing.T) {
	// Measured on a fresh two-GiB Btrfs volume before the first reservation.
	const blocks = 467520
	const free = blocks * 4096
	for _, tc := range []struct {
		name                  string
		fs, blockSize         int64
		blocks, files, inodes uint64
		want                  int64
		denied                bool
	}{
		{"dynamic", unix.BTRFS_SUPER_MAGIC, 4096, blocks, 0, 0, free, false},
		{"no free blocks", unix.BTRFS_SUPER_MAGIC, 4096, 0, 0, 0, 0, false},
		{"invalid block size", unix.BTRFS_SUPER_MAGIC, 0, blocks, 0, 0, 0, true},
		{"overflow", unix.BTRFS_SUPER_MAGIC, 4096, (1<<61)/4096 + 1, 0, 0, 0, true},
		{"empty pool", unix.BTRFS_SUPER_MAGIC, 4096, blocks, 1024, 0, 0, true},
		{"low pool", unix.BTRFS_SUPER_MAGIC, 4096, blocks, 1024, 255, 0, true},
		{"partial counters", unix.BTRFS_SUPER_MAGIC, 4096, blocks, 0, 1, 0, true},
		{"ext4 zero", unix.EXT4_SUPER_MAGIC, 4096, blocks, 0, 0, 0, true},
		{"xfs zero", unix.XFS_SUPER_MAGIC, 4096, blocks, 0, 0, 0, true},
		{"at floor", unix.EXT4_SUPER_MAGIC, 4096, blocks, 1024, 256, free, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := availableBytes(syscall.Statfs_t{Type: tc.fs, Bsize: tc.blockSize,
				Bavail: tc.blocks, Files: tc.files, Ffree: tc.inodes})
			if got != tc.want || (tc.denied && !errors.Is(err, ErrCapacity)) || (!tc.denied && err != nil) {
				t.Fatalf("available bytes = %d, err = %v, want %d, denied = %v", got, err, tc.want, tc.denied)
			}
		})
	}
}
