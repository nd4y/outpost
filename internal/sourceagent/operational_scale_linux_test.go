package sourceagent

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"golang.org/x/sys/unix"
)

const (
	operationalShort int64 = 16 << 20
	operationalPilot int64 = 128 << 20
	operationalFull  int64 = 100 << 30
)

type operationalRun struct {
	bytes                            int64
	directory                        string
	limit, authority, observationAge time.Duration
}

func shortOperationalRun(size int64) operationalRun {
	return operationalRun{bytes: size, limit: 110 * time.Second, authority: 2 * time.Hour, observationAge: time.Hour}
}

func (r operationalRun) options(v *operationalVolumes) (fixtureOptions, control.Limits) {
	// Keep the 120 and 240 MiB usable budgets for the ordinary SQLite exercise.
	holder := control.Limits{Parallel: 2, AttemptMillis: 30000, PollSeconds: 1, CapacityBytes: 300 << 20, ReserveBytes: 60 << 20, SpoolBytes: 64 << 20, TelemetryBytes: 1 << 20}
	f := fixtureOptions{
		MaxSourceBytes: r.bytes + (8 << 20), MaxBytes: 64 << 20, MaxObjects: 4096, InitialSource: func(*testing.T, string) {},
		Limits:          diskbudget.Limits{Capacity: 150 << 20, Reserve: 30 << 20, Spool: 64 << 20, Telemetry: 1 << 20},
		ConfigureHolder: v.enrollHolder,
	}
	if r.directory != "" {
		f.Directory = r.directory
		f.CertificateLifetime = r.authority
		f.RetainContext = true
		f.MaxBytes = 128 << 30
		f.MaxObjects = generation.MaxObjects
		f.Limits = diskbudget.Limits{Capacity: 2000 << 20, Reserve: 400 << 20, Spool: 1 << 30, Telemetry: 1 << 20}
		holder.CapacityBytes, holder.ReserveBytes, holder.SpoolBytes = 500<<30, 100<<30, 256<<30
	}
	return f, holder
}

// Count two materialized exports, three replicas, one restored payload,
// and up to three overlapping staging copies, plus a fixed working margin.
// Reservation is on the physical test filesystem, independent of the ledgers.
func operationalSpace(s unix.Statfs_t, size int64) (free, reserve, needed uint64, ok bool) {
	if size != operationalPilot && size != operationalFull || s.Bsize <= 0 || s.Blocks == 0 || s.Bavail > s.Blocks || s.Blocks > math.MaxUint64/uint64(s.Bsize) {
		return 0, 0, 0, false
	}
	free = s.Bavail * uint64(s.Bsize)
	reserve = s.Blocks * uint64(s.Bsize) / 5
	needed = 9*uint64(size) + (12 << 30)
	return free, reserve, needed, free >= reserve && free-reserve >= needed
}

func TestOperationalScaleReserve(t *testing.T) {
	s := unix.Statfs_t{Bsize: 4096, Blocks: 5 << 28}
	for _, n := range []int64{operationalPilot, operationalFull} {
		s.Bavail = (1 << 28) + (9*uint64(n)+(12<<30))/4096
		if _, _, _, ok := operationalSpace(s, n); !ok {
			t.Fatal("exact capacity refused")
		}
		s.Bavail--
		if _, _, _, ok := operationalSpace(s, n); ok {
			t.Fatal("short capacity accepted")
		}
	}
	for _, bad := range []unix.Statfs_t{{}, {Bsize: 4096, Blocks: math.MaxUint64, Bavail: math.MaxUint64}, {Bsize: 4096, Blocks: 1, Bavail: 2}} {
		if _, _, _, ok := operationalSpace(bad, operationalFull); ok {
			t.Fatal("invalid statfs accepted")
		}
	}
	if _, _, _, ok := operationalSpace(s, operationalShort); ok {
		t.Fatal("short size is not a scale profile")
	}
}

func TestOperationalMixedPreparedHistory(t *testing.T) {
	run := shortOperationalRun(operationalShort)
	run.limit = 4 * time.Minute
	amount, selected := os.LookupEnv("OUTPOST_OPERATIONAL_BYTES")
	id, haveID := os.LookupEnv("OUTPOST_OPERATIONAL_VOLUME_FSID")
	if selected || haveID {
		switch amount {
		case "134217728":
			run.bytes = operationalPilot
		case "107374182400":
			run.bytes = operationalFull
		default:
			t.Fatal("select a 128 MiB rehearsal or 100 GiB payload")
		}
		root := os.Getenv("OUTPOST_TEST_ROOT")
		real, err := filepath.EvalSymlinks(root)
		if err != nil || !filepath.IsAbs(root) || root == "/" || real != root {
			t.Fatal("expected an admitted, isolated test directory")
		}
		var disk unix.Statfs_t
		must(t, unix.Statfs(root, &disk))
		identity := fmt.Sprintf("%x", uint64(uint32(disk.Fsid.Val[0]))|uint64(uint32(disk.Fsid.Val[1]))<<32)
		free, reserve, needed, ok := operationalSpace(disk, run.bytes)
		if !ok || identity != id || id == "0" {
			t.Fatal("operational fixture filesystem or free space not admitted")
		}
		run.directory = filepath.Join(root, "operational-mixed-"+amount)
		run.limit = 6 * time.Hour
		if run.bytes == operationalFull {
			run.limit = 96 * time.Hour
		}
		run.authority = run.limit + 24*time.Hour
		run.observationAge = run.limit
		t.Logf("AT30_ADMISSION bytes=%d free=%d reserve=%d required=%d", run.bytes, free, reserve, needed)
	}
	exerciseOperationalHistory(t, run)
}
