package sourceagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

// Each runtime has a separate registered root on the same test filesystem.
// Retain the original directory handles so reopening a replacement cannot
// count as successful verification of the original runtime.
type operationalVolume struct {
	binding volume.Binding
	dir     string
	held    *os.Root
}

type operationalVolumes struct {
	source  operationalVolume
	holders [3]operationalVolume
}

func (v operationalVolume) checkHandle(ctx context.Context) error {
	return v.binding.CheckHandle(ctx, v.dir, v.held)
}

func (v *operationalVolumes) enrollHolder(t *testing.T, n int, opts *worker.Options) {
	t.Helper()
	ctx := t.Context()
	root := opts.Directory
	must(t, os.Mkdir(root, 0700))
	probe, err := volume.Probe(ctx, root)
	must(t, err)
	binding, err := volume.Enroll(ctx, root, probe, opts.Node, 1)
	must(t, err)
	opts.Directory = filepath.Join(root, "runtime")
	held, err := binding.Open(ctx, opts.Directory, true)
	must(t, err)
	t.Cleanup(func() { must(t, held.Close()) })
	v.holders[n] = operationalVolume{binding, opts.Directory, held}
	opts.Root, opts.Guard = held, v.holders[n].checkHandle
}

func (v *operationalVolumes) trackSource(t *testing.T, ctx context.Context, f *fixture) {
	t.Helper()
	b := f.b.Local
	held, err := b.Volume.Open(ctx, b.Directory, false)
	must(t, err)
	t.Cleanup(func() { must(t, held.Close()) })
	v.source = operationalVolume{b.Volume, b.Directory, held}
	must(t, b.Volume.CheckHandle(ctx, b.Directory, f.a.root))
}

func (v *operationalVolumes) check(t *testing.T, ctx context.Context, x *asymmetricFixture, limits control.Limits) int {
	t.Helper()
	src := v.source.binding
	seen := map[uint64]bool{}
	check := func(r operationalVolume, node, dir string, want diskbudget.Limits) {
		t.Helper()
		b := r.binding
		if r.held == nil || r.dir != dir || b.Scope != node || b.Epoch != 1 || b.Filesystem != src.Filesystem ||
			b.FSID != src.FSID || b.RootInode == 0 || seen[b.RootInode] {
			t.Fatal("SQLite runtimes require distinct registered roots on one filesystem")
		}
		must(t, r.checkHandle(ctx))
		ledger, err := diskbudget.OpenAt(r.held, ctx, ".", want, false)
		must(t, err)
		state, err := ledger.Status(ctx)
		must(t, ledger.Close())
		must(t, err)
		if state.Limits != want || state.Limits.Reserve*5 != state.Limits.Capacity {
			t.Fatal("SQLite runtime ledger differs from its admitted budget or reserve")
		}
		seen[b.RootInode] = true
	}
	f := x.f
	if f.a != nil {
		must(t, src.CheckHandle(ctx, v.source.dir, f.a.root))
	}
	check(v.source, f.grant.Source, f.b.Local.Directory, f.b.Limits)
	want := diskbudget.Limits{Capacity: limits.CapacityBytes, Reserve: limits.ReserveBytes, Spool: limits.SpoolBytes, Telemetry: limits.TelemetryBytes}
	for n, holder := range v.holders {
		check(holder, x.ids[n], x.dirs[n], want)
	}
	return len(seen)
}
