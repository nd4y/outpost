package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise one lineage across an application export, a receiver outage,
// restricted local maintenance and a returning outbound-only holder.
// Each reader must open its own committed SQLite version with the source down.
func TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance(t *testing.T) {
	exerciseOperationalHistory(t, shortOperationalRun(0))
}

// Scale rehearsals can encounter a transient RPC timeout. Resume the
// existing, durable Run without creating a new intent. The injected 503
// must still be observed and the old checkpoint checked before any retry.
func (r operationalRun) retryTransport(ctx context.Context, err error, previous int) bool {
	return r.directory != "" && previous < 2 && ctx.Err() == nil && retryablePublication(err)
}

func TestOperationalRetryScope(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := operationalRun{directory: "admitted", bytes: operationalFull}
	for _, err := range []error{ingress.ErrUnavailable, context.DeadlineExceeded, errors.Join(context.DeadlineExceeded, ingress.ErrUnavailable)} {
		if !run.retryTransport(ctx, err, 0) || !run.retryTransport(ctx, err, 1) || run.retryTransport(ctx, err, 2) || shortOperationalRun(operationalShort).retryTransport(ctx, err, 0) {
			t.Fatal("wrong recovery limit")
		}
	}
	fatal := errors.New("invalid data")
	if run.retryTransport(ctx, fatal, 0) || run.retryTransport(ctx, errors.Join(ingress.ErrUnavailable, fatal), 0) || run.retryTransport(ctx, context.Canceled, 0) {
		t.Fatal("non-transport error treated as temporary")
	}
	cancel()
	if run.retryTransport(ctx, context.DeadlineExceeded, 0) {
		t.Fatal("cancelled run retried")
	}
}

func exerciseOperationalHistory(t *testing.T, run operationalRun) {
	process := startOperationalProcess(t)
	t.Setenv("PYTHONOPTIMIZE", "1")
	ctx, cancel := context.WithTimeout(t.Context(), run.limit)
	defer cancel()
	owner, err := filekit.NewOwner()
	must(t, err)
	writer, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	public, maintenance, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	epoch := &fixtureEpoch{owner: owner, writer: key, trust: generation.Trust{
		Domain: owner.Domain, Repository: storage.Hash([]byte("operational SQLite lineage")), Epoch: 1, Writer: writer, Maintenance: public,
	}}
	var volumes operationalVolumes
	options, holderLimits := run.options(&volumes)
	x := newAsymmetricFixtureOptions(t, epoch, false, run.authority, run.observationAge, options, holderLimits)
	f := x.f
	signing := openOperationalProducer(t, ctx, x)
	x.proof.Store(true)
	var unavailable atomic.Bool
	var refused atomic.Int32
	x.beforeSourcePut = func(node string, w http.ResponseWriter, r *http.Request) bool {
		if !unavailable.Load() {
			return false
		}
		if (node != x.ids[0] && node != x.ids[1]) || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("unexpected caller or target in isolated upload")
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
		refused.Add(1)
		http.Error(w, "test receiver unavailable", http.StatusServiceUnavailable)
		return true
	}
	var reopened int
	captureVersion := func(sequence int, previous []byte) (operationalSQLite, []byte, time.Duration) {
		t.Helper()
		v := exportOperationalSQLite(t, ctx, x, signing, sequence, run.bytes)
		if sequence == 1 {
			volumes.trackSource(t, ctx, f)
		}
		x.traffic.begin()
		began := time.Now()
		must(t, f.a.Next(ctx))
		before, err := f.a.Status(ctx)
		must(t, err)
		if before.Phase != "PREPARING" || before.Operation == "" || before.Sequence != uint64(sequence-1) {
			t.Fatal("wrong prepared operation", sequence, before.Phase, before.Sequence)
		}
		if sequence == 2 {
			// Refuse the new application's object PUTs before either receiver can
			// acknowledge the new generation. The old checkpoint must survive restart.
			unavailable.Store(true)
			err = f.a.Run(ctx)
			if !errors.Is(err, ingress.ErrUnavailable) || refused.Load() == 0 {
				t.Fatal("second capture did not hit the receiver outage", err)
			}
			f.reopen(t)
			reopened = volumes.check(t, ctx, x, holderLimits)
			pending, err := f.a.Status(ctx)
			must(t, err)
			saved, err := f.a.Checkpoint(ctx)
			must(t, err)
			if pending.Phase != "ACTIVE" || pending.Operation != before.Operation || pending.Sequence != 1 || pending.Generation != before.Generation || !bytes.Equal(saved, previous) || pending.Prepared == nil || pending.Prepared.ProducerSequence != 2 || pending.Milestones == nil || pending.Milestones.ProviderReleaseUnix != 0 {
				t.Fatal("receiver outage moved the source checkpoint or released the export")
			}
			unavailable.Store(false)
		}
		retries := 0
		for {
			err = f.a.Run(ctx)
			if err == nil {
				break
			}
			delay := 100 * time.Millisecond
			if !errors.Is(err, capture.ErrCopies) && !errors.Is(err, observation.ErrPending) {
				if !run.retryTransport(ctx, err, retries) {
					t.Fatal("application capture failed", sequence, err)
				}
				retries++
				t.Logf("OPERATIONAL_CAPTURE_RETRY sequence=%d attempt=%d", sequence, retries)
				delay = time.Second
			}
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		status, err := f.a.Status(ctx)
		must(t, err)
		checkpoint, err := f.a.Checkpoint(ctx)
		must(t, err)
		saved, err := capture.VerifyCheckpoint(checkpoint, f.grant.Trust)
		must(t, err)
		if status.Phase != "COMPLETE" || status.Operation != before.Operation || status.Sequence != uint64(sequence) || status.Prepared == nil || status.Prepared.ProducerSequence != uint64(sequence) || status.Prepared.Attestation != "producer-signed" ||
			saved.Sequence != status.Sequence || saved.Operation != status.Operation || saved.Generation != status.Generation || len(saved.Copies) != 2 || saved.Copies[0].Target == saved.Copies[1].Target ||
			!slices.Contains(x.ids[:2], saved.Copies[0].Target) || !slices.Contains(x.ids[:2], saved.Copies[1].Target) {
			t.Fatal("expected independently verified A and B for the same signed export", sequence)
		}
		checkReplicaMilestones(t, status.Milestones, saved.Copies)
		if status.Milestones.ProviderReleaseUnix == 0 || x.traffic.snapshot().transfers[x.ids[2]] != 0 {
			t.Fatal("export release must finish without the optional holder")
		}
		v.generation = status.Generation
		if v.payloadBytes != 0 {
			if v.snapshotUnix != status.Prepared.SnapshotUnix || v.snapshotUnix != status.Milestones.SnapshotUnix {
				t.Fatal("mixed capture changed the signed export snapshot")
			}
			v.verifiedUnix, err = asymmetricReadbackTimes(x.ids, saved)
			must(t, err)
			v.releaseUnix = status.Milestones.ProviderReleaseUnix
			// This paired profile requires both complete copies before release.
			if min(v.verifiedUnix[0], v.verifiedUnix[1]) < v.snapshotUnix || max(v.verifiedUnix[0], v.verifiedUnix[1]) > v.releaseUnix {
				t.Fatal("mixed holder readback outside snapshot and release interval")
			}
			t.Logf("OUTPOST_MIXED_CAPTURE sequence=%d generation=%s sqliteSHA256=%s fileSHA256=%s bytes=%d sqliteVersion=%s retries=%d",
				sequence, v.generation, v.checksum, v.payloadSHA, v.payloadBytes, v.libraryVersion, retries)
		}
		return v, checkpoint, time.Since(began)
	}
	pull := func(v operationalSQLite) time.Duration {
		c := catchUpOperationalFollower(t, ctx, x, v.generation, v.version)
		if v.payloadBytes != 0 {
			if c.beforePullUnix < v.releaseUnix || c.verifiedUnix < c.beforePullUnix || c.verifiedUnix > c.completeUnix {
				t.Fatal("mixed follower readback outside the current PULL")
			}
			t.Logf("OUTPOST_MIXED_RECOVERY_POINT sequence=%d generation=%s snapshotUnix=%d aVerifiedUnix=%d bVerifiedUnix=%d releaseUnix=%d beforePullUnix=%d cVerifiedUnix=%d cCompleteUnix=%d",
				v.version, v.generation, v.snapshotUnix, v.verifiedUnix[0], v.verifiedUnix[1], v.releaseUnix, c.beforePullUnix, c.verifiedUnix, c.completeUnix)
		}
		return c.elapsed
	}
	first, checkpoint, baseTime := captureVersion(1, nil)
	initialPull := pull(first)
	baseTraffic := x.traffic.snapshot()
	second, _, patchTime := captureVersion(2, checkpoint)
	if run.bytes != 0 && (first.payloadSHA == second.payloadSHA || first.prepareTime <= 0 || second.prepareTime <= 0) {
		t.Fatal("mixed source did not advance")
	}
	if first.generation == second.generation || first.checksum == second.checksum || first.libraryVersion != second.libraryVersion {
		t.Fatal("second export did not advance the application")
	}
	must(t, f.a.Close())
	f.a = nil
	hideOperationalProducer(t, x)
	x.stopB()
	bStore, expectedRemoval := measureOperationalHistory(t, x, 1, first.generation, second.generation)
	kit := exportOperationalKit(t, ctx, x, first, bStore)
	removed, maintenanceTime, space := retireOperationalBase(t, ctx, x, volumes.holders[1], maintenance, first.generation, second.generation, expectedRemoval)
	delta, ok := operationalSpaceDifference(space.before, space.after)
	if !ok {
		t.Fatal("inconsistent B filesystem counters or observation time")
	}
	isolated := restoreOperationalSQLite(t, ctx, x, 2, first, "offline-c-before-pull")
	if x.traffic.snapshot().transfers[x.ids[2]] != 0 {
		t.Fatal("holder C received data while stopped")
	}
	catchup := pull(second)
	patchTraffic := x.traffic.snapshot()
	transfer := patchTraffic.transfers[x.ids[2]]
	if transfer <= 0 {
		t.Fatal("missing authenticated PULL traffic for C")
	}
	x.stopA()
	aStore, _ := measureOperationalHistory(t, x, 0, first.generation, second.generation)
	cStore, _ := measureOperationalHistory(t, x, 2, first.generation, second.generation)
	var recoveryTime time.Duration
	for _, sample := range []struct {
		holder  int
		version operationalSQLite
		path    string
	}{{0, first, "a-first"}, {0, second, "a-second"}, {1, second, "b-second"}, {2, first, "c-first"}, {2, second, "c-second"}} {
		recoveryTime += restoreOperationalSQLite(t, ctx, x, sample.holder, sample.version, sample.path)
	}
	// All holders are stopped. B has already reopened without the base.
	recovery, err := f.owner.RecoveryMaterial()
	must(t, err)
	kitRestore, rows := restoreOperationalKit(t, ctx, kit, recovery, first)
	finalChecks := volumes.check(t, ctx, x, holderLimits)
	if reopened != 4 || finalChecks != 4 {
		t.Fatal("incomplete SQLite volume checks")
	}
	t.Logf("OUTPOST_OPERATIONAL_SPACE_B blockBytes=%d blocks=%d beforeUnixMS=%d beforeFreeBlocks=%d beforeAvailableBlocks=%d beforeFreeInodes=%d afterUnixMS=%d afterFreeBlocks=%d afterAvailableBlocks=%d afterFreeInodes=%d freeDeltaBytes=%d availableDeltaBytes=%d freeDeltaInodes=%d",
		space.before.disk.Bsize, space.before.disk.Blocks,
		space.before.unixMS, space.before.disk.Bfree, space.before.disk.Bavail, space.before.disk.Ffree,
		space.after.unixMS, space.after.disk.Bfree, space.after.disk.Bavail, space.after.disk.Ffree,
		delta.freeBytes, delta.availableBytes, delta.freeInodes)
	t.Logf("OUTPOST_OPERATIONAL_SQLITE captures=2 holders=3 refusedPuts=%d sourceReopens=1 removedObjectsB=%d followerBytes=%d restores=6 rowsPerRestore=512 baseBytes=%d nextBytes=%d exportNS=%d baseNS=%d nextNS=%d firstPullNS=%d maintenanceNS=%d isolatedRestoreNS=%d catchUpNS=%d finalRestoresNS=%d",
		refused.Load(), removed, transfer, first.size, second.size, (first.exportTime + second.exportTime).Nanoseconds(), baseTime.Nanoseconds(), patchTime.Nanoseconds(), initialPull.Nanoseconds(), maintenanceTime.Nanoseconds(), isolated.Nanoseconds(), catchup.Nanoseconds(), recoveryTime.Nanoseconds())
	recordOperationalCosts(t, process.finish(t), baseTraffic, patchTraffic, aStore, bStore, cStore, refused.Load(), removed)
	t.Logf("OUTPOST_SQLITE_KIT exportNS=%d restoreNS=%d objects=%d logicalBytes=%d allocatedBytes=%d rows=%d restores=1",
		kit.exportTime.Nanoseconds(), kitRestore.Nanoseconds(), kit.objects, kit.logicalBytes, kit.allocatedBytes, rows)
	t.Logf("OUTPOST_SQLITE_VOLUMES registered=4 filesystems=1 reopened=%d finalChecks=%d sourceCapacity=%d sourceReserve=%d holderCapacity=%d holderReserve=%d",
		reopened, finalChecks, f.b.Limits.Capacity, f.b.Limits.Reserve, holderLimits.CapacityBytes, holderLimits.ReserveBytes)
	if run.bytes != 0 {
		if kit.logicalBytes >= run.bytes || aStore.SharedBytes+aStore.OldOnlyBytes < run.bytes || aStore.SharedBytes+aStore.AddedBytes < run.bytes {
			t.Fatal("mixed catalog or standalone kit has unexpected size")
		}
		t.Logf("OUTPOST_MIXED_FILE bytes=%d patchBytes=%d versions=2 restores=6 prepareNS=%d baseSHA256=%s nextSHA256=%s", run.bytes, operationalPatchBytes, (first.prepareTime + second.prepareTime).Nanoseconds(), first.payloadSHA, second.payloadSHA)
	}
}

func recordOperationalCosts(t *testing.T, usage operationalUsage, base, patch asymmetricSnapshot, a, b, c operationalStorage, refused int32, removed int) {
	t.Helper()
	// Concurrent handlers may overlap a window boundary. Count handler starts
	// and bytes seen by the monitors, not TCP retransmits or TLS framing.
	totals := func(parts map[string]int64) int64 {
		var sum int64
		for _, n := range parts {
			if n < 0 {
				t.Fatal("negative HTTP body counter")
			}
			sum += n
		}
		return sum
	}
	puts := func(s asymmetricSnapshot, failures int32) int {
		ok, unavailable := 0, 0
		for _, p := range s.Puts {
			if p.Status >= 200 && p.Status < 300 {
				ok++
			}
			if p.Status == http.StatusServiceUnavailable {
				unavailable++
			}
		}
		if ok == 0 || s.calls < int64(len(s.Puts)) || int64(unavailable) < int64(failures) {
			t.Fatal("missing HTTP attempts or completed object writes")
		}
		return ok
	}
	same := func(s operationalStorage) operationalStorage { s.AllocatedBytes = 0; return s }
	if same(a) != same(b) || same(a) != same(c) || a.OldOnlyObjects > int64(removed) {
		t.Fatal("inconsistent signed closures or missing history retirement")
	}
	t.Logf("OUTPOST_SQLITE_COST elapsedNS=%d selfCPUUS=%d childrenCPUUS=%d processMaxRSSKiB=%d childMaxRSSKiB=%d baseCalls=%d baseIn=%d baseOut=%d basePuts=%d nextCalls=%d nextIn=%d nextOut=%d nextPuts=%d sharedObjects=%d addedObjects=%d oldOnlyObjects=%d sharedBytes=%d addedBytes=%d oldOnlyBytes=%d catalogBytes=%d allocatedA=%d allocatedB=%d allocatedC=%d",
		usage.ElapsedNS, usage.SelfCPUUS, usage.ChildrenCPUUS, usage.ProcessMaxRSSKiB, usage.ChildMaxRSSKiB,
		base.calls, totals(base.Requests), totals(base.Responses), puts(base, 0),
		patch.calls, totals(patch.Requests), totals(patch.Responses), puts(patch, refused),
		a.SharedObjects, a.AddedObjects, a.OldOnlyObjects, a.SharedBytes, a.AddedBytes, a.OldOnlyBytes, a.CatalogBytes,
		a.AllocatedBytes, b.AllocatedBytes, c.AllocatedBytes)
}
