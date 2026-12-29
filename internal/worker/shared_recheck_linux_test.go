package worker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"golang.org/x/sys/unix"
)

func TestScheduledScrubRechecksSharedRepairWithoutOldDonor(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	a, b := f.nodes[0], f.nodes[1]
	trust := f.domain.Trust
	first := f.generation
	aDir := filepath.Join(DomainDirectory(a.dir, trust), "replica")
	bDir := filepath.Join(DomainDirectory(b.dir, trust), "replica")

	// Different encrypted roots for the original name and a rename, over
	// the same ciphertext. Only G1 needs the original root.
	source, err := generation.Open(aDir, trust, false)
	must(t, err)
	raw, err := source.Catalog(ctx, first)
	must(t, err)
	original, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	firstRefs, err := generation.Dependencies(raw, trust)
	must(t, err)
	store, err := filekit.OpenStore(filepath.Join(f.base, "source-kit"), f.dataOwner, false)
	must(t, err)
	_, descriptor, err := store.LoadVersion(f.version)
	must(t, err)
	renamed, err := store.Backup(ctx, filepath.Join(f.base, "input"), filekit.BackupOptions{
		File: descriptor.File, Previous: f.version, Names: []string{"dataset/renamed.bin"},
	})
	must(t, err)
	if renamed.NewPayloadBytes != 0 || len(descriptor.Blocks) == 0 {
		t.Fatal("rename did not share encrypted data")
	}
	second, err := generation.Seal(ctx, store, []string{renamed.Version}, source, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Sequence: 2, Parent: first, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat,
	}, f.writer)
	must(t, err)
	must(t, store.Close())
	must(t, source.Close())

	f.cfg.Limits.Parallel = 1
	f.cfg.Limits.AttemptMillis = 60000
	server := f.endpoint(t, nil)
	push, _ := f.rules()
	push.Repair = true
	f.replicationConfig(t, 0, 1, push)
	f.replicationConfig(t, 1, 1, push)
	stopB := start(t, b)
	stopA := start(t, a)
	waitRepairReceipt(t, a, push.Job(trust, first).Operation, "first publication")
	waitRepairReceipt(t, a, push.Job(trust, second).Operation, "second publication")
	stopA()
	stopB()

	source, err = generation.Open(aDir, trust, false)
	must(t, err)
	permit := maintenancePermit(t, f, source, generation.Hash([]byte("retire original at A")), f.maintenance, first)
	_, err = source.Maintain(ctx, permit)
	must(t, err)
	inventory, err := source.Inventory(ctx)
	must(t, err)
	must(t, source.Close())
	if len(inventory) != 1 || inventory[0].Generation != second {
		t.Fatal("donor must offer only the second generation")
	}

	// All G3 bytes already exist, but Begin alone never published it.
	target, err := generation.Open(bDir, trust, false)
	must(t, err)
	raw, err = target.Catalog(ctx, second)
	must(t, err)
	next, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	onlyFirst := original.Kits[0].Root
	if _, err = target.ReadObject(ctx, second, onlyFirst); !errors.Is(err, generation.ErrInvalid) {
		t.Fatal("original root is not exclusive to the first publication")
	}
	next.Sequence, next.Parent = 3, second
	raw, err = generation.SignCatalog(next, f.writer)
	must(t, err)
	third, err := target.Begin(ctx, raw)
	must(t, err)
	shared := generation.Object(descriptor.Blocks[0].Object)
	bad, err := target.ReadObject(ctx, second, shared)
	must(t, err)
	bad[0] ^= 1
	must(t, os.WriteFile(filepath.Join(bDir, "objects", shared.ID), bad, 0600))
	if err = target.Complete(ctx, first); !errors.Is(err, generation.ErrIncomplete) {
		t.Fatal("shared damage not detected", err)
	}
	needs, err := target.RepairNeeds(ctx)
	must(t, err)
	must(t, target.Close())
	if len(needs) != 3 || needs[0].Generation != first || needs[1].Generation != second || needs[2].Generation != third {
		t.Fatal("damage did not reach all three dependent catalogs")
	}

	// Only the repair route is enabled. No scrub can hide an early publication.
	stopB = start(t, b)
	stopA = start(t, a)
	waitRepairReceipt(t, a, push.RepairJob(trust, second, needs[1].Token).Operation, "second generation repair")
	stopA()
	stopB()
	server.Close()
	target, err = generation.Open(bDir, trust, false)
	must(t, err)
	state, err := target.Status(ctx)
	must(t, err)
	journal, err := target.Integrity(ctx)
	must(t, err)
	must(t, target.Close())
	if len(state.Complete) != 1 || state.Complete[0] != second || len(state.Corrupt) != 2 ||
		len(journal.Damage) != 0 || len(journal.Repairs) != 1 {
		t.Fatal("repair must replace the shared object but publish only the repaired generation")
	}

	// Reopen B with no routes. Observe a real read of the unique G1 root
	// after durable scrub intent, before any independent test recovery.
	f.domain.ScrubIntervalSeconds = 60
	f.replicationConfig(t, 1, 2)
	reopened, err := Open(Options{Directory: b.dir, Node: b.node, Owner: b.owner, Certificate: b.cert, Roots: b.roots})
	must(t, err)
	defer reopened.Close()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	must(t, err)
	defer unix.Close(fd)
	key := func(id string) string { return scrubKey(trust.Domain, trust.Repository, trust.Epoch, id) }
	reopened.Fault = func(point string) error {
		if point != "worker-scrub-intent-durable" {
			return nil
		}
		s, err := reopened.Status(ctx)
		if err != nil || s.Scrubs[key(first)].Phase != "RUNNING" {
			return err
		}
		_, err = unix.InotifyAddWatch(fd, filepath.Join(bDir, "objects", onlyFirst.ID), unix.IN_ACCESS)
		return err
	}
	stop := start(t, reopened)
	defer stop()
	waitFor(t, 25*time.Second, func() bool {
		s, err := reopened.Status(ctx)
		must(t, err)
		return s.Scrubs[key(first)].Phase == "COMPLETE" && s.Scrubs[key(second)].Phase == "COMPLETE"
	})
	stop()
	var event [unix.SizeofInotifyEvent]byte
	n, err := unix.Read(fd, event[:])
	if err != nil || n != len(event) || binary.NativeEndian.Uint32(event[4:8])&unix.IN_ACCESS == 0 {
		t.Fatal("scheduled recheck did not read the original encrypted root", err)
	}
	s, err := reopened.Status(ctx)
	must(t, err)
	checked := s.Scrubs[key(first)]
	if checked.HealthToken != needs[0].Token || checked.VerifiedUnix <= 0 ||
		checked.VerifiedObjects != len(firstRefs) || checked.TotalObjects != len(firstRefs) {
		t.Fatal("missing full recheck of the original damage incarnation")
	}
	if _, ok := s.Scrubs[key(third)]; ok {
		t.Fatal("scheduled an uncommitted reception")
	}
	target, err = generation.Open(bDir, trust, false)
	must(t, err)
	inventory, err = target.Inventory(ctx)
	must(t, err)
	must(t, target.Close())
	if len(inventory) != 2 || inventory[0].Generation != first || inventory[1].Generation != second {
		t.Fatal("local recheck did not restore exactly the two previous publications")
	}
	out := filepath.Join(f.base, "original-recovered")
	_, err = generation.RecoverMaterialized(ctx, bDir, first, trust, f.dataOwner, generation.RecoverySelection{}, out)
	must(t, err)
	got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(got, f.content) {
		t.Fatal("original file differs after local recheck")
	}
}
