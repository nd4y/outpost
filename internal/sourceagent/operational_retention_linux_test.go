package sourceagent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/worker"
)

// The full profile needs time to verify both generations during maintenance.
// Each signed window is fixed and is never extended during execution.
func operationalRetirementWindow(node string, now time.Time, maxSourceBytes int64) *generation.PermitWindow {
	lifetime := 5 * time.Minute
	if maxSourceBytes >= operationalFull {
		lifetime = 24 * time.Hour
	}
	return &generation.PermitWindow{Node: node, StartUnix: now.Unix(), ExpiresUnix: now.Add(lifetime).Unix()}
}

func TestOperationalRetirementWindow(t *testing.T) {
	node := generation.Hash([]byte("holder B"))
	now := time.Unix(1_800_000_000, 900_000_000)
	for _, tc := range []struct {
		maxSourceBytes, seconds int64
	}{
		{8 << 20, 300},
		{(100 << 30) - 1, 300},
		{100 << 30, 86_400},
		{(100 << 30) + 1, 86_400},
		{(100 << 30) + (8 << 20), 86_400},
	} {
		window := operationalRetirementWindow(node, now, tc.maxSourceBytes)
		if window.Node != node || window.StartUnix != now.Unix() || window.ExpiresUnix != now.Unix()+tc.seconds {
			t.Fatalf("unexpected retirement window for %d bytes", tc.maxSourceBytes)
		}
		draft := generation.Permit{
			Format: generation.PermitWindowFormat, Domain: generation.Hash([]byte("domain")),
			Repository: generation.Hash([]byte("repository")), Epoch: 1, Revision: 2,
			Operation: generation.Hash([]byte("retire")), Retire: []string{generation.Hash([]byte("base"))}, Window: window,
		}
		must(t, generation.ValidatePermitDraft(draft))
		if tc.seconds == 86_400 {
			draft.Window.ExpiresUnix++
			if !errors.Is(generation.ValidatePermitDraft(draft), generation.ErrInvalid) {
				t.Fatal("retirement window longer than 24 hours accepted")
			}
		}
	}
}

// The caller has stopped B after both acknowledgements. Never release pins or
// initialize an absent replica to make this fixture eligible for retirement.
func retireOperationalBase(t *testing.T, ctx context.Context, x *asymmetricFixture, holder operationalVolume, maintenance ed25519.PrivateKey, baseID, latestID string, expectedRemoval []string) (int, time.Duration, operationalSpaceWindow) {
	t.Helper()
	trust := x.f.grant.Trust
	key, ok := x.f.replicaCertificate.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(maintenance) != ed25519.PrivateKeySize || !trust.Maintenance.Equal(maintenance.Public()) ||
		!trust.Writer.Equal(x.f.writer.Public()) || baseID == latestID {
		t.Fatal("invalid B maintenance fixture")
	}
	admit := func() error { return holder.checkHandle(ctx) }
	if holder.held == nil || holder.binding.Scope != x.ids[1] || holder.dir != x.dirs[1] || admit() != nil {
		t.Fatal("B space observation requires the original binding")
	}
	held, err := holder.held.Open(".")
	if err != nil {
		t.Fatal("cannot retain B runtime descriptor")
	}
	defer func() { must(t, held.Close()) }()
	var space operationalSpaceWindow
	path := filepath.Join(worker.DomainDirectory("", trust), "replica")
	visit := func(check func(*generation.Replica, *os.Root)) {
		t.Helper()
		must(t, admit())
		root, err := holder.binding.Open(ctx, x.dirs[1], false)
		must(t, err)
		defer func() { must(t, root.Close()) }()
		r, err := generation.OpenWorkerAt(root, path, trust, false, key)
		must(t, err)
		defer func() { must(t, r.Close()) }()
		check(r, root)
	}
	history := []generation.InventoryEntry{{Generation: baseID, Sequence: 1}, {Generation: latestID, Sequence: 2}}
	inspect := func(r *generation.Replica, want []generation.InventoryEntry) generation.Status {
		t.Helper()
		s, err := r.Status(ctx)
		must(t, err)
		inventory, err := r.Inventory(ctx)
		must(t, err)
		if !slices.Equal(inventory, want) || s.HighestSequence != 2 || s.LatestComplete != latestID ||
			s.Conflict != nil || len(s.Receiving) != 0 || len(s.Corrupt) != 0 || len(s.Pins) != 0 || len(s.Complete) != len(want) {
			t.Fatal("unexpected history or outstanding protection on B")
		}
		for _, entry := range want {
			if !slices.Contains(s.Complete, entry.Generation) {
				t.Fatal("B inventory disagrees with complete generations")
			}
			must(t, r.VerifyComplete(ctx, entry.Generation))
		}
		return s
	}

	var removed int
	var elapsed time.Duration
	var after generation.Status
	var receipt generation.MaintenanceReceipt
	visit(func(r *generation.Replica, root *os.Root) {
		before := inspect(r, history)
		now := time.Now()
		p := generation.Permit{
			Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: before.Revision, Operation: generation.Hash([]byte("operational-retire/" + x.ids[1] + "/" + baseID)),
			Retire: []string{baseID}, Window: operationalRetirementWindow(x.ids[1], now, x.f.b.Profile.MaxSourceBytes),
		}
		wrong, err := generation.SignPermit(p, x.f.writer)
		must(t, err)
		if n, err := r.MaintainOnNode(ctx, wrong, x.ids[1], admit); n != 0 || !errors.Is(err, generation.ErrInvalid) {
			t.Fatalf("B did not reject writer maintenance: removed=%d err=%v", n, err)
		}
		if !reflect.DeepEqual(before, inspect(r, history)) {
			t.Fatal("rejected writer changed B state")
		}
		if x.f.b.Profile.MaxSourceBytes >= operationalFull {
			// Start the authorized window after the independent full readback.
			// Keep the verified revision, operation and retirement set unchanged.
			p.Window = operationalRetirementWindow(x.ids[1], time.Now(), x.f.b.Profile.MaxSourceBytes)
		}
		raw, err := generation.SignPermit(p, maintenance)
		must(t, err)
		space.before, err = holder.sampleSpace(ctx, held, root)
		must(t, err)
		start := time.Now()
		removed, err = r.MaintainOnNode(ctx, raw, x.ids[1], admit)
		elapsed = time.Since(start)
		must(t, err)
		after = inspect(r, history[1:])
		receipt, err = r.MaintenanceResult(ctx, p.Operation)
		must(t, err)
		must(t, receipt.Validate())
		if removed <= 0 || elapsed <= 0 || after.Revision <= before.Revision || receipt.Operation != p.Operation ||
			receipt.Permit != generation.Hash(raw) || receipt.CandidateObjects != removed || receipt.AbsentObjects != removed ||
			receipt.CandidateCatalogs != 1 || receipt.AbsentCatalogs != 1 {
			t.Fatal("B maintenance outcome disagrees with the fresh single-generation retirement")
		}
	})
	visit(func(r *generation.Replica, root *os.Root) {
		space.after, err = holder.sampleSpace(ctx, held, root)
		must(t, err)
		got, err := r.MaintenanceResult(ctx, receipt.Operation)
		must(t, err)
		if got != receipt || !reflect.DeepEqual(after, inspect(r, history[1:])) {
			t.Fatal("B did not retain the maintenance outcome after reopening")
		}
		if got.AbsentObjects != len(expectedRemoval) {
			t.Fatal("B receipt does not match the independently observed removal set")
		}
		// Check names against the reopened binding. This does not measure
		// reclaimed blocks or imply erasure of any other copy.
		absent := func(directory string, names []string) {
			t.Helper()
			dir, err := localfs.OpenAt(root, filepath.Join(path, directory), false)
			must(t, err)
			defer func() { must(t, dir.Close()) }()
			for _, name := range names {
				must(t, ctx.Err())
				if _, err := dir.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("retired B entry was not confirmed absent", directory)
				}
			}
		}
		absent("catalogs", []string{baseID})
		absent("objects", expectedRemoval)
		must(t, admit())
	})
	return removed, elapsed, space
}
