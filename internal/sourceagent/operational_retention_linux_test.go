package sourceagent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/worker"
)

// The caller has stopped B after both acknowledgements. Never release pins or
// initialize an absent replica to make this fixture eligible for retirement.
func retireOperationalBase(t *testing.T, ctx context.Context, x *asymmetricFixture, holder operationalVolume, maintenance ed25519.PrivateKey, baseID, latestID string) (int, time.Duration) {
	t.Helper()
	trust := x.f.grant.Trust
	key, ok := x.f.replicaCertificate.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(maintenance) != ed25519.PrivateKeySize || !trust.Maintenance.Equal(maintenance.Public()) ||
		!trust.Writer.Equal(x.f.writer.Public()) || baseID == latestID {
		t.Fatal("invalid B maintenance fixture")
	}
	admit := func() error { return holder.checkHandle(ctx) }
	path := filepath.Join(worker.DomainDirectory("", trust), "replica")
	visit := func(check func(*generation.Replica)) {
		t.Helper()
		must(t, admit())
		root, err := holder.binding.Open(ctx, x.dirs[1], false)
		must(t, err)
		defer func() { must(t, root.Close()) }()
		r, err := generation.OpenWorkerAt(root, path, trust, false, key)
		must(t, err)
		defer func() { must(t, r.Close()) }()
		check(r)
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
	visit(func(r *generation.Replica) {
		before := inspect(r, history)
		now := time.Now()
		p := generation.Permit{
			Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: before.Revision, Operation: generation.Hash([]byte("operational-retire/" + x.ids[1] + "/" + baseID)),
			Retire: []string{baseID}, Window: &generation.PermitWindow{Node: x.ids[1], StartUnix: now.Unix(), ExpiresUnix: now.Add(5 * time.Minute).Unix()},
		}
		wrong, err := generation.SignPermit(p, x.f.writer)
		must(t, err)
		if n, err := r.MaintainOnNode(ctx, wrong, x.ids[1], admit); n != 0 || !errors.Is(err, generation.ErrInvalid) {
			t.Fatalf("B did not reject writer maintenance: removed=%d err=%v", n, err)
		}
		if !reflect.DeepEqual(before, inspect(r, history)) {
			t.Fatal("rejected writer changed B state")
		}
		raw, err := generation.SignPermit(p, maintenance)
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
	visit(func(r *generation.Replica) {
		got, err := r.MaintenanceResult(ctx, receipt.Operation)
		must(t, err)
		if got != receipt || !reflect.DeepEqual(after, inspect(r, history[1:])) {
			t.Fatal("B did not retain the maintenance outcome after reopening")
		}
	})
	return removed, elapsed
}
