package worker

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

func recordReplicaFork(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := t.Context()
	trust := f.domain.Trust
	dir := filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica")
	r, err := generation.Open(dir, trust, false)
	must(t, err)
	defer r.Close()
	raw, err := r.Catalog(ctx, f.generation)
	must(t, err)
	catalog, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	catalog.Policy++
	rejected, err := generation.SignCatalog(catalog, f.writer)
	must(t, err)
	if _, err = r.Begin(ctx, rejected); !errors.Is(err, generation.ErrConflict) {
		t.Fatal("alternate signed catalog was not rejected", err)
	}
	return generation.Hash(rejected)
}

func TestWorkerReplicaConflictStatusIsScopedAndReadOnly(t *testing.T) {
	f := newFixture(t)
	f.domain.Placement.Edges = nil
	f.config(t, 0, nil)
	w := f.nodes[0]
	ctx := t.Context()
	domain := f.domain.Trust.Domain
	status := func(state string, sequence uint64) {
		t.Helper()
		got, err := w.ReplicaConflictStatus(ctx, domain)
		must(t, err)
		if got.Format != ReplicaConflictStatusFormat || got.State != state || got.Sequence != sequence {
			t.Fatal("unexpected recorded conflict status")
		}
	}
	status("NO_CONFLICT_RECORDED", 0)
	recordReplicaFork(t, f)
	dir := filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica")
	index := filepath.Join(dir, "state.json")
	before, err := os.ReadFile(index)
	must(t, err)
	// A passive status read must not diagnose a newly missing catalog.
	must(t, os.Remove(filepath.Join(dir, "catalogs", f.generation)))
	status("CONFLICT", 1)
	after, err := os.ReadFile(index)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("reading the conflict changed the index")
	}
	refuse := func(scope string, want error) {
		t.Helper()
		got, err := w.ReplicaConflictStatus(ctx, scope)
		if !errors.Is(err, want) || got != (ReplicaConflictStatus{}) {
			t.Fatal("inaccessible domain disclosed a status", err)
		}
	}
	refuse(storage.Hash([]byte("foreign domain")), ErrDenied)
	lock := filepath.Join(dir, ".lock")
	must(t, os.Remove(lock))
	refuse(domain, os.ErrNotExist)
	if _, err = os.Lstat(lock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("conflict status recreated the replica lock", err)
	}
	// A previous holder cannot read the old index, even with transit rights.
	f.domain.Placement.Holders = []string{f.nodes[1].node, f.nodes[2].node}
	for _, transit := range [][]string{nil, {w.node}} {
		f.cfg.Revision++
		f.domain.Placement.Transit = transit
		f.config(t, 0, nil)
		refuse(domain, ErrDenied)
	}
}

func TestWorkerReplicaConflictReportsUnknownAndPreservesHistory(t *testing.T) {
	f := newFixture(t)
	f.domain.Placement.Edges = nil
	w := f.nodes[0]
	ctx := t.Context()
	cfg := f.config(t, 0, nil)
	must(t, w.admit(ctx, cfg))
	grant := workerEnrollment(t, f, 0)
	domain := f.domain.Trust.Domain
	before, err := w.ManagementSnapshot(ctx, grant, domain)
	must(t, err)
	if before.InventoryState != "OBSERVED" || len(before.Generations) != 1 {
		t.Fatal("missing initial inventory")
	}
	rejected := recordReplicaFork(t, f)
	snapshot, err := w.ManagementSnapshot(ctx, grant, domain)
	must(t, err)
	if snapshot.InventoryState != "UNKNOWN" {
		t.Fatal("a disputed inventory was still eligible as a current witness")
	}
	reporter, err := w.OpenReporter(ctx, storage.Hash([]byte("conflict report")), domain, grant, true)
	must(t, err)
	defer reporter.Close()
	encoded, err := reporter.Enqueue(ctx, snapshot)
	must(t, err)
	enrollment, err := management.VerifyEnrollment(grant, w.owner)
	must(t, err)
	report, err := management.VerifyReport(encoded, enrollment, time.Now())
	must(t, err)
	if report.Format != management.ExternalReportFormat || report.InventoryState != "UNKNOWN" ||
		len(report.Generations) != 1 || report.Generations[0].Generation != f.generation ||
		report.Generations[0].Status != "COMPLETE" || bytes.Contains(encoded, []byte(rejected)) {
		t.Fatal("signed inventory exposed a rejected branch or lost the accepted generation")
	}
	dir := filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica")
	out := filepath.Join(f.base, "conflict-restore")
	_, err = generation.RecoverMaterialized(ctx, dir, f.generation, f.domain.Trust, f.dataOwner, generation.RecoverySelection{}, out)
	must(t, err)
	actual, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(actual, f.content) {
		t.Fatal("accepted generation restored different contents")
	}
}
