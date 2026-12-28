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
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestWorkerHistoryAdmissionRetryBoundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"rollback", generation.ErrRollback, "CONFLICT"},
		{"migration", generation.ErrMigrationRequired, "CONFLICT"},
		{"retired-released", errors.Join(generation.ErrProtected, peer.ErrConflict), "CONFLICT"},
		{"release-unconfirmed", errors.Join(generation.ErrProtected, peer.ErrUnavailable), "RETRY_REQUIRED"},
		{"journal-unconfirmed", errors.Join(generation.ErrProtected, errors.New("uncertain write")), "RETRY_REQUIRED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code := errorCode(tc.err); code != tc.code || blocked(code) != (tc.code == "CONFLICT") {
				t.Fatal("wrong historical retry decision", code)
			}
		})
	}
}

// The sender retains generations 1 and 2. The receiver retired 1 before
// retirement records included sequence numbers and already holds 3.
func legacyHistoryReceiver(t *testing.T, f *fixture, sender, receiver int) (string, string, []byte) {
	t.Helper()
	ctx, trust := t.Context(), f.domain.Trust
	dir := func(i int) string { return filepath.Join(DomainDirectory(f.nodes[i].dir, trust), "replica") }
	origin, err := generation.Open(dir(0), trust, false)
	must(t, err)
	defer origin.Close()
	old, err := origin.Catalog(ctx, f.generation)
	must(t, err)
	c, err := generation.VerifyCatalog(old, trust)
	must(t, err)
	c.Sequence, c.Parent = 2, f.generation
	middle, err := generation.SignCatalog(c, f.writer)
	must(t, err)
	c.Sequence, c.Parent = 3, generation.Hash(middle)
	head, err := generation.SignCatalog(c, f.writer)
	must(t, err)
	seed := func(i int, raw []byte) *generation.Replica {
		t.Helper()
		must(t, os.MkdirAll(dir(i), 0700))
		r, err := generation.Open(dir(i), trust, i != 0)
		must(t, err)
		for _, data := range [][]byte{old, raw} {
			_, err = r.Receive(ctx, data, func(ref generation.Object) ([]byte, error) {
				return origin.ReadObject(ctx, f.generation, ref)
			})
			must(t, err)
		}
		return r
	}
	must(t, seed(sender, middle).Close())
	r := seed(receiver, head)
	op := storage.Hash([]byte("retired before sequence tracking"))
	_, err = r.Maintain(ctx, maintenancePermit(t, f, r, op, f.maintenance, f.generation))
	must(t, err)
	must(t, r.Close())

	// Preserve the canonical order, permit and GC receipt of the old index.
	index := filepath.Join(dir(receiver), "state.json")
	raw, err := os.ReadFile(index)
	must(t, err)
	retired := []byte(`"retired":[{"id":"` + f.generation + `","sequence":1}],`)
	if bytes.Count(raw, retired) != 1 || bytes.Count(raw, []byte(generation.BranchStateFormat)) != 1 {
		t.Fatal("expected one sequence-bearing retirement")
	}
	legacy := bytes.Replace(raw, retired, nil, 1)
	legacy = bytes.Replace(legacy, []byte(generation.BranchStateFormat), []byte(generation.MaintenanceStateFormat), 1)
	must(t, os.WriteFile(index, legacy, 0600))
	r, err = generation.Open(dir(receiver), trust, false)
	must(t, err)
	defer r.Close()
	if _, err = r.BeginHistorical(ctx, old); !errors.Is(err, generation.ErrProtected) {
		t.Fatal("known retirement not recognized", err)
	}
	if _, err = r.BeginHistorical(ctx, middle); !errors.Is(err, generation.ErrMigrationRequired) {
		t.Fatal("unknown retired sequence was inferred", err)
	}
	return generation.Hash(middle), generation.Hash(head), legacy
}

func TestWorkerLegacyHistoryBlocksWithoutRecordingFork(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			ctx, trust := t.Context(), f.domain.Trust
			f.cfg.Limits.AttemptMillis = 60000
			push, pull := f.rules()
			rule, sender, receiver, executor := push, 0, 1, 0
			if mode == "pull" {
				rule, sender, receiver, executor = pull, 1, 2, 2
			}
			middle, head, legacy := legacyHistoryReceiver(t, f, sender, receiver)
			f.endpoint(t, nil)
			f.replicationConfig(t, 1, 1, rule)
			cfg := f.replicationConfig(t, executor, 1, rule)
			bridge, local := f.nodes[1], f.nodes[executor]
			stopBridge := start(t, bridge)
			waitFor(t, 90*time.Second, func() bool {
				bridge.mu.Lock()
				defer bridge.mu.Unlock()
				return bridge.active != nil
			})
			stopLocal := start(t, local)
			ops := []string{rule.Job(trust, f.generation).Operation, rule.Job(trust, middle).Operation}
			waitFor(t, 90*time.Second, func() bool {
				s, err := local.Status(ctx)
				must(t, err)
				for _, op := range ops {
					switch s.Jobs[op].Phase {
					case "", "QUEUED", "RUNNING":
						return false
					case "BLOCKED":
					default:
						t.Fatal("historical refusal was retried or acknowledged", s.Jobs[op].Phase, s.Jobs[op].ErrorCode)
					}
				}
				return true
			})
			stopLocal()
			stopBridge()
			must(t, local.admit(ctx, cfg))
			s, err := local.Status(ctx)
			must(t, err)
			for _, op := range ops {
				j := s.Jobs[op]
				if j.Phase != "BLOCKED" || j.ErrorCode != "CONFLICT" || j.Attempts != 1 || len(j.Receipt) != 0 || j.NextMillis != 0 {
					t.Fatal("readmission lost the durable refusal", j.Phase, j.ErrorCode, j.Attempts)
				}
			}
			dir := filepath.Join(DomainDirectory(f.nodes[receiver].dir, trust), "replica")
			r, err := generation.Open(dir, trust, false)
			must(t, err)
			defer r.Close()
			must(t, r.VerifyComplete(ctx, head))
			after, err := os.ReadFile(filepath.Join(dir, "state.json"))
			must(t, err)
			if !bytes.Equal(legacy, after) {
				t.Fatal("historical refusal changed the retained index or recorded a false fork")
			}
			if mode == "pull" {
				holder, err := generation.Open(filepath.Join(DomainDirectory(bridge.dir, trust), "replica"), trust, false)
				must(t, err)
				defer holder.Close()
				state, err := holder.Status(ctx)
				must(t, err)
				for _, pin := range state.Pins {
					if pin.Generation == f.generation {
						t.Fatal("the definitive refusal left the retired pull pinned")
					}
				}
			}
		})
	}
}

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
