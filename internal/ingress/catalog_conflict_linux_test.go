package ingress

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

// Stage two real closures signed for exactly the same capture. Neither missing
// objects nor a different intent can explain a refusal of the second catalog.
func stagedCatalogPair(t *testing.T, f *fixture, target filekit.ObjectBackend) ([]byte, []byte) {
	t.Helper()
	ctx := t.Context()
	makeCatalog := func(name string) []byte {
		t.Helper()
		must(t, os.WriteFile(f.input, []byte(name), 0600))
		v, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{name}})
		must(t, err)
		raw, roots := f.catalog(t, []string{v.Version})
		for id, b := range roots {
			_, err = target.Write(ctx, filekit.Object{ID: id, Bytes: len(b)}, b)
			must(t, err)
		}
		return raw
	}
	return makeCatalog("first"), makeCatalog("second")
}

func TestIngressCoverageAuthenticatesCatalogForkBeforePublication(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	first, second := stagedCatalogPair(t, f, f.session)
	proof, err := f.session.stageCoverage(ctx, first, nil, "")
	must(t, err)
	f.reopen(t)
	replay, err := f.session.stageCoverage(ctx, first, nil, "")
	must(t, err)
	if proof.Generation != storage.Hash(first) || replay != proof {
		t.Fatal("the staged receipt did not survive reopen")
	}

	c, err := generation.VerifyCatalog(second, f.authority.Trust)
	must(t, err)
	c.Signature[0] ^= 1
	unsigned, err := json.Marshal(c)
	must(t, err)
	c.Epoch++
	otherEpoch, err := generation.SignCatalog(c, f.writer)
	must(t, err)
	c.Epoch--
	c.Sequence++
	c.Parent = storage.Hash(first)
	otherSequence, err := generation.SignCatalog(c, f.writer)
	must(t, err)
	r := f.options.Replica
	for _, raw := range [][]byte{unsigned, otherEpoch, otherSequence} {
		progress, receipt, err := f.session.FinishBatch(ctx, raw, 1, generation.MaxObject)
		if !errors.Is(err, ErrConflict) || progress.Complete || receipt != (Receipt{}) {
			t.Fatal("wrong catalog did not fail closed", err)
		}
		status, err := r.Status(ctx)
		must(t, err)
		if status.Conflict != nil {
			t.Fatal("invalid catalog pair fenced the domain")
		}
	}

	r.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
	denied, err := f.session.stageCoverage(ctx, second, nil, "")
	r.Admit = nil
	if !errors.Is(err, statefile.ErrCapacity) || errors.Is(err, ErrConflict) || errors.Is(err, generation.ErrConflict) || denied != (CoverageReceipt{}) {
		t.Fatal("failed fence write must remain retryable", err)
	}
	status, err := r.Status(ctx)
	must(t, err)
	if status.Conflict != nil {
		t.Fatal("failed write reported a durable conflict")
	}
	denied, err = f.session.stageCoverage(ctx, second, nil, "")
	if !errors.Is(err, ErrConflict) || denied != (CoverageReceipt{}) {
		t.Fatal("competing offer received coverage", err)
	}
	f.reopen(t)
	status, err = r.Status(ctx)
	must(t, err)
	fork := status.Conflict
	if fork == nil || !fork.Staged || fork.Sequence != f.intent.Sequence ||
		fork.AcceptedID != storage.Hash(first) || fork.RejectedID != storage.Hash(second) ||
		status.LatestComplete != "" || status.HighestSequence != 0 || len(status.Complete)+len(status.Receiving) != 0 {
		t.Fatal("conflict was lost or incorrectly advanced the replica")
	}
	denied, err = f.session.stageCoverage(ctx, first, nil, "")
	if !errors.Is(err, generation.ErrConflict) || denied != (CoverageReceipt{}) {
		t.Fatal("prior coverage replayed during a fork", err)
	}
	progress, receipt, err := f.session.FinishBatch(ctx, first, 1, generation.MaxObject)
	if !errors.Is(err, generation.ErrConflict) || progress.Complete || receipt != (Receipt{}) {
		t.Fatal("publication advanced during a staged fork", err)
	}
}

func TestIngressCoverageRejectsForkBeforeReceipt(t *testing.T) {
	for _, timing := range []string{"before-save", "after-save"} {
		t.Run(timing, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			first, second := stagedCatalogPair(t, f, f.session)
			observe := func() {
				t.Helper()
				if err := f.options.Replica.ObserveCatalogPair(ctx, first, second); !errors.Is(err, generation.ErrConflict) {
					t.Fatal("failed to record the competing catalog", err)
				}
			}
			if timing == "before-save" {
				observe()
			}
			saved := false
			f.session.Fault = func(point string) error {
				if point == "capture-coverage-durable" {
					saved = true
					observe()
				}
				return nil
			}
			proof, err := f.session.stageCoverage(ctx, first, nil, "")
			if !errors.Is(err, generation.ErrConflict) || proof != (CoverageReceipt{}) ||
				saved != (timing == "after-save") || saved != (f.session.state.Coverage != nil) {
				t.Fatal("coverage crossed the conflict fence", err)
			}
			f.reopen(t)
			proof, err = f.session.stageCoverage(ctx, first, nil, "")
			if !errors.Is(err, generation.ErrConflict) || proof != (CoverageReceipt{}) {
				t.Fatal("reopen bypassed the conflict fence", err)
			}
		})
	}
}

func TestRegistryCatalogConflictFencesAdmissionAndKeepsReceiptReplay(t *testing.T) {
	for _, phase := range []string{"active", "published"} {
		t.Run(phase, func(t *testing.T) {
			x := registryNetwork(t)
			ctx := t.Context()
			must(t, x.client.Begin(ctx))
			first, second := stagedCatalogPair(t, x.fixture, x.client)
			x.registry.mu.Lock()
			s := x.registry.session
			x.registry.mu.Unlock()
			_, err := s.stageCoverage(ctx, first, nil, "")
			must(t, err)
			var original *Receipt
			if phase == "published" {
				_, original, err = x.client.FinishStep(ctx, first)
				must(t, err)
				if original == nil {
					t.Fatal("first catalog was not published")
				}
			}
			p, receipt, err := x.client.FinishStep(ctx, second)
			if !errors.Is(err, ErrConflict) || p.Complete || receipt != nil {
				t.Fatal("competing catalog did not fail closed", err)
			}
			status, err := x.options.Replica.Status(ctx)
			must(t, err)
			if status.Conflict == nil || status.Conflict.Staged != (original == nil) {
				t.Fatal("catalog submission did not persist the fork")
			}
			if proof, err := s.stageCoverage(ctx, first, nil, ""); !errors.Is(err, generation.ErrConflict) || proof != (CoverageReceipt{}) {
				t.Fatal("coverage remained available during a fork", err)
			}
			checkAdmission := func() {
				t.Helper()
				for _, err := range []error{x.client.Ready(ctx), x.client.Begin(ctx)} {
					if original == nil && !errors.Is(err, ErrConflict) || original != nil && err != nil {
						t.Fatal("wrong admission decision during a fork", err)
					}
				}
			}
			checkAdmission()
			x.reopen(t)
			checkAdmission()
			if original == nil {
				return
			}
			p, receipt, err = x.client.FinishStep(ctx, first)
			must(t, err)
			if !p.Complete || receipt == nil || *receipt != *original {
				t.Fatal("published generation lost its original receipt")
			}
			ack, err := x.client.AcknowledgeStep(ctx, *original)
			must(t, err)
			if !ack.Clean || ack.Receipt != *original {
				t.Fatal("fork prevented cleanup of published generation")
			}
			x.reopen(t)
			checkAdmission()
			must(t, x.options.Replica.VerifyComplete(ctx, original.Generation))
		})
	}
}
