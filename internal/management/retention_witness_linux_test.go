package management

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
)

type witnessScenario struct {
	f       *fixture
	cfg     control.Config
	gen     Generation
	preview RetentionCoverageRequest
	draft   RetentionDraftRequest
}

func newWitnessScenario(t *testing.T, edit func(*fixture, *control.Config)) witnessScenario {
	t.Helper()
	f := newFixture(t)
	cfg := configFixture(t, f)
	now := time.Now().Unix()
	cfg.NotBefore = now - 600
	cfg.Domains[0].RetirementMinimumCopies = 1
	if edit != nil {
		edit(f, &cfg)
	}
	f.enroll(t)
	other := addRetentionHolder(t, f, &cfg, "trusted")
	input := configurationMutation(t, f, cfg, "initial-witness-policy", 0)
	preview, err := f.r.PreviewConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	input.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	gen := Generation{Generation: id("pinned-copy"), Sequence: 1, CreatedUnix: now - 900,
		Status: "COMPLETE", Pinned: true, Verification: "CIPHERTEXT", VerifiedUnix: now, Objects: 2}
	publishRetentionWitness(t, f, 1, gen)
	nodes := []string{f.e.Node, other}
	slices.Sort(nodes)
	trust := cfg.Domains[0].Trust
	return witnessScenario{f: f, cfg: cfg, gen: gen,
		preview: RetentionCoverageRequest{Format: RetentionCoverageRequestFormat, Nodes: nodes,
			RetiringNodes: []string{other}, Generations: []string{gen.Generation}, MinimumCopies: 1},
		draft: RetentionDraftRequest{Format: RetentionDraftRequestFormat, HoldCommands: []string{id("hold")},
			Preview: generation.Permit{Format: generation.PermitWindowFormat, Domain: trust.Domain,
				Repository: trust.Repository, Epoch: trust.Epoch, Revision: 1, Operation: id("retire"),
				Retire: []string{gen.Generation}, Window: &generation.PermitWindow{
					Node: f.e.Node, StartUnix: now, ExpiresUnix: now + 300}}}}
}

func (w witnessScenario) coverage(t *testing.T, want int) {
	t.Helper()
	f := w.f
	before, err := f.r.store.Read("registry.json")
	must(t, err)
	out, err := f.r.PreviewRetentionCoverage(t.Context(), f.p, f.e.Tenant, id("domain"), w.preview, time.Hour)
	must(t, err)
	state := "INSUFFICIENT_EVIDENCE"
	if want == 1 {
		state = "OBSERVED_MINIMUM_MET"
	}
	if out.Authorization != "NONE" || len(out.Generations) != 1 || out.Generations[0].State != state ||
		len(out.Generations[0].Witnesses) != want || out.EvaluatedUnix != time.Now().Unix() {
		t.Fatalf("unexpected preview: %+v", out)
	}
	after, err := f.r.store.Read("registry.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("preview modified registry")
	}
}

func TestManagementRetentionWitnessPolicyWindows(t *testing.T) {
	for _, bound := range []string{"enrollment", "configuration", "domain"} {
		t.Run(bound, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWitnessScenario(t, func(f *fixture, cfg *control.Config) {
					until := time.Now().Unix() + 10
					switch bound {
					case "enrollment":
						f.e.ExpiresUnix = until
					case "configuration":
						cfg.ExpiresUnix = until
					case "domain":
						cfg.Domains[0].OfflineUntilUnix = until
					}
				})
				time.Sleep(9 * time.Second)
				w.coverage(t, 1)
				time.Sleep(time.Second)
				w.coverage(t, 0)
			})
		})
	}
}

func TestManagementRetentionWitnessFreshReportCannotRenewOldVerification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWitnessScenario(t, func(_ *fixture, cfg *control.Config) {
			cfg.Domains[0].PeerReadbackMaxAgeSeconds = 60
		})
		time.Sleep(time.Minute)
		w.coverage(t, 1)
		time.Sleep(time.Second)
		publishRetentionWitness(t, w.f, 2, w.gen)
		w.coverage(t, 0)
		w.gen.VerifiedUnix = time.Now().Unix()
		publishRetentionWitness(t, w.f, 3, w.gen)
		w.coverage(t, 1)
	})
	synctest.Test(t, func(t *testing.T) {
		w := newWitnessScenario(t, nil)
		w.gen.VerifiedUnix = w.f.e.NotBefore - 1
		publishRetentionWitness(t, w.f, 2, w.gen)
		w.coverage(t, 0)
	})
}

func TestManagementRetentionWitnessUnsettledPolicyAndRevocation(t *testing.T) {
	for _, change := range []string{"configuration", "enrollment", "revoke"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWitnessScenario(t, nil)
				f, ctx := w.f, t.Context()
				w.coverage(t, 1)
				draft := func() (RetentionDraft, error) {
					return f.r.PrepareRetentionDraft(ctx, f.p, f.e.Tenant, id("domain"), w.draft, time.Minute)
				}
				before, err := draft()
				must(t, err)
				if before.State != "INSUFFICIENT_EVIDENCE" || before.Permit != nil {
					t.Fatal("draft accepted missing HOLD")
				}
				if change == "configuration" {
					w.cfg.Revision++
					w.cfg.Domains[0].OfflineUntilUnix = time.Now().Unix() + 600
					input := configurationMutation(t, f, w.cfg, "pending-policy", 1)
					preview, err := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, input)
					must(t, err)
					input.PreviewDigest = preview.CandidateDigest
					f.r.Fault = interruptAt("management-config-intent-durable")
					if _, err := f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, input); err == nil {
						t.Fatal("configuration intent was not interrupted")
					}
				} else {
					next := f.e
					next.Revision++
					next.Revoked = change == "revoke"
					reason := "POLICY_CHANGE"
					if next.Revoked {
						reason = "REVOKE"
					} else {
						next.ExpiresUnix++
					}
					raw, err := SignEnrollment(next, f.owner)
					must(t, err)
					f.r.Fault = interruptAt("management-enrollment-intent-durable")
					apply := func() error {
						_, err := f.r.ApplyEnrollment(ctx, f.p, id("pending-enrollment"), reason, raw, 1)
						return err
					}
					if apply() == nil {
						t.Fatal("enrollment intent was not interrupted")
					}
					f.r.Fault = nil
					w.coverage(t, 0)
					if next.Revoked {
						must(t, apply())
					}
				}
				f.reopen(t)
				w.coverage(t, 0)
				if got, err := draft(); !errors.Is(err, ErrDenied) || got.Permit != nil || len(got.Sources) != 0 {
					t.Fatalf("draft used unsettled or revoked target: %+v, %v", got, err)
				}
			})
		})
	}
}

func TestManagementRetentionWitnessRechecksAfterReads(t *testing.T) {
	for _, bound := range []string{"verification", "report", "domain", "enrollment"} {
		t.Run(bound, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWitnessScenario(t, func(f *fixture, cfg *control.Config) {
					switch bound {
					case "domain":
						cfg.Domains[0].OfflineUntilUnix = time.Now().Unix() + 1
					case "enrollment":
						f.e.ExpiresUnix = time.Now().Unix() + 1
					}
				})
				f, ctx := w.f, t.Context()
				if bound == "verification" {
					w.gen.VerifiedUnix--
					publishRetentionWitness(t, f, 2, w.gen)
				}
				stale, err := f.r.retentionState(ctx)
				must(t, err)
				w.coverage(t, 1)
				// Advance the clock only on the second registry lock, after
				// the signed report and policy have already been read.
				locks := 0
				f.r.guard = func(context.Context) error {
					locks++
					if locks == 2 {
						time.Sleep(time.Second)
						if bound == "report" {
							time.Sleep(time.Second)
						}
					}
					return nil
				}
				if bound == "enrollment" {
					got, err := f.r.PrepareRetentionDraft(ctx, f.p, f.e.Tenant, id("domain"), w.draft, time.Minute)
					if locks != 2 || !errors.Is(err, ErrUnavailable) || got.Permit != nil || len(got.Sources) != 0 {
						t.Fatalf("draft used expired enrollment after %d locks: %+v, %v", locks, got, err)
					}
				} else {
					got, err := f.r.PreviewRetentionCoverage(ctx, f.p, f.e.Tenant, id("domain"), w.preview, time.Second)
					if locks != 2 || !errors.Is(err, ErrUnavailable) || got.Generations != nil {
						t.Fatalf("preview returned expired evidence after %d locks: %+v, %v", locks, got, err)
					}
				}
				f.r.guard = nil
				if bound == "report" {
					publishRetentionWitness(t, f, 3, w.gen)
					draft, err := f.r.prepareRetentionDraft(ctx, stale, f.e.Tenant, id("domain"), w.draft, nil, time.Minute)
					if !errors.Is(err, ErrConflict) || draft.Permit != nil {
						t.Fatalf("draft accepted an older registry revision: %+v, %v", draft, err)
					}
				}
			})
		})
	}
}
