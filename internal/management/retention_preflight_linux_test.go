package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
)

// Enroll a candidate for the target policy without publishing a policy or
// report from the candidate itself. Registration must work while it is offline.
func addRetentionHolder(t *testing.T, f *fixture, cfg *control.Config, class string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	e := f.e
	e.Node, e.PublicKey, e.Class = identity(pub), pub, class
	raw, err := SignEnrollment(e, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("retention-peer-"+e.Node), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: e.Node, Class: class})
	p := &cfg.Domains[0].Placement
	if !slices.Contains(p.AllowedClasses, class) {
		p.AllowedClasses = append(p.AllowedClasses, class)
	}
	p.Holders = append(p.Holders, e.Node)
	return e.Node
}

func TestManagementRetentionPlanPreflightRequiresEnoughHoldsAndTrustedHolders(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.enroll(t)
	cfg := configFixture(t, f)
	d := &cfg.Domains[0]
	d.RetirementMinimumCopies = 1
	publish := func() {
		t.Helper()
		input := configurationMutation(t, f, cfg, fmt.Sprintf("retention-policy-%d", cfg.Revision), cfg.Revision-1)
		preview, err := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, input)
		must(t, err)
		input.PreviewDigest = preview.CandidateDigest
		_, err = f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, input)
		must(t, err)
		cfg.Revision++
	}
	publish()
	now := time.Now().Unix()
	gens := []string{id("first-generation"), id("second-generation")}
	holds := []string{id("hold-1"), id("hold-2"), id("hold-3"), id("hold-4")}
	slices.Sort(gens)
	slices.Sort(holds)
	input := RetentionDraftRequest{Format: RetentionPlanRequestFormat, HoldCommands: holds[:1],
		Preview: generation.Permit{
			Format: generation.PermitWindowFormat, Domain: d.Trust.Domain, Repository: d.Trust.Repository, Epoch: d.Trust.Epoch,
			Revision: 1, Operation: id("retention-preflight"), Retire: gens[:1],
			Window: &generation.PermitWindow{Node: f.e.Node, StartUnix: now, ExpiresUnix: now + 300},
		}}
	register := func() (RetentionPlan, error) {
		return f.r.RegisterRetentionPlan(ctx, f.p, f.e.Tenant, d.Trust.Domain, input)
	}
	snapshot := func() []byte {
		t.Helper()
		raw, err := f.r.store.Read("registry.json")
		must(t, err)
		return raw
	}
	reject := func(want error) {
		t.Helper()
		before := snapshot()
		got, err := register()
		if !errors.Is(err, want) || !reflect.DeepEqual(got, RetentionPlan{}) || !bytes.Equal(snapshot(), before) {
			t.Fatal("invalid plan changed the registry or returned an unexpected result", err)
		}
	}
	reject(ErrDenied) // The retiring node cannot witness its own retirement.

	// There is only one eligible survivor for two required copies. Neither
	// an untrusted holder nor a trusted transit node can prove the other.
	addRetentionHolder(t, f, &cfg, "trusted")
	addRetentionHolder(t, f, &cfg, "untrusted")
	other := addRetentionHolder(t, f, &cfg, "trusted")
	d.Placement.Holders = d.Placement.Holders[:len(d.Placement.Holders)-1]
	d.Placement.Transit = []string{other}
	d.RetirementMinimumCopies = 2
	publish()
	input.Preview.Retire, input.HoldCommands = gens, holds
	reject(ErrDenied)

	d.Placement.Transit = nil
	d.Placement.Holders = append(d.Placement.Holders, other)
	publish()
	input.HoldCommands = holds[:3]
	reject(ErrInvalid)

	// Two holders can protect both generations using four distinct commands.
	input.HoldCommands = holds
	saved, err := register()
	must(t, err)
	if !reflect.DeepEqual(saved.Request, input) {
		t.Fatal("registration did not preserve the corrected plan")
	}
	status, err := f.r.RetentionPlanStatus(ctx, f.p, f.e.Tenant, d.Trust.Domain, input.Preview.Operation, time.Minute)
	must(t, err)
	if status.State != "WAITING_FOR_HOLDS" || status.Authorization != "NONE" || status.Draft == nil ||
		status.Draft.Permit != nil || !slices.Equal(status.Draft.MissingGenerations, gens) {
		t.Fatal("offline candidates counted as completed holds")
	}

	// A later policy can make the original plan impossible. Its exact
	// registration remains readable, even across a registry restart.
	d.RetirementMinimumCopies = 3
	publish()
	f.reopen(t)
	before := snapshot()
	again, err := register()
	must(t, err)
	if !reflect.DeepEqual(again, saved) || !bytes.Equal(snapshot(), before) {
		t.Fatal("registration replay changed the original plan")
	}
	input.HoldCommands = holds[:3]
	reject(ErrConflict)
}
