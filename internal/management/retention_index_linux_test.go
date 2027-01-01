package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func registerIndexPlan(t *testing.T, f *fixture) RetentionPlan {
	t.Helper()
	ctx := t.Context()
	f.enroll(t)
	cfg := configFixture(t, f)
	cfg.Domains[0].RetirementMinimumCopies = 1
	addRetentionHolder(t, f, &cfg, "trusted")
	trust := cfg.Domains[0].Trust
	change := configurationMutation(t, f, cfg, "index-policy", 0)
	preview, e := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, change)
	must(t, e)
	change.PreviewDigest = preview.CandidateDigest
	_, e = f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, f.e.Node, change)
	must(t, e)
	now := time.Now().Unix()
	input := RetentionDraftRequest{Format: RetentionPlanRequestFormat, Preview: generation.Permit{
		Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Revision: 1, Operation: id("first-retirement"), Retire: []string{id("generation")},
		Window: &generation.PermitWindow{Node: f.e.Node, StartUnix: now, ExpiresUnix: now + 300},
	}, HoldCommands: []string{id("first-hold")}}
	plan, e := f.r.RegisterRetentionPlan(ctx, f.p, f.e.Tenant, trust.Domain, input)
	must(t, e)
	return plan
}

// Compare the complete public JSON shape, including empty arrays. An omitted
// field or an extra signed input must fail independently of the Go types.
func requireRetentionIndexJSON(t *testing.T, h *httpFixture, path string, want map[string]any) {
	t.Helper()
	status, raw := h.request(t, h.owner, "GET", path, nil)
	if status != 200 {
		t.Fatal("index read failed", status)
	}
	var result map[string]any
	must(t, decodeHTTP(raw, &result, 128<<10))
	got, e := json.Marshal(result)
	must(t, e)
	expected, e := json.Marshal(want)
	must(t, e)
	if !bytes.Equal(got, expected) {
		t.Fatal("index fields or values differ from the public contract")
	}
}

func TestManagementRetentionIndexesHTTPS(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	f := h.f
	ctx := t.Context()
	tenant, domain := f.e.Tenant, f.e.Domains[0].Domain
	path := func(tenant, domain string) string {
		return "/api/v1/tenants/" + tenant + "/domains/" + domain + "/retention/plans"
	}
	plans := path(tenant, domain)
	first := registerIndexPlan(t, f)
	op := first.Request.Preview.Operation
	steps := plans + "/" + op + "/steps"
	next := first.Request
	next.Preview.Operation = id("next-retirement")
	next.HoldCommands = []string{id("next-hold")}
	second, e := f.r.RegisterRetentionPlan(ctx, f.p, tenant, domain, next)
	must(t, e)

	before, e := f.r.store.Read("registry.json")
	must(t, e)
	row := func(plan RetentionPlan) map[string]any {
		return map[string]any{
			"operationId": plan.Request.Preview.Operation, "node": f.e.Node,
			"registeredUnix": plan.RegisteredUnix, "registrationRevision": plan.RegistrationRevision,
		}
	}
	requireRetentionIndexJSON(t, h, plans, map[string]any{
		"format": "outpost-retention-plan-index-1", "authorization": "NONE",
		"tenant": tenant, "domain": domain, "registryRevision": second.RegistrationRevision,
		"plans": []any{row(second), row(first)},
	})
	requireRetentionIndexJSON(t, h, steps, map[string]any{
		"format": "outpost-retention-step-index-1", "authorization": "NONE",
		"tenant": tenant, "domain": domain, "registryRevision": second.RegistrationRevision,
		"planOperationId": op, "steps": []any{},
	})
	other := id("second-domain")
	requireRetentionIndexJSON(t, h, path(tenant, other), map[string]any{
		"format": "outpost-retention-plan-index-1", "authorization": "NONE",
		"tenant": tenant, "domain": other, "registryRevision": second.RegistrationRevision,
		"plans": []any{},
	})
	for _, endpoint := range []string{plans, steps} {
		for _, client := range []*http.Client{h.viewer, h.operator, h.recovery, h.node, h.unknown} {
			if status, _ := h.request(t, client, "GET", endpoint, nil); status != 403 {
				t.Fatal("non-owner index response", status)
			}
		}
		for _, suffix := range []string{"?", "?limit=1", "?cursor=next"} {
			if status, _ := h.request(t, h.owner, "GET", endpoint+suffix, nil); status != 400 {
				t.Fatal("unexpected query accepted", status)
			}
		}
		if status, _ := h.request(t, h.owner, "GET", endpoint, map[string]any{}); status != 400 {
			t.Fatal("index accepted a body", status)
		}
	}
	for _, base := range []string{path(id("other-tenant"), domain), path(tenant, id("outside"))} {
		for _, suffix := range []string{"", "/" + op + "/steps"} {
			if status, _ := h.request(t, h.owner, "GET", base+suffix, nil); status != 403 {
				t.Fatal("owner escaped tenant or domain scope", status)
			}
		}
	}
	missing, absent := h.request(t, h.owner, "GET", plans+"/"+id("missing")+"/steps", nil)
	cross, hidden := h.request(t, h.owner, "GET", path(tenant, other)+"/"+op+"/steps", nil)
	if missing != 404 || cross != 404 || !bytes.Equal(absent, hidden) {
		t.Fatal("step index exposed a plan outside its domain")
	}
	if status, _ := h.request(t, h.owner, "GET", plans+"/invalid/steps", nil); status != 400 {
		t.Fatal("invalid plan ID accepted", status)
	}
	foreign := f.p
	foreign.Scopes = []Scope{{Tenant: id("other-tenant"), Domain: domain}}
	if _, e = f.r.ListRetentionPlans(ctx, foreign, id("other-tenant"), domain); !errors.Is(e, ErrUnavailable) {
		t.Fatal("ignored registry tenant fence", e)
	}
	if _, e = f.r.ListRetentionPlanSteps(ctx, foreign, id("other-tenant"), domain, op); !errors.Is(e, ErrUnavailable) {
		t.Fatal("steps crossed registry tenant fence", e)
	}
	after, e := f.r.store.Read("registry.json")
	must(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("index requests changed the registry")
	}
}

func TestManagementRetentionIndexesRevisionFence(t *testing.T) {
	f := newFixture(t)
	plan := registerIndexPlan(t, f)
	ctx := t.Context()
	tenant, domain := plan.Tenant, plan.Request.Preview.Domain
	for _, steps := range []bool{false, true} {
		// Commit a new signed revision under the second read's lock.
		reads := 0
		f.r.guard = func(context.Context) error {
			reads++
			if reads != 2 {
				return nil
			}
			s, e := f.r.load()
			if e != nil {
				return e
			}
			return f.r.save(s)
		}
		if steps {
			out, e := f.r.ListRetentionPlanSteps(ctx, f.p, tenant, domain, plan.Request.Preview.Operation)
			if !errors.Is(e, ErrConflict) || out.Steps != nil {
				t.Fatal("stale step index returned", e)
			}
		} else {
			out, e := f.r.ListRetentionPlans(ctx, f.p, tenant, domain)
			if !errors.Is(e, ErrConflict) || out.Plans != nil {
				t.Fatal("stale plan index returned", e)
			}
		}
		f.r.guard = nil
	}
}

func TestManagementRetentionPlanIndexBoundedOrdering(t *testing.T) {
	f := newFixture(t)
	plan := registerIndexPlan(t, f)
	ctx := t.Context()
	// Restore a full signed history with equal registration revisions.
	must(t, f.r.store.WithLock(ctx, func() error {
		s, e := f.r.load()
		if e != nil {
			return e
		}
		template := s.RetentionPlans[plan.Request.Preview.Operation]
		for i := 1; i < 128; i++ {
			operation := id(fmt.Sprintf("retirement-%d", i))
			record := template
			record.Plan.Request.Preview.Operation = operation
			s.RetentionPlans[operation] = record
		}
		return f.r.save(s)
	}))
	f.reopen(t)
	index, e := f.r.ListRetentionPlans(ctx, f.p, plan.Tenant, plan.Request.Preview.Domain)
	must(t, e)
	if len(index.Plans) != 128 {
		t.Fatal("full history truncated")
	}
	for i := 1; i < len(index.Plans); i++ {
		if index.Plans[i-1].Operation >= index.Plans[i].Operation {
			t.Fatal("unstable registration order")
		}
	}
}
