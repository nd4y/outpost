package management

import (
	"context"
	"sort"

	"github.com/nd4y/outpost/internal/storage"
)

type RetentionPlanIndex struct {
	Format           string                   `json:"format"`
	Tenant           string                   `json:"tenant"`
	Domain           string                   `json:"domain"`
	RegistryRevision uint64                   `json:"registryRevision"`
	Authorization    string                   `json:"authorization"`
	Plans            []RetentionPlanIndexItem `json:"plans"`
}

type RetentionPlanIndexItem struct {
	Operation            string `json:"operationId"`
	Node                 string `json:"node"`
	RegisteredUnix       int64  `json:"registeredUnix"`
	RegistrationRevision uint64 `json:"registrationRevision"`
}

type RetentionStepIndex struct {
	Format           string                   `json:"format"`
	Tenant           string                   `json:"tenant"`
	Domain           string                   `json:"domain"`
	RegistryRevision uint64                   `json:"registryRevision"`
	Authorization    string                   `json:"authorization"`
	Plan             string                   `json:"planOperationId"`
	Steps            []RetentionStepIndexItem `json:"steps"`
}

type RetentionStepIndexItem struct {
	Node    string               `json:"node"`
	Kind    string               `json:"kind"`
	Receipt RetentionStepReceipt `json:"receipt"`
}

func (r *Registry) retentionIndexState(ctx context.Context, p Principal, tenant, domain string) (registryState, error) {
	if p.Validate() != nil || !p.Role("owner") || !p.Allows(tenant, domain) {
		return registryState{}, ErrDenied
	}
	if !storage.ID(tenant) || !storage.ID(domain) {
		return registryState{}, ErrInvalid
	}
	s, e := r.retentionState(ctx)
	if e != nil {
		return registryState{}, e
	}
	if fence, exists := s.Domains[domain]; exists && fence.Tenant != tenant {
		return registryState{}, ErrUnavailable
	}
	return s, nil
}

// ListRetentionPlans includes settled and expired registrations. The signed
// registry bounds the list and validates each preview and its window.
func (r *Registry) ListRetentionPlans(ctx context.Context, p Principal, tenant, domain string) (RetentionPlanIndex, error) {
	s, e := r.retentionIndexState(ctx, p, tenant, domain)
	if e != nil {
		return RetentionPlanIndex{}, e
	}
	out := RetentionPlanIndex{
		Format: "outpost-retention-plan-index-1", Tenant: tenant, Domain: domain,
		RegistryRevision: s.Revision, Authorization: "NONE", Plans: []RetentionPlanIndexItem{},
	}
	for operation, record := range s.RetentionPlans {
		plan := record.Plan
		if plan.Tenant != tenant || record.Trust.Domain != domain {
			continue
		}
		out.Plans = append(out.Plans, RetentionPlanIndexItem{
			Operation: operation, Node: plan.Request.Preview.Window.Node,
			RegisteredUnix: plan.RegisteredUnix, RegistrationRevision: plan.RegistrationRevision,
		})
	}
	sort.Slice(out.Plans, func(i, j int) bool {
		a, b := out.Plans[i], out.Plans[j]
		if a.RegistrationRevision == b.RegistrationRevision {
			return a.Operation < b.Operation
		}
		return a.RegistrationRevision > b.RegistrationRevision
	})
	if e = r.checkRetentionRevision(ctx, s.Revision); e != nil {
		return RetentionPlanIndex{}, e
	}
	return out, nil
}

// ListRetentionPlanSteps reads the original staging receipts even after
// publication. Worker execution belongs to the separate command history.
func (r *Registry) ListRetentionPlanSteps(ctx context.Context, p Principal, tenant, domain, operation string) (RetentionStepIndex, error) {
	if !storage.ID(operation) {
		return RetentionStepIndex{}, ErrInvalid
	}
	s, e := r.retentionIndexState(ctx, p, tenant, domain)
	if e != nil {
		return RetentionStepIndex{}, e
	}
	record, ok := s.RetentionPlans[operation]
	if !ok || record.Plan.Tenant != tenant || record.Trust.Domain != domain {
		return RetentionStepIndex{}, ErrUnavailable
	}
	out := RetentionStepIndex{
		Format: "outpost-retention-step-index-1", Tenant: tenant, Domain: domain,
		RegistryRevision: s.Revision, Authorization: "NONE", Plan: operation, Steps: []RetentionStepIndexItem{},
	}
	for _, step := range s.RetentionSteps {
		if step.Receipt.Plan == operation {
			out.Steps = append(out.Steps, RetentionStepIndexItem{
				Node: step.Input.Node, Kind: step.Input.Command.Kind, Receipt: step.Receipt,
			})
		}
	}
	sort.Slice(out.Steps, func(i, j int) bool {
		return out.Steps[i].Receipt.StagingRevision < out.Steps[j].Receipt.StagingRevision
	})
	if e = r.checkRetentionRevision(ctx, s.Revision); e != nil {
		return RetentionStepIndex{}, e
	}
	return out, nil
}
