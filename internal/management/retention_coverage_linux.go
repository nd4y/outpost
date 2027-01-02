package management

import (
	"context"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/storage"
)

const RetentionCoverageRequestFormat = "outpost-retention-coverage-request-1"

type RetentionCoverageRequest struct {
	Format        string   `json:"format"`
	Nodes         []string `json:"nodes"`
	RetiringNodes []string `json:"retiringNodes"`
	Generations   []string `json:"generations"`
	MinimumCopies int      `json:"minimumCopies"`
}

type RetentionWitness struct {
	Node           string `json:"node"`
	ReportDigest   string `json:"reportDigest"`
	ReportSequence uint64 `json:"reportSequence"`
	ObservedUnix   int64  `json:"observedUnix"`
	VerifiedUnix   int64  `json:"verifiedUnix"`
	ConfigRevision uint64 `json:"configurationRevision"`
}

type RetentionGenerationCoverage struct {
	Generation string             `json:"generation"`
	State      string             `json:"state"`
	Witnesses  []RetentionWitness `json:"witnesses"`
}

type RetentionCoverage struct {
	Format           string                        `json:"format"`
	Tenant           string                        `json:"tenant"`
	Domain           string                        `json:"domain"`
	Repository       string                        `json:"repository"`
	Epoch            uint64                        `json:"epoch"`
	RegistryRevision uint64                        `json:"registryRevision"`
	EvaluatedUnix    int64                         `json:"evaluatedUnix"`
	MinimumCopies    int                           `json:"minimumCopies"`
	Authorization    string                        `json:"authorization"`
	Generations      []RetentionGenerationCoverage `json:"generations"`
}

func validRetentionIDs(ids []string, max int) bool {
	if len(ids) == 0 || len(ids) > max {
		return false
	}
	for i, id := range ids {
		if !storage.ID(id) || i > 0 && ids[i-1] >= id {
			return false
		}
	}
	return true
}

// PreviewRetentionCoverage evaluates signed observations. Durable survivor pins
// and deletion authorization remain separate from this read-only result.
func (r *Registry) PreviewRetentionCoverage(ctx context.Context, p Principal, tenant, domain string, input RetentionCoverageRequest, maxAge time.Duration) (RetentionCoverage, error) {
	var out RetentionCoverage
	if p.Validate() != nil || !p.Allows(tenant, domain) || !oneOfRole(p, "owner", "operator") {
		return out, ErrDenied
	}
	if !storage.ID(tenant) || !storage.ID(domain) || maxAge < time.Second || maxAge > 24*time.Hour || input.Format != RetentionCoverageRequestFormat || input.MinimumCopies < 1 || input.MinimumCopies > 8 || !validRetentionIDs(input.Nodes, 8) || !validRetentionIDs(input.RetiringNodes, 8) || !validRetentionIDs(input.Generations, 64) {
		return out, ErrInvalid
	}
	for _, node := range input.RetiringNodes {
		if !slices.Contains(input.Nodes, node) {
			return out, ErrInvalid
		}
	}
	state, e := r.retentionState(ctx)
	if e != nil {
		return out, e
	}
	fence, ok := state.Domains[domain]
	if !ok || fence.Tenant != tenant {
		return out, ErrUnavailable
	}
	now := time.Now()
	out = RetentionCoverage{Format: "outpost-retention-coverage-1", Tenant: tenant, Domain: domain, Repository: fence.Repository, Epoch: fence.Epoch, RegistryRevision: state.Revision, EvaluatedUnix: now.Unix(), MinimumCopies: input.MinimumCopies, Authorization: "NONE", Generations: make([]RetentionGenerationCoverage, len(input.Generations))}
	positions := make(map[string]int, len(input.Generations))
	seen := make(map[string]Generation, len(input.Generations))
	var expiresUnix int64
	for i, gen := range input.Generations {
		positions[gen] = i
		out.Generations[i] = RetentionGenerationCoverage{Generation: gen, State: "INSUFFICIENT_EVIDENCE", Witnesses: []RetentionWitness{}}
	}
	for _, node := range input.Nodes {
		if e = ctx.Err(); e != nil {
			return RetentionCoverage{}, e
		}
		if slices.Contains(input.RetiringNodes, node) {
			continue
		}
		report, pointer, window, ok := r.retentionReport(ctx, state, node, domain, now, maxAge)
		if !ok {
			continue
		}
		for _, gen := range report.Generations {
			pos, wanted := positions[gen.Generation]
			if !wanted || gen.Target != node || gen.Status != "COMPLETE" || gen.MetadataState != "" || !gen.Pinned || gen.Verification != "CIPHERTEXT" || gen.VerifiedUnix < max(window.cutoff, gen.CreatedUnix) {
				continue
			}
			// A fresh report does not renew the original ciphertext check.
			until := min(window.expiresUnix, gen.VerifiedUnix+window.maxAgeSeconds+1)
			if expiresUnix == 0 || until < expiresUnix {
				expiresUnix = until
			}
			result := &out.Generations[pos]
			if previous, exists := seen[gen.Generation]; exists && (previous.Sequence != gen.Sequence || previous.CreatedUnix != gen.CreatedUnix || previous.Objects != gen.Objects) {
				result.State = "CONFLICTING_EVIDENCE"
			}
			seen[gen.Generation] = gen
			result.Witnesses = append(result.Witnesses, RetentionWitness{Node: node, ReportDigest: pointer.Digest, ReportSequence: report.Sequence, ObservedUnix: report.ObservedUnix, VerifiedUnix: gen.VerifiedUnix, ConfigRevision: report.ConfigurationRevision})
			if result.State != "CONFLICTING_EVIDENCE" && len(result.Witnesses) >= input.MinimumCopies {
				result.State = "OBSERVED_MINIMUM_MET"
			}
		}
	}
	// The expensive report and policy reads run outside the registry lock.
	// Check the revision before returning a coherent observation.
	e = r.checkRetentionRevision(ctx, state.Revision)
	if e != nil {
		return RetentionCoverage{}, e
	}
	out.EvaluatedUnix = time.Now().Unix()
	if !safe(out.RegistryRevision) || !safe(out.Epoch) || out.RegistryRevision == 0 || out.Epoch == 0 ||
		!validTime(out.EvaluatedUnix) || out.EvaluatedUnix < now.Unix() || expiresUnix != 0 && out.EvaluatedUnix >= expiresUnix {
		return RetentionCoverage{}, ErrUnavailable
	}
	return out, nil
}

// Retention previews and unsigned drafts require a settled, currently active
// policy. Registration and dispatch have separate admission rules.
func (r *Registry) retentionWitnessPolicy(ctx context.Context, s registryState, node, domain string, now time.Time) (coveragePolicy, bool) {
	p, err := r.coveragePolicy(ctx, s, node, domain, now)
	return p, err == nil && p.enrollment.Class == "trusted" && p.cfg.Active(now) == nil &&
		slices.Contains(p.domain.Placement.Holders, node)
}

type retentionWindow struct {
	cutoff        int64
	expiresUnix   int64
	maxAgeSeconds int64
}

func (r *Registry) retentionReport(ctx context.Context, s registryState, node, domain string, now time.Time, maxAge time.Duration) (Report, reportPointer, retentionWindow, bool) {
	p, ok := r.retentionWitnessPolicy(ctx, s, node, domain, now)
	if !ok {
		return Report{}, reportPointer{}, retentionWindow{}, false
	}
	if seconds := p.domain.PeerReadbackMaxAgeSeconds; seconds > 0 {
		maxAge = min(maxAge, time.Duration(seconds)*time.Second)
	}
	report, pointer, cutoff, ok := r.retainedHolderReport(s, p.enrollment, p.cfg, p.domain, now, maxAge)
	cutoff = max(cutoff, p.enrollment.NotBefore)
	if !ok || report.ObservedUnix < cutoff {
		return Report{}, reportPointer{}, retentionWindow{}, false
	}
	// Age limits include the cutoff second. Enrollment and domain deadlines
	// are already exclusive, and the domain cannot outlive its configuration.
	age := int64(maxAge / time.Second)
	until := min(p.enrollment.ExpiresUnix, p.cfg.DomainDeadlineUnix(domain), report.ObservedUnix+age+1)
	return report, pointer, retentionWindow{cutoff: cutoff, expiresUnix: until, maxAgeSeconds: age}, true
}

func (r *Registry) retainedHolderReport(s registryState, enrollment Enrollment, cfg control.Config, d control.Domain, now time.Time, maxAge time.Duration) (Report, reportPointer, int64, bool) {
	report, pointer, e := r.readReport(s, enrollment.Node, d.Trust.Domain)
	cutoff := now.Unix() - int64(maxAge/time.Second)
	if e != nil || report.Tenant != enrollment.Tenant || report.EnrollmentRevision != enrollment.Revision || report.ObservedUnix < cutoff || report.ObservedUnix > now.Unix() || report.InventoryState != "OBSERVED" || cfg.Revision != report.ConfigurationRevision || report.ObservedUnix < cfg.NotBefore {
		return Report{}, reportPointer{}, 0, false
	}
	if d.PeerReadbackMaxAgeSeconds > 0 {
		cutoff = max(cutoff, now.Unix()-d.PeerReadbackMaxAgeSeconds)
	}
	return report, pointer, max(cutoff, cfg.NotBefore), true
}

func (r *Registry) retentionHolder(ctx context.Context, s registryState, node, domain string, fence domainFence, now time.Time) (Enrollment, control.Config, control.Domain, bool) {
	enrollment, e := VerifyEnrollment(s.Enrollments[node], r.owner)
	admission, allowed := enrollment.Domain(domain)
	if e != nil || !allowed || enrollment.Class != "trusted" || !enrollment.Active(now) || enrollment.Tenant != fence.Tenant || admission.Repository != fence.Repository || admission.Epoch != fence.Epoch {
		return enrollment, control.Config{}, control.Domain{}, false
	}
	cfg, _, e := r.configuration(ctx, s, node)
	d, present := cfg.DomainByID(domain)
	configuredNode, known := cfg.NodeByID(node)
	ok := e == nil && present && known && configuredNode.Class == "trusted" && cfg.Active(now) == nil &&
		d.Trust.Repository == fence.Repository && d.Trust.Epoch == fence.Epoch && slices.Contains(d.Placement.Holders, node)
	return enrollment, cfg, d, ok
}

func (r *Registry) retentionState(ctx context.Context) (registryState, error) {
	var state registryState
	e := r.store.WithLock(ctx, func() error {
		if e := r.check(ctx); e != nil {
			return e
		}
		var e error
		state, e = r.load()
		return e
	})
	return state, e
}

func (r *Registry) checkRetentionRevision(ctx context.Context, revision uint64) error {
	current, e := r.retentionState(ctx)
	if e != nil {
		return e
	}
	if current.Revision != revision {
		return ErrConflict
	}
	return nil
}
