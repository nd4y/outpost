package management

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/storage"
)

const GenerationCoverageFormat = "outpost-management-generation-coverage-1"

// GenerationCoverage uses exactly one signed configuration for the assignments.
// An observation is evidence at EvaluatedUnix, not authority to retire data.
type GenerationCoverage struct {
	Format                string                   `json:"format"`
	Tenant                string                   `json:"tenant"`
	Node                  string                   `json:"node"`
	Domain                string                   `json:"domain"`
	Repository            string                   `json:"repository"`
	WriterEpoch           uint64                   `json:"writerEpoch"`
	Generation            string                   `json:"generation"`
	ConfigurationRevision uint64                   `json:"configurationRevision"`
	ConfigurationDigest   string                   `json:"configurationDigest"`
	RegistryRevision      uint64                   `json:"registryRevision"`
	EvaluatedUnix         int64                    `json:"evaluatedUnix"`
	Assigned              int                      `json:"assigned"`
	Confirmed             int                      `json:"confirmed"`
	Items                 []GenerationCoverageItem `json:"items"`
}

type GenerationCoverageItem struct {
	Target       string `json:"target"`
	Class        string `json:"class"`
	State        string `json:"state"`
	Verification string `json:"verification"`
	Observer     string `json:"observer,omitempty"`
	ReportDigest string `json:"reportDigest,omitempty"`
	ObservedUnix int64  `json:"observedUnix,omitempty"`
	VerifiedUnix int64  `json:"verifiedUnix,omitempty"`
	ExpiresUnix  int64  `json:"expiresUnix,omitempty"`
}

type coveragePolicy struct {
	enrollment Enrollment
	cfg        control.Config
	domain     control.Domain
}

func (r *Registry) coveragePolicy(ctx context.Context, s registryState, node, domain string, now time.Time) (coveragePolicy, error) {
	fence := s.Domains[domain]
	enrollment, err := VerifyEnrollment(s.Enrollments[node], r.owner)
	admission, allowed := enrollment.Domain(domain)
	if err != nil || enrollment.Node != node || !enrollment.Active(now) || enrollment.Tenant != fence.Tenant ||
		!allowed || admission.Repository != fence.Repository || admission.Epoch != fence.Epoch {
		return coveragePolicy{}, ErrUnavailable
	}
	cfg, _, err := r.configuration(ctx, s, node)
	if err != nil {
		return coveragePolicy{}, err
	}
	member, known := cfg.NodeByID(node)
	d, present := cfg.DomainByID(domain)
	if !known || member.Class != enrollment.Class || !present || !cfg.DomainActive(domain, now) ||
		d.Trust.Repository != fence.Repository || d.Trust.Epoch != fence.Epoch {
		return coveragePolicy{}, ErrUnavailable
	}
	pending, err := r.pendingEnrollment(ctx, s, node)
	if err != nil {
		return coveragePolicy{}, err
	}
	if pending {
		return coveragePolicy{}, ErrConflict
	}
	for op, change := range s.ConfigOperations {
		if change.Node == node && change.Receipt.State == "ADMITTED" && !resolved(s, op) {
			return coveragePolicy{}, ErrConflict
		}
	}
	return coveragePolicy{enrollment, cfg, d}, nil
}

// Keep just the local evidence needed to compare catalog sequences across
// holders. Neither a report sequence nor an untrusted claim orders generations.
type coverageHolder struct {
	item            GenerationCoverageItem
	highestComplete uint64
	otherSequences  map[uint64]bool
}

type coverageIdentity struct {
	selected Generation
	conflict bool
}

func (h *coverageHolder) observe(report Report, digest, selected string, identity *coverageIdentity) {
	h.otherSequences = make(map[uint64]bool)
	for _, g := range report.Generations {
		if g.Target != report.Node {
			continue
		}
		if h.item.Class == "untrusted" {
			if g.Generation == selected && g.Status == "COMPLETE" && g.MetadataState == "" {
				h.item.State = "REPORTED_COMPLETE"
			}
			continue
		}
		if g.Generation != selected {
			h.otherSequences[g.Sequence] = true
			if g.Status == "COMPLETE" && g.MetadataState == "" {
				h.highestComplete = max(h.highestComplete, g.Sequence)
			}
			continue
		}
		h.item.State = g.Status
		if g.Status == "COMPLETE" {
			h.item.Verification, h.item.VerifiedUnix = g.Verification, g.VerifiedUnix
		}
		prior := identity.selected
		if prior.Sequence != 0 && (prior.Sequence != g.Sequence || prior.MetadataState == "" && g.MetadataState == "" &&
			(prior.CreatedUnix != g.CreatedUnix || prior.Objects != g.Objects)) {
			identity.conflict = true
		}
		if prior.Sequence == 0 || prior.MetadataState != "" {
			identity.selected = g
		}
	}
	h.item.Observer, h.item.ReportDigest, h.item.ObservedUnix = report.Node, digest, report.ObservedUnix
}

// GenerationCoverage evaluates the current placement at one registry revision.
// A missing or ineligible observer cannot remove a configured destination.
func (r *Registry) GenerationCoverage(ctx context.Context, p Principal, tenant, node, domain, generation string, maxAge time.Duration) (GenerationCoverage, error) {
	if !storage.ID(tenant) || !storage.ID(node) || !storage.ID(domain) || !storage.ID(generation) || maxAge < time.Second || maxAge > 24*time.Hour {
		return GenerationCoverage{}, ErrInvalid
	}
	if p.Validate() != nil || !p.Role("owner") || !p.Allows(tenant, domain) {
		return GenerationCoverage{}, ErrDenied
	}
	s, err := r.retentionState(ctx)
	if err != nil {
		return GenerationCoverage{}, err
	}
	fence := s.Domains[domain]
	if fence.Tenant != tenant {
		return GenerationCoverage{}, ErrUnavailable
	}
	now := time.Now()
	anchor, err := r.coveragePolicy(ctx, s, node, domain, now)
	if err != nil {
		return GenerationCoverage{}, err
	}
	out := GenerationCoverage{
		Format: GenerationCoverageFormat, Tenant: tenant, Node: node, Domain: domain,
		Repository: fence.Repository, WriterEpoch: fence.Epoch, Generation: generation,
		ConfigurationRevision: anchor.cfg.Revision, ConfigurationDigest: s.Configurations[node].Digest,
		RegistryRevision: s.Revision, EvaluatedUnix: now.Unix(),
	}
	placement := anchor.domain.Placement
	holders := make(map[string]*coverageHolder, len(placement.Holders))
	for _, id := range placement.Holders {
		member, _ := anchor.cfg.NodeByID(id) // Placement.Validate requires every holder to be known.
		holders[id] = &coverageHolder{item: GenerationCoverageItem{Target: id, Class: member.Class, State: "UNKNOWN", Verification: "NONE"}}
	}
	observers := map[string]bool{}
	for _, edge := range placement.CloudEdges {
		observers[edge.Node] = true
	}
	ext := externalCoverage{}
	var identity coverageIdentity
	trust := configDigest(anchor.domain.Trust)
	for _, member := range anchor.cfg.Nodes {
		if err := ctx.Err(); err != nil {
			return GenerationCoverage{}, err
		}
		h := holders[member.ID]
		cloud := member.Class == "trusted" && observers[member.ID]
		if h == nil && !cloud {
			continue
		}
		current := anchor
		if member.ID != node {
			var err error
			current, err = r.coveragePolicy(ctx, s, member.ID, domain, now)
			if err != nil || current.enrollment.Class != member.Class || configDigest(current.domain.Trust) != trust {
				continue
			}
		}
		report, pointer, cutoff, ok := r.retainedHolderReport(s, current.enrollment, current.cfg, current.domain, now, maxAge)
		if !ok || report.ObservedUnix < anchor.cfg.NotBefore {
			continue
		}
		if cloud {
			allowed := func(target string) bool {
				a, assigned := anchor.cfg.TargetByID(target)
				b, configured := current.cfg.TargetByID(target)
				return assigned && configured && a == b && placement.PermitsCloud(member.ID, target) &&
					current.domain.Placement.PermitsCloud(member.ID, target)
			}
			start := max(anchor.cfg.NotBefore, current.cfg.NotBefore, anchor.enrollment.NotBefore, current.enrollment.NotBefore)
			window := coverageAuditWindow{notBefore: start, deadline: current.cfg.DomainDeadlineUnix(domain),
				interval: current.domain.ExternalAuditIntervalSeconds, generations: current.domain.ExternalAuditGenerations}
			ext.observe(report, pointer.Digest, generation, now.Unix(), window, allowed)
		}
		if seconds := anchor.domain.PeerReadbackMaxAgeSeconds; seconds > 0 {
			cutoff = max(cutoff, now.Unix()-seconds)
		}
		if h != nil && slices.Contains(current.domain.Placement.Holders, member.ID) && report.ObservedUnix >= cutoff {
			h.observe(report, pointer.Digest, generation, &identity)
		}
	}

	sequence := identity.selected.Sequence
	for _, h := range holders {
		if h.otherSequences[sequence] {
			identity.conflict = true
		}
	}
	for _, h := range holders {
		item := h.item
		if item.Class == "trusted" {
			switch {
			case identity.conflict && (item.State != "UNKNOWN" || h.otherSequences[sequence]):
				item.State, item.Verification, item.VerifiedUnix = "CONFLICT", "NONE", 0
			case !identity.conflict && identity.selected.MetadataState == "" && item.State == "UNKNOWN" && h.highestComplete > 0 && h.highestComplete < sequence:
				item.State = "STALE"
			}
		}
		if item.State == "UNKNOWN" {
			item.Observer, item.ReportDigest, item.ObservedUnix = "", "", 0
		}
		out.Items = append(out.Items, item)
	}
	for _, target := range placement.Targets {
		item, ok := ext[target]
		if !ok {
			item = GenerationCoverageItem{Target: target, Class: "external", State: "UNKNOWN", Verification: "NONE"}
		} else if identity.conflict && item.State == "COMPLETE" {
			item = GenerationCoverageItem{Target: target, Class: "external", State: "CONFLICT", Verification: "NONE"}
		}
		out.Items = append(out.Items, item)
	}
	order := map[string]int{"trusted": 0, "untrusted": 1, "external": 2}
	slices.SortFunc(out.Items, func(a, b GenerationCoverageItem) int {
		return cmp.Or(cmp.Compare(order[a.Class], order[b.Class]), cmp.Compare(a.Target, b.Target))
	})
	out.Assigned = len(out.Items)
	for _, item := range out.Items {
		if item.State == "COMPLETE" {
			out.Confirmed++
		}
	}
	if err := r.checkRetentionRevision(ctx, s.Revision); err != nil {
		return GenerationCoverage{}, err
	}
	return out, nil
}
