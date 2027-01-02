package management

import (
	"context"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

const externalHistoryViewFormat = "outpost-management-report-view-10"

// A retained upload receipt can outlive its placement. Only scheduled
// observations must belong to this node's configured audit targets.
func (report Report) allowedHistoryTargets(cfg control.Config) bool {
	d, ok := cfg.DomainByID(report.Domain)
	if !ok || cfg.Node != report.Node || cfg.Revision != report.ConfigurationRevision {
		return false
	}
	for _, c := range report.ExternalCopies {
		if c.Audit != nil && !d.Placement.PermitsCloud(report.Node, c.Target) {
			return false
		}
	}
	return true
}

// Use only the observer's own complete inventory, ordered by generation
// sequence rather than report sequence, array position or upload time.
func (report Report) recentAuditGenerations(limit int) map[string]bool {
	if report.InventoryState != "OBSERVED" || limit < 2 || limit > 16 {
		return nil
	}
	var complete []uint64
	local := make(map[uint64]string)
	for _, g := range report.Generations {
		if g.Target != report.Node || g.Status != "COMPLETE" || g.MetadataState != "" {
			continue
		}
		if _, seen := local[g.Sequence]; seen {
			return nil
		}
		local[g.Sequence] = g.Generation
		complete = append(complete, g.Sequence)
	}
	slices.Sort(complete)
	recent := map[string]bool{}
	for _, seq := range complete[max(0, len(complete)-limit):] {
		recent[local[seq]] = true
	}
	return recent
}

// A previously unknown revision can become available after delivery. Recheck
// the binding before projecting the stored report as current.
func (r *Registry) externalHistoryCurrent(ctx context.Context, s registryState, report Report, now time.Time) bool {
	if s.Configurations[report.Node].Revision != report.ConfigurationRevision {
		return false
	}
	p, err := r.coveragePolicy(ctx, s, report.Node, report.Domain, now)
	if err != nil || p.enrollment.Revision != report.EnrollmentRevision || report.ObservedUnix < p.cfg.NotBefore ||
		!report.allowedHistoryTargets(p.cfg) {
		return false
	}
	recent := report.recentAuditGenerations(p.domain.ExternalAuditGenerations)
	deadline := p.cfg.DomainDeadlineUnix(report.Domain)
	start := max(p.enrollment.NotBefore, p.cfg.NotBefore)
	for _, c := range report.ExternalCopies {
		if a := c.Audit; a != nil && (!recent[c.Generation] || a.ObservedUnix < start ||
			a.ExpiresUnix > min(deadline, a.ObservedUnix+p.domain.ExternalAuditIntervalSeconds)) {
			return false
		}
	}
	return true
}
