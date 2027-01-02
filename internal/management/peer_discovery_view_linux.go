package management

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

type PeerDiscoveryView struct {
	PeerDiscoveryObservation
	Peer string `json:"peer"`
	Mode string `json:"mode"`
}

// Only the executor's signed replication rules delegate discovery. VerifyReport
// already checked that the observations have unique, strictly ordered IDs.
func peerDiscoveryRules(cfg control.Config, report Report) (map[string]control.Replication, bool) {
	d, ok := cfg.DomainByID(report.Domain)
	if !ok || cfg.Node != report.Node || cfg.Revision != report.ConfigurationRevision {
		return nil, false
	}
	rules := make(map[string]control.Replication)
	for _, rule := range cfg.Replication {
		if rule.Domain == report.Domain && rule.Executor() == report.Node {
			rules[rule.ID(d.Trust)] = rule
		}
	}
	if len(rules) == 0 {
		return nil, false
	}
	if report.PeerDiscoveryState == "UNAVAILABLE" {
		return rules, true
	}
	if len(report.PeerDiscovery) != len(rules) {
		return nil, false
	}
	for _, row := range report.PeerDiscovery {
		if _, ok := rules[row.RuleID]; !ok {
			return nil, false
		}
	}
	return rules, true
}

// A stale but still bound report can describe historical checks. Never infer
// routes from a newer configuration, or return a subset when one peer fails
// authorization. The rest of the report remains readable without this view.
func (r *Registry) peerDiscoveryView(ctx context.Context, s registryState, report Report) []PeerDiscoveryView {
	if report.PeerDiscoveryState != "OBSERVED" || s.Configurations[report.Node].Revision != report.ConfigurationRevision {
		return nil
	}
	now := time.Now()
	p, err := r.coveragePolicy(ctx, s, report.Node, report.Domain, now)
	if err != nil || p.enrollment.Tenant != report.Tenant || p.enrollment.Revision != report.EnrollmentRevision ||
		report.ObservedUnix < p.cfg.NotBefore {
		return nil
	}
	rules, ok := peerDiscoveryRules(p.cfg, report)
	if !ok {
		return nil
	}
	until := min(p.enrollment.ExpiresUnix, p.cfg.DomainDeadlineUnix(report.Domain))
	peers := make(map[string]bool)
	rows := make([]PeerDiscoveryView, 0, len(report.PeerDiscovery))
	for _, row := range report.PeerDiscovery {
		if ctx.Err() != nil {
			return nil
		}
		rule := rules[row.RuleID]
		peer := rule.Peer()
		if !peers[peer] {
			member, known := p.cfg.NodeByID(peer)
			enrollment, err := VerifyEnrollment(s.Enrollments[peer], r.owner)
			domain, admitted := enrollment.Domain(report.Domain)
			if err != nil || !known || enrollment.Node != peer || enrollment.Class != member.Class ||
				enrollment.Tenant != report.Tenant || !enrollment.Active(now) || !admitted ||
				!reportDomainCurrent(s, report.Tenant, domain) {
				return nil
			}
			until = min(until, enrollment.ExpiresUnix)
			peers[peer] = true
		}
		rows = append(rows, PeerDiscoveryView{PeerDiscoveryObservation: row, Peer: peer, Mode: rule.Mode})
	}
	// Check pending changes once for the whole peer set.
	for id, op := range s.Operations {
		if ctx.Err() != nil {
			return nil
		}
		if op.Receipt.State == "ADMITTED" && !resolved(s, id) {
			next, err := VerifyEnrollment(op.Document, r.owner)
			if err != nil || peers[next.Node] {
				return nil
			}
		}
	}
	if time.Now().Unix() >= until {
		return nil
	}
	return rows
}
