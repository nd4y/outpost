package worker

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/telemetry"
)

// Use the original local scan times even when no transfer jobs were created.
// A partial scope must not hide an unavailable route behind a successful one.
func discoveryValues(cfg control.Config, domain string, s management.Snapshot, now time.Time) (*int64, *int64) {
	d, ok := cfg.DomainByID(domain)
	if !ok || cfg.Revision == 0 || cfg.Revision != s.ConfigurationRevision ||
		!cfg.DomainActive(domain, now) || s.ObservedUnix < cfg.NotBefore || s.ObservedUnix > now.Unix() ||
		s.PeerDiscoveryState != "OBSERVED" || len(s.PeerDiscovery) == 0 || len(s.PeerDiscovery) > 128 {
		return nil, nil
	}
	expected := make(map[string]bool, len(s.PeerDiscovery))
	for _, rule := range cfg.Replication {
		if rule.Domain == domain && rule.Executor() == cfg.Node {
			id := rule.ID(d.Trust)
			if expected[id] {
				return nil, nil
			}
			expected[id] = true
		}
	}
	if len(expected) != len(s.PeerDiscovery) {
		return nil, nil
	}
	oldest, unavailable := s.ObservedUnix, int64(0)
	last := ""
	for _, row := range s.PeerDiscovery {
		if row.RuleID <= last || !expected[row.RuleID] || !row.Valid(s.ObservedUnix) {
			return nil, nil
		}
		switch row.Phase {
		case "DISCOVERED":
		case "RETRY_WAIT", "BLOCKED":
			unavailable++
		default:
			return nil, nil
		}
		oldest = min(oldest, row.CheckedUnix)
		last = row.RuleID
	}
	return &oldest, &unavailable
}

// ManagementSnapshot can retain historical observations after expiry. Only
// recheck the signed local policy here, never poll the peer for telemetry.
func (w *Worker) appendPeerDiscoveryMetrics(ctx context.Context, domain string, s management.Snapshot, r *telemetry.Record) {
	var oldest, unavailable *int64
	if r.ObservedUnix == s.ObservedUnix && s.PeerDiscoveryState == "OBSERVED" {
		if raw, err := w.cache.Raw(ctx); err == nil {
			if cfg, err := w.cache.Verify(raw); err == nil && cfg.Node == w.node {
				oldest, unavailable = discoveryValues(cfg, domain, s, time.Now())
			}
		}
	}
	r.Metrics = append(r.Metrics,
		telemetry.Metric{Name: telemetry.PeerDiscoveryOldestCheck, Value: oldest},
		telemetry.Metric{Name: telemetry.PeerDiscoveryUnavailableRoutes, Value: unavailable})
}
