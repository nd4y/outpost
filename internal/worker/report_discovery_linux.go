package worker

import (
	"context"
	"sort"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
)

// The journal also contains upload routes and other domains. Only the signed
// rules for this executor define the complete set to read, even with no jobs.
func (w *Worker) peerDiscoverySnapshot(ctx context.Context, cfg control.Config, d control.Domain) (string, []management.PeerDiscoveryObservation) {
	var ids []string
	for _, rule := range cfg.Replication {
		if rule.Domain == d.Trust.Domain && rule.Executor() == w.node {
			ids = append(ids, rule.ID(d.Trust))
		}
	}
	if len(ids) == 0 {
		return "", nil
	}
	status, err := w.DiscoveryStatus(ctx)
	if err != nil || status.Revision != cfg.Revision {
		return "UNAVAILABLE", nil
	}
	sort.Strings(ids)
	rows := make([]management.PeerDiscoveryObservation, len(ids))
	now := time.Now().Unix()
	for i, id := range ids {
		route, ok := status.Routes[id]
		if !ok || i > 0 && ids[i-1] == id {
			return "UNAVAILABLE", nil
		}
		rows[i] = management.PeerDiscoveryObservation{
			RuleID: id, Phase: route.Phase, Generations: route.Generations,
			CheckedUnix: route.CheckedUnix, ErrorCode: route.ErrorCode,
		}
		if !rows[i].Valid(now) {
			return "UNAVAILABLE", nil
		}
	}
	return "OBSERVED", rows
}
