package management

import (
	"maps"
	"slices"
	"strconv"

	"github.com/nd4y/outpost/internal/control"
)

// Replication grants discovery of retained generations, not one known catalog.
// Keep the v1 before/after arrays and encode counters without JS precision loss.
func replicationFields(r control.Replication) []string {
	if r.Domain == "" {
		return []string{}
	}
	return []string{
		"mode=" + r.Mode,
		"from=" + r.From,
		"to=" + r.To,
		"epoch=" + strconv.FormatUint(r.Epoch, 10),
		"peerRevision=" + strconv.FormatUint(r.PeerRevision, 10),
		"repair=" + strconv.FormatBool(r.Repair),
		"scope=RETAINED_COMPLETE",
		"estimatedBytes=UNKNOWN",
	}
}

// Pair rules by the unique route in a verified config. The returned
// domain slices also keep the authority comparison independent of rule order.
func (p *Preview) addReplication(domain string, before, after []control.Replication) ([]control.Replication, []control.Replication) {
	routes := make(map[string][2]control.Replication)
	for side, rules := range [][]control.Replication{before, after} {
		for _, rule := range rules {
			if rule.Domain != domain {
				continue
			}
			key := rule.From + "/" + rule.To + "/" + rule.Mode
			pair := routes[key]
			pair[side] = rule
			routes[key] = pair
		}
	}
	var old, next []control.Replication
	for _, key := range slices.Sorted(maps.Keys(routes)) {
		pair := routes[key]
		a, b := pair[0], pair[1]
		if a.Domain != "" {
			old = append(old, a)
		}
		if b.Domain != "" {
			next = append(next, b)
		}
		if a != b {
			p.Changes = append(p.Changes, Change{
				Kind: "REPLICATION", Domain: domain,
				Before: replicationFields(a), After: replicationFields(b),
			})
		}
	}
	return old, next
}
