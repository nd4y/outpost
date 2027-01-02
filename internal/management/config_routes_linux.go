package management

import (
	"maps"
	"slices"
	"strings"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
)

const RoutePermissionPreviewFormat = "outpost-management-route-permissions-1"

type RoutePermissionPreview struct {
	Format            string   `json:"format"`
	Node              string   `json:"node"`
	CurrentRevision   uint64   `json:"currentRevision"`
	CandidateRevision uint64   `json:"candidateRevision"`
	CandidateDigest   string   `json:"candidateDigest"`
	Domain            string   `json:"domain"`
	Changes           []Change `json:"changes"`
}

// Use the very same authorized documents as the ROUTE digest comparison.
// One domain has at most 512 peer and 512 cloud routes on either side.
func (d *configPreviewDetails) describeRoutes(preview Preview, before, after control.Config) error {
	for _, change := range preview.Changes {
		if change.Kind == "ROUTE" && change.Domain == d.routeDomain {
			old, _ := before.DomainByID(d.routeDomain)
			next, _ := after.DomainByID(d.routeDomain)
			d.routePermissions = routePermissions(d.routeDomain, old.Placement, next.Placement)
			return nil
		}
	}
	return ErrDenied
}

// Each verified placement contains a route at most once. Cancel matches across
// the two sides without sorting the signed edges or changing route preference.
func routePermissions(domain string, before, after policy.Placement) []Change {
	delta := make(map[string]Change)
	record := func(granted bool, kind string, fields ...string) {
		key := kind + "/" + strings.Join(fields, "/")
		if _, ok := delta[key]; ok {
			delete(delta, key)
			return
		}
		change := Change{Kind: kind, Domain: domain, Before: fields, After: []string{}}
		if granted {
			change.Before, change.After = change.After, change.Before
		}
		delta[key] = change
	}
	for side, placement := range []policy.Placement{before, after} {
		for _, edge := range placement.Edges {
			record(side == 1, "PEER_ROUTE", "mode="+edge.Mode, "from="+edge.From, "to="+edge.To)
		}
		for _, edge := range placement.CloudEdges {
			record(side == 1, "CLOUD_ROUTE", "node="+edge.Node, "target="+edge.Target)
		}
	}
	changes := make([]Change, 0, len(delta))
	for _, key := range slices.Sorted(maps.Keys(delta)) {
		changes = append(changes, delta[key])
	}
	return changes
}
