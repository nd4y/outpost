package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManagementPreviewRoutePermissions(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	cfg := domainPolicyFixture(t, h)
	// Keep the same holders, transit, targets and second domain in every
	// candidate. No capture grant or replication job implies these routes.
	cfg.Ingress = nil
	cfg.Revision++
	p := &cfg.Domains[0].Placement
	domain, target := p.Domain, p.Targets[0]
	a, b := min(cfg.Node, p.Transit[0]), max(cfg.Node, p.Transit[0])
	extra := cfg.Targets[0]
	extra.Profile.Endpoint = "https://other.invalid"
	extra.ID = extra.Profile.ID()
	cfg.Targets = append(cfg.Targets, extra)
	p.Targets = append(p.Targets, extra.ID)
	push := policy.Edge{Mode: "push", From: a, To: b}
	stable := policy.Edge{Mode: "pull", From: b, To: a}
	cloud := policy.CloudEdge{Node: a, Target: target}
	keep := policy.CloudEdge{Node: b, Target: extra.ID}
	p.Edges, p.CloudEdges = []policy.Edge{push, stable}, []policy.CloudEdge{cloud, keep}
	initial := configurationMutation(t, f, cfg, "routes-initial", cfg.Revision-1)
	initial.PreviewDigest = storage.Hash(initial.Document)
	_, err := f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, cfg.Node, initial)
	must(t, err)

	cfg.Revision++
	hashes := func() []string {
		return stringsCopy([]string{configDigest(p.Edges[0]), configDigest(p.Edges[1]),
			configDigest(p.CloudEdges[0]), configDigest(p.CloudEdges[1])})
	}
	old := hashes()
	path := h.base() + "/configuration/preview"
	query := "?routeDomain=" + domain
	check := func(name string, want ...Change) {
		t.Helper()
		input := configurationMutation(t, f, cfg, name, cfg.Revision-1)
		status, raw := h.request(t, h.owner, "POST", path, input)
		if status != 200 || bytes.Contains(raw, []byte("https://")) || bytes.Contains(raw, []byte(cfg.Targets[1].ID)) {
			t.Fatalf("%s: unavailable or unrelated route information", name)
		}
		var got Preview
		must(t, json.Unmarshal(raw, &got))
		if got.CandidateDigest != storage.Hash(input.Document) || !slices.Equal(got.ChangedDomains, []string{domain}) || len(got.Changes) == 0 {
			t.Fatalf("%s: wrong domain or candidate", name)
		}
		// The signed order still affects authority and route preference.
		last := got.Changes[len(got.Changes)-1]
		if last.Kind != "AUTHORITY" || last.Domain != domain || len(last.Before) != 1 || len(last.After) != 1 || last.Before[0] == last.After[0] {
			t.Fatalf("%s: missing authority change", name)
		}
		status, raw = h.request(t, h.owner, "POST", path+query, input)
		if len(want) == 0 {
			if len(got.Changes) != 1 || status != 403 || bytes.Contains(raw, []byte(domain)) {
				t.Fatal("reordering alone disclosed a permission change")
			}
			return
		}
		if len(got.Changes) != 2 || !reflect.DeepEqual(got.Changes[0], Change{"ROUTE", domain, old, hashes()}) {
			t.Fatalf("%s: legacy preview no longer contains just route hashes and authority", name)
		}
		expected, err := json.Marshal(RoutePermissionPreview{
			Format: "outpost-management-route-permissions-1", Node: cfg.Node,
			CurrentRevision: cfg.Revision - 1, CandidateRevision: cfg.Revision,
			CandidateDigest: got.CandidateDigest, Domain: domain, Changes: want,
		})
		must(t, err)
		if status != 200 || !bytes.Equal(bytes.TrimSpace(raw), expected) {
			t.Fatalf("%s: wrong permissions, order, candidate or disclosure", name)
		}
	}
	slices.Reverse(p.Edges)
	slices.Reverse(p.CloudEdges)
	check("reorder")
	removePush := Change{"PEER_ROUTE", domain, []string{"mode=push", "from=" + a, "to=" + b}, []string{}}
	p.Edges[1] = policy.Edge{Mode: "push", From: b, To: a}
	check("reverse", removePush, Change{"PEER_ROUTE", domain, []string{}, []string{"mode=push", "from=" + b, "to=" + a}})
	p.Edges[1] = push
	p.CloudEdges[1].Node = b
	removeCloud := Change{"CLOUD_ROUTE", domain, []string{"node=" + a, "target=" + target}, []string{}}
	grantCloud := Change{"CLOUD_ROUTE", domain, []string{}, []string{"node=" + b, "target=" + target}}
	check("move-cloud", removeCloud, grantCloud)
	p.Edges[1].Mode = "pull"
	check("move-cloud-and-pull", removeCloud, grantCloud,
		Change{"PEER_ROUTE", domain, []string{}, []string{"mode=pull", "from=" + a, "to=" + b}}, removePush)

	input := configurationMutation(t, f, cfg, "routes-restricted", cfg.Revision-1)
	scoped := f.p
	scoped.Scopes = []Scope{{Tenant: f.e.Tenant, Domain: cfg.Domains[1].Trust.Domain}}
	details := &configPreviewDetails{routeDomain: domain}
	_, err = f.r.previewConfiguration(t.Context(), scoped, f.e.Tenant, cfg.Node, input, 0, details)
	if !errors.Is(err, ErrDenied) || len(details.routePermissions) != 0 {
		t.Fatal("exposed routes outside the owner's scope")
	}
	refuse := func(client *http.Client, suffix string, expected int) {
		t.Helper()
		status, raw := h.request(t, client, "POST", path+suffix, input)
		if status != expected || bytes.Contains(raw, []byte(domain)) || bytes.Contains(raw, []byte("changes")) {
			t.Fatalf("unsafe or unexpected route refusal: %d", status)
		}
	}
	refuse(h.viewer, query, 403)
	refuse(h.owner, "?routeDomain="+cfg.Domains[1].Trust.Domain, 403)
	refuse(h.owner, "?routeDomain="+id("unknown"), 403)
	refuse(h.owner, "?routeDomain=", 400)
	refuse(h.owner, query+"&routeDomain="+domain, 400)
	refuse(h.owner, query+"&include=declared-upload-volume", 400)
	input.Expected--
	refuse(h.owner, query, 409)
}
