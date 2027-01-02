package worker

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerAdmissionUsesDurablePolicyBeforeViewRefresh(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	holder, oldPeer, newPeer := f.nodes[0], f.nodes[1], f.nodes[2]
	trust := f.domain.Trust
	httpServer, err := holder.HTTPServer()
	must(t, err)
	server := httptest.NewUnstartedServer(httpServer.Handler)
	server.TLS = httpServer.TLSConfig
	server.StartTLS()
	t.Cleanup(server.Close)

	base := f.cfg
	base.Node = holder.node
	base.Nodes[0].Endpoint = server.URL
	policyFor := func(to string, revision uint64) (control.Config, control.Replication) {
		domain := f.domain
		domain.Placement.Edges = []policy.Edge{{From: holder.node, To: to, Mode: "pull"}}
		rule := control.Replication{
			Domain: trust.Domain, From: holder.node, To: to, Mode: "pull", Epoch: revision, PeerRevision: revision,
		}
		config := base
		config.Revision, config.Domains, config.Replication = revision, []control.Domain{domain}, []control.Replication{rule}
		return config, rule
	}
	first, oldRule := policyFor(oldPeer.node, 1)
	second, newRule := policyFor(newPeer.node, 2)
	raw, err := control.Sign(first, f.owner)
	must(t, err)
	must(t, holder.Accept(ctx, raw))
	// Start and stop explicitly. No Run loop can refresh the in-memory view
	// when the second handle commits its signed policy.
	first, err = holder.cache.CurrentNow(ctx)
	must(t, err)
	active, err := holder.start(ctx, first)
	must(t, err)
	t.Cleanup(func() { must(t, holder.stop(active)) })
	catalog, err := active.domains[trust.Domain].replica.Catalog(ctx, f.generation)
	must(t, err)
	if len(catalog) == 0 || storage.Hash(catalog) != f.generation {
		t.Fatal("fixture did not open the retained generation")
	}

	probeFrom := func(node *Worker, rule control.Replication) func(string, string) (int, []byte) {
		t.Helper()
		client, _, err := peer.AuthenticatedHTTP(server.URL, node.cert, f.ca.pool, node.node, holder.node,
			peer.Limits{Concurrency: 1, Attempts: 1, Timeout: 5 * time.Second})
		must(t, err)
		t.Cleanup(client.CloseIdleConnections)
		job := rule.Job(trust, f.generation)
		return func(method, resource string) (int, []byte) {
			t.Helper()
			route := "/v1/" + trust.Domain + "/generations/" + f.generation + "/" + resource
			if resource == "inventory" {
				route = "/v1/" + trust.Domain + "/inventory"
			}
			req, err := http.NewRequestWithContext(ctx, method, server.URL+route, nil)
			must(t, err)
			req.Header.Set("Outpost-Required-Revision", strconv.FormatUint(rule.PeerRevision, 10))
			if resource == "inventory" {
				req.Header.Set("Outpost-Replication", rule.ID(trust))
			} else {
				req.Header.Set("Outpost-Operation", job.Operation)
				req.Header.Set("Outpost-Mode", job.Kind)
			}
			response, err := client.Do(req)
			must(t, err)
			defer response.Body.Close()
			data, err := io.ReadAll(io.LimitReader(response.Body, generation.MaxCatalog+1))
			must(t, err)
			return response.StatusCode, data
		}
	}
	oldProbe, newProbe := probeFrom(oldPeer, oldRule), probeFrom(newPeer, newRule)
	readable := func(probe func(string, string) (int, []byte), rule control.Replication) {
		t.Helper()
		if code, _ := probe(http.MethodPost, "lease"); code != http.StatusOK {
			t.Fatalf("authorized lease denied: HTTP %d", code)
		}
		if code, data := probe(http.MethodGet, "catalog"); code != http.StatusOK || !bytes.Equal(data, catalog) {
			t.Fatalf("authorized catalog did not match the retained generation: HTTP %d", code)
		}
		var list inventoryReply
		if code, data := probe(http.MethodGet, "inventory"); code != http.StatusOK ||
			storage.Decode(data, &list, maxInventory) != nil || list.Format != inventoryFormat ||
			list.Domain != trust.Domain || list.Repository != trust.Repository || list.Epoch != trust.Epoch ||
			list.Rule != rule.ID(trust) || len(list.Generations) != 1 ||
			list.Generations[0] != (generation.InventoryEntry{Generation: f.generation, Sequence: 1}) {
			t.Fatalf("authorized inventory did not match the retained generation: HTTP %d", code)
		}
	}
	denied := func(method, resource string) {
		t.Helper()
		code, data := oldProbe(method, resource)
		if (code != http.StatusForbidden && code != http.StatusServiceUnavailable) ||
			len(data) > 256 || bytes.Contains(data, []byte(f.generation)) {
			t.Errorf("revoked %s %s was allowed or exposed data: HTTP %d, %d bytes", method, resource, code, len(data))
		}
	}
	readable(oldProbe, oldRule)

	updater, err := Open(Options{
		Directory: holder.dir, Node: holder.node, Owner: holder.owner, Certificate: holder.cert, Roots: f.ca.pool,
	})
	must(t, err)
	t.Cleanup(func() { must(t, updater.Close()) })
	raw, err = control.Sign(second, f.owner)
	must(t, err)
	must(t, updater.Accept(ctx, raw))
	durable, err := holder.cache.Raw(ctx)
	must(t, err)
	if !bytes.Equal(durable, raw) {
		t.Fatal("separate handle did not commit the replacement policy")
	}
	holder.mu.Lock()
	stillFirst := holder.active == active && active.cfg.Revision == 1
	holder.mu.Unlock()
	if !stillFirst {
		t.Fatal("the test did not preserve the old serving view after the durable update")
	}

	denied(http.MethodPost, "lease")
	denied(http.MethodGet, "catalog")
	denied(http.MethodGet, "inventory")

	err = holder.stop(active)
	active = nil
	must(t, err)
	second, err = holder.cache.CurrentNow(ctx)
	must(t, err)
	active, err = holder.start(ctx, second)
	must(t, err)
	readable(newProbe, newRule)
	denied(http.MethodGet, "catalog")
	denied(http.MethodGet, "inventory")
}
