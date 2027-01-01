package management

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

type schedulePair struct {
	client             *http.Client
	key                ed25519.PrivateKey
	source             Enrollment
	node, domain, path string
	input              SourceScheduleControl
}

func installSchedulePair(t *testing.T, f *fixture, source, receiver *http.Client, domain string, interval int64) schedulePair {
	t.Helper()
	key := func(c *http.Client) ed25519.PrivateKey {
		return c.Transport.(*http.Transport).TLSClientConfig.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	}
	scope := DomainAdmission{Domain: domain, Repository: id("repository/" + domain), Epoch: 1}
	enroll := func(c *http.Client) Enrollment {
		t.Helper()
		e := f.e
		e.PublicKey = key(c).Public().(ed25519.PublicKey)
		e.Node, e.Domains = identity(e.PublicKey), []DomainAdmission{scope}
		raw, err := SignEnrollment(e, f.owner)
		must(t, err)
		_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("enroll/"+e.Node), "INITIAL_ENROLLMENT", raw, 0)
		must(t, err)
		return e
	}
	src, dst := enroll(source), enroll(receiver)
	cfg := configFixture(t, f)
	cfg.Node, cfg.Nodes[0].ID = dst.Node, dst.Node
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: src.Node, Class: "trusted", Endpoint: "https://source.invalid"})
	d := &cfg.Domains[0]
	d.Trust.Domain, d.Trust.Repository = domain, scope.Repository
	d.Placement.Domain, d.Placement.Holders, d.Placement.Transit = domain, []string{dst.Node}, []string{src.Node}
	d.Placement.Edges = []policy.Edge{{From: src.Node, To: dst.Node, Mode: "push"}}
	grant := ingress.Authority{Format: ingress.AuthorityFormat, Tenant: src.Tenant, Profile: id("shared profile"),
		Source: src.Node, Ingress: dst.Node, Revision: cfg.Revision, NotBefore: cfg.NotBefore,
		ExpiresUnix: cfg.ExpiresUnix, Trust: d.Trust, MaxObjects: 128, MaxBytes: 64 << 20}
	raw, err := ingress.SignAuthority(grant, f.owner)
	must(t, err)
	cfg.Ingress = []json.RawMessage{raw}
	mutation := configurationMutation(t, f, cfg, "policy/"+domain, 0)
	preview, err := f.r.PreviewConfiguration(t.Context(), f.p, src.Tenant, dst.Node, mutation)
	must(t, err)
	mutation.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(t.Context(), f.p, src.Tenant, dst.Node, mutation)
	must(t, err)
	return schedulePair{client: source, key: key(source), source: src, node: dst.Node, domain: domain,
		path: "/api/v1/tenants/" + src.Tenant + "/nodes/" + dst.Node + "/domains/" + domain + "/source-schedule",
		input: SourceScheduleControl{Format: "outpost-source-schedule-control-1", OperationID: id("order/" + domain),
			Source: src.Node, Profile: grant.Profile, ConfigurationDigest: storage.Hash(mutation.Document),
			Enabled: true, IntervalMinutes: interval}}
}

func TestSourceScheduleHTTPIndependentPairs(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	tlsConfig := h.server.TLS.Clone()
	h.server.Close()
	// Reuse four distinct client certificates. Only the owner has a static
	// role in this service. All four nodes must pass enrollment checks.
	a := installSchedulePair(t, h.f, h.unknown, h.node, id("domain"), 15)
	c := installSchedulePair(t, h.f, h.operator, h.recovery, id("second-domain"), 30)
	start := func() {
		t.Helper()
		handler, err := Handler(h.f.r, HTTPOptions{Principals: []Principal{h.f.p},
			Relays: map[string][]string{a.source.Node: {a.node}, c.source.Node: {c.node}},
			Origin: "https://management.invalid", Concurrency: 2, Timeout: 2 * time.Second, ReportMaxAge: time.Minute})
		must(t, err)
		server := httptest.NewUnstartedServer(handler)
		server.TLS = tlsConfig.Clone()
		server.StartTLS()
		t.Cleanup(server.Close)
		h.server, h.handler = server, handler
	}
	restart := func() {
		t.Helper()
		h.server.Close()
		h.f.reopen(t)
		start()
	}
	start()
	send := func(client *http.Client, method, path string, body any, want int) []byte {
		t.Helper()
		return observationRequest(t, h, client, method, path, body, want)
	}
	service := identity(h.f.options.Signer.Public().(ed25519.PublicKey))
	issue := func(p schedulePair) SourceScheduleStatus {
		t.Helper()
		var v SourceScheduleStatus
		must(t, json.Unmarshal(send(h.owner, "POST", p.path, p.input, 200), &v))
		var delivery struct{ Document []byte }
		must(t, json.Unmarshal(send(p.client, "GET", p.path+"/assignment", nil, 200), &delivery))
		order, err := sourceorder.VerifyOrder(delivery.Document, service)
		must(t, err)
		if v.Phase != "PENDING" || v.Service != service || v.Revision != p.input.ExpectedRevision+1 ||
			v.OrderDigest != storage.Hash(delivery.Document) || v.OperationID != p.input.OperationID ||
			order.Actor != h.f.p.Actor || order.Tenant != p.source.Tenant || order.Node != p.node ||
			order.Source != p.source.Node || order.Domain != p.domain || order.Profile != p.input.Profile ||
			order.OperationID != v.OperationID || order.Revision != v.Revision ||
			order.ConfigurationDigest != p.input.ConfigurationDigest || order.IntervalMinutes != p.input.IntervalMinutes ||
			order.Enabled != p.input.Enabled {
			t.Fatal("signed order does not belong to this issuer, pair and revision")
		}
		return v
	}
	for _, p := range []schedulePair{a, c} {
		raw := send(p.client, "GET", "/v1/config/"+p.node, nil, 200)
		cfg, err := control.Verify(raw, h.f.options.Owner, p.node)
		must(t, err)
		if storage.Hash(raw) != p.input.ConfigurationDigest || len(cfg.Domains) != 1 || cfg.Domains[0].Trust.Domain != p.domain {
			t.Fatal("relay delivered the wrong receiver policy")
		}
		send(p.client, "POST", p.path, p.input, 403)
	}
	send(a.client, "GET", "/v1/config/"+c.node, nil, 403)
	send(c.client, "GET", a.path+"/assignment", nil, 403)
	first := issue(a)
	collision := c.input
	collision.OperationID = a.input.OperationID
	send(h.owner, "POST", c.path, collision, 409)
	second := issue(c)
	if first.Profile != second.Profile || first.Revision != 1 || second.Revision != 1 || first.OrderDigest == second.OrderDigest {
		t.Fatal("profiles did not start independent revision chains")
	}

	receipt := func(p schedulePair, v SourceScheduleStatus) map[string]any {
		t.Helper()
		raw, err := sourceorder.SignReceipt(sourceorder.Receipt{Tenant: v.Tenant, Node: v.Node, Domain: v.Domain,
			Source: v.Source, Profile: v.Profile, OperationID: v.OperationID, Revision: v.Revision,
			OrderDigest: v.OrderDigest, LocalRevision: v.Revision + 1, AppliedUnix: v.IssuedUnix}, p.key)
		must(t, err)
		return map[string]any{"format": "outpost-source-assignment-ack-1", "document": raw}
	}
	ackA, ackC := receipt(a, first), receipt(c, second)
	send(a.client, "PUT", c.path+"/receipt", ackA, 403)
	send(c.client, "PUT", c.path+"/receipt", ackA, 409)
	// Even with A's exact operation, revision and digest, C cannot sign for A.
	foreign := first
	foreign.Source = c.source.Node
	send(a.client, "PUT", a.path+"/receipt", receipt(c, foreign), 403)
	send(a.client, "PUT", a.path+"/receipt", ackA, 200)
	send(c.client, "PUT", c.path+"/receipt", ackC, 200)
	observe := func(p schedulePair, v SourceScheduleStatus, hold bool) []byte {
		t.Helper()
		o := sourceorder.Observation{Tenant: v.Tenant, Node: v.Node, Domain: v.Domain, Source: v.Source,
			Profile: v.Profile, OperationID: v.OperationID, Revision: v.Revision, OrderDigest: v.OrderDigest,
			LocalRevision: v.Revision + 1, ObservedUnix: time.Now().Unix(), UpdatedUnix: v.IssuedUnix,
			Enabled: true, Phase: "READY", NextUnix: v.IssuedUnix + v.IntervalMinutes*60}
		if hold {
			o.Hold, o.Enabled, o.Phase = true, false, "PAUSED"
			o.LocalRevision++
		}
		raw, err := sourceorder.SignObservation(o, p.key)
		must(t, err)
		return raw
	}
	held, ready := observe(a, first, true), observe(c, second, false)
	send(c.client, "PUT", a.path+"/observation", observationUpload(ready), 403)
	send(a.client, "PUT", a.path+"/observation", observationUpload(ready), 409)
	send(a.client, "PUT", a.path+"/observation", observationUpload(observe(c, foreign, false)), 403)
	send(a.client, "PUT", a.path+"/observation", observationUpload(held), 200)
	send(c.client, "PUT", c.path+"/observation", observationUpload(ready), 200)
	check := func(p schedulePair, v SourceScheduleStatus, raw []byte) {
		t.Helper()
		var status SourceScheduleStatus
		must(t, json.Unmarshal(send(h.owner, "GET", p.path, nil, 200), &status))
		v.Phase, v.AppliedUnix, v.LocalRevision = "APPLIED", v.IssuedUnix, v.Revision+1
		var view struct {
			State, OrderDigest string
			Observation        json.RawMessage
		}
		must(t, json.Unmarshal(send(h.owner, "GET", p.path+"/observation", nil, 200), &view))
		if status != v || view.State != "CURRENT" || view.OrderDigest != v.OrderDigest || !bytes.Equal(view.Observation, raw) {
			t.Fatal("installation or signed observation crossed pair or revision")
		}
	}
	restart()
	check(a, first, held)
	check(c, second, ready)

	revoked := a.source
	revoked.Revision++
	revoked.Revoked = true
	raw, err := SignEnrollment(revoked, h.f.owner)
	must(t, err)
	_, err = h.f.r.ApplyEnrollment(t.Context(), h.f.p, id("revoke A"), "REVOKE", raw, a.source.Revision)
	must(t, err)
	restart()
	send(a.client, "GET", "/v1/config/"+a.node, nil, 403)
	send(a.client, "GET", a.path+"/assignment", nil, 403)
	send(a.client, "PUT", a.path+"/receipt", ackA, 403)
	send(a.client, "PUT", a.path+"/observation", observationUpload(held), 403)
	send(h.owner, "POST", a.path, a.input, 403)
	check(c, second, ready)
	c.input.OperationID, c.input.IntervalMinutes = id("next C"), 45
	send(h.owner, "POST", c.path, c.input, 409)
	c.input.ExpectedRevision = 1
	next := issue(c)
	send(c.client, "PUT", c.path+"/receipt", ackC, 409)
	send(c.client, "PUT", c.path+"/receipt", receipt(c, next), 200)
	send(c.client, "PUT", c.path+"/observation", observationUpload(ready), 409)
	fresh := observe(c, next, false)
	send(c.client, "PUT", c.path+"/observation", observationUpload(fresh), 200)
	check(c, next, fresh)
}
