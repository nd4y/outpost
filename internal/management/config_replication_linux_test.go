package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManagementConfigurationPreviewScopesRetainedReplication(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	second := DomainAdmission{id("second-domain"), id("second-repository"), 1}
	f.e.Domains = append(f.e.Domains, second)
	f.enroll(t)
	peer := f.e
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	peer.Node, peer.PublicKey = identity(pub), pub
	raw, err := SignEnrollment(peer, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(ctx, f.p, id("replication-peer"), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)

	// Both routes and both holders are already permitted in both domains.
	cfg := configFixture(t, f)
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: peer.Node, Class: "trusted", Endpoint: "https://peer.invalid"})
	other := cfg.Domains[0]
	other.Trust.Domain, other.Trust.Repository = second.Domain, second.Repository
	other.Placement.Domain = second.Domain
	cfg.Domains = append(cfg.Domains, other)
	for i := range cfg.Domains {
		d := &cfg.Domains[i]
		d.Placement.Holders = []string{cfg.Node, peer.Node}
		d.Placement.Edges = []policy.Edge{
			{From: cfg.Node, To: peer.Node, Mode: "push"},
			{From: peer.Node, To: cfg.Node, Mode: "pull"},
		}
	}
	domain := cfg.Domains[0].Trust.Domain
	push := control.Replication{Domain: domain, From: cfg.Node, To: peer.Node, Mode: "push", Epoch: 1, PeerRevision: 1}
	pull := control.Replication{Domain: domain, From: peer.Node, To: cfg.Node, Mode: "pull", Epoch: 1, PeerRevision: 1}
	stable := push
	stable.Domain = second.Domain
	cfg.Replication = []control.Replication{pull, stable}
	initial := configurationMutation(t, f, cfg, "replication-existing", 0)
	preview, err := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, initial)
	must(t, err)
	initial.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, initial)
	must(t, err)

	change := func(name, wantDomain string, rules []control.Replication, before, after []string) {
		t.Helper()
		cfg.Revision++
		cfg.Replication = rules
		input := configurationMutation(t, f, cfg, name, cfg.Revision-1)
		_, cursor, err := f.r.Audit(ctx, f.p, f.e.Tenant, 0, 1)
		must(t, err)
		p, err := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, input)
		must(t, err)
		data, err := json.Marshal(p)
		must(t, err)
		if p.CandidateDigest != storage.Hash(input.Document) || p.CapacityState != "UNKNOWN" ||
			p.EstimatedBytes != nil || !bytes.Contains(data, []byte(`"estimatedBytes":null`)) ||
			bytes.Contains(data, []byte("https://")) {
			t.Fatalf("%s: wrong candidate, volume or disclosure", name)
		}
		if wantDomain == "" {
			if len(p.ChangedDomains) != 0 || len(p.Changes) != 0 {
				t.Fatalf("%s: reordering rules changed authority", name)
			}
		} else {
			if !slices.Equal(p.ChangedDomains, []string{wantDomain}) || len(p.Changes) != 2 {
				t.Fatalf("%s: expected one changed domain, one rule and one authority", name)
			}
			rule, authority := p.Changes[0], p.Changes[1]
			if rule.Kind != "REPLICATION" || rule.Domain != wantDomain || rule.Before == nil || rule.After == nil ||
				!slices.Equal(rule.Before, before) || !slices.Equal(rule.After, after) ||
				authority.Kind != "AUTHORITY" || authority.Domain != wantDomain || slices.Equal(authority.Before, authority.After) {
				t.Fatalf("%s: missing, ambiguous or unrelated replication change", name)
			}
		}
		input.PreviewDigest = p.CandidateDigest
		applied, err := f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, input)
		must(t, err)
		if len(before) == 0 || len(after) != 0 {
			return
		}

		// The enrolled peer is offline. COMPLETE covers only the signed policy
		// for this node. A remote maintenance outcome would need its own evidence.
		stored, err := f.r.Operation(ctx, f.p, f.e.Tenant, input.Operation)
		must(t, err)
		current, err := f.r.Configuration(ctx, f.p, f.e.Tenant, cfg.Node)
		must(t, err)
		if current.Node != cfg.Node || current.Revision != cfg.Revision || current.Digest != p.CandidateDigest ||
			!bytes.Equal(current.Document, input.Document) {
			t.Fatalf("%s: published configuration differs from the signed candidate", name)
		}
		wantReceipt := Receipt{
			Format: "outpost-management-receipt-1", Operation: input.Operation,
			RequestDigest: configurationRequestDigest(f.p, f.e.Tenant, cfg.Node, input),
			State:         "COMPLETE", ObservedUnix: applied.ObservedUnix, ResultDigest: current.Digest,
		}
		if applied.ObservedUnix <= 0 || applied != wantReceipt || stored != wantReceipt {
			t.Fatalf("%s: completion receipt must identify the exact policy change", name)
		}
		// Request two entries so an additional command or retention step is visible.
		audit, _, err := f.r.Audit(ctx, f.p, f.e.Tenant, cursor, 2)
		must(t, err)
		wantAudit := Audit{
			Sequence: cursor + 1, Actor: f.p.Actor, Tenant: f.e.Tenant, Operation: input.Operation,
			Reason: "POLICY_CHANGE", Action: "APPLY_CONFIG", State: "COMPLETE",
			ObservedUnix: stored.ObservedUnix, RequestDigest: stored.RequestDigest, ResultDigest: current.Digest,
		}
		if len(audit) != 1 || audit[0] != wantAudit {
			t.Fatalf("%s: expected exactly one audited configuration change", name)
		}
		if _, err := f.r.Report(ctx, f.p, f.e.Tenant, peer.Node, wantDomain, time.Hour); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: offline peer must still have no report, got %v", name, err)
		}
	}

	added := []string{"mode=push", "from=" + cfg.Node, "to=" + peer.Node, "epoch=1", "peerRevision=1", "repair=false", "scope=RETAINED_COMPLETE", "estimatedBytes=UNKNOWN"}
	change("add-push", domain, []control.Replication{push, stable, pull}, []string{}, added)
	change("reorder", "", []control.Replication{pull, push, stable}, nil, nil)
	push.Repair = true
	repair := slices.Clone(added)
	repair[5] = "repair=true"
	change("enable-repair", domain, []control.Replication{stable, pull, push}, added, repair)
	push.Epoch, push.PeerRevision = 9007199254740993, 2
	revised := slices.Clone(repair)
	revised[3], revised[4] = "epoch=9007199254740993", "peerRevision=2"
	change("rotate-push", domain, []control.Replication{push, pull, stable}, repair, revised)
	change("remove-push", domain, []control.Replication{stable, pull}, revised, []string{})
	removed := []string{"mode=pull", "from=" + peer.Node, "to=" + cfg.Node, "epoch=1", "peerRevision=1", "repair=false", "scope=RETAINED_COMPLETE", "estimatedBytes=UNKNOWN"}
	change("remove-pull", domain, []control.Replication{stable}, removed, []string{})
	change("remove-other-domain-push", second.Domain, nil, added, []string{})
}
