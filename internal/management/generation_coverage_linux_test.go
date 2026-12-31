package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// Enroll before publishing either policy. The two configurations have the
// same generation authority and actor roster, with distinct node bindings.
func coveragePeer(t *testing.T, f *fixture, class string) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	other := *f
	other.e.Node, other.e.PublicKey, other.e.Class, other.node = identity(pub), pub, class, key
	cfg := configFixture(t, f)
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: other.e.Node, Class: class, Endpoint: "https://other.invalid"})
	placement := &cfg.Domains[0].Placement
	if class != "trusted" {
		placement.AllowedClasses = append(placement.AllowedClasses, class)
	}
	placement.Holders = append(placement.Holders, other.e.Node)
	pair := []*fixture{f, &other}
	for _, actor := range pair {
		doc, err := SignEnrollment(actor.e, f.owner)
		must(t, err)
		_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("coverage-enroll/"+actor.e.Node), "INITIAL_ENROLLMENT", doc, 0)
		must(t, err)
	}
	for _, actor := range pair {
		cfg.Node = actor.e.Node
		input := configurationMutation(t, actor, cfg, "coverage-policy/"+cfg.Node, 0)
		preview, err := f.r.PreviewConfiguration(t.Context(), f.p, f.e.Tenant, cfg.Node, input)
		must(t, err)
		input.PreviewDigest = preview.CandidateDigest
		_, err = f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, cfg.Node, input)
		must(t, err)
	}
	return &other
}

func TestManagementGenerationCoverageDistinguishesLaggingAndUnknownHolders(t *testing.T) {
	f := newFixture(t)
	peer := coveragePeer(t, f, "trusted")
	now := time.Now().Unix()
	selected := Generation{Generation: id("latest"), Sequence: 2, CreatedUnix: now - 50, Status: "COMPLETE", Verification: "CIPHERTEXT", VerifiedUnix: now, Objects: 9}
	digest := publishRetentionWitness(t, f, 1, selected)
	check := func(expected int, status string, age time.Duration) GenerationCoverageItem {
		t.Helper()
		got, err := f.r.GenerationCoverage(t.Context(), f.p, f.e.Tenant, f.e.Node, id("domain"), selected.Generation, age)
		must(t, err)
		if got.Assigned != 2 || got.Confirmed != expected || len(got.Items) != 2 || got.Items[0].Target >= got.Items[1].Target {
			t.Fatalf("inconsistent holder count or order: %+v", got)
		}
		primary, other := got.Items[0], got.Items[1]
		if primary.Target != f.e.Node {
			primary, other = other, primary
		}
		if primary.Target != f.e.Node || primary.Class != "trusted" || other.Target != peer.e.Node || other.State != status {
			t.Fatalf("unexpected coverage: %+v", got)
		}
		if status != "CONFLICT" && (primary.State != "COMPLETE" || primary.ReportDigest != digest || primary.VerifiedUnix != selected.VerifiedUnix || primary.Observer != f.e.Node) {
			t.Fatal("wrong original evidence", primary)
		}
		return other
	}
	check(1, "UNKNOWN", time.Minute)
	// An old report cannot establish that the node is lagging today.
	prior := completeObservationReport(peer, 1, 1, now-30)
	prior.Generations[0].Sequence = 1
	prior.Generations[0].CreatedUnix = now - 80
	acceptCompleteObservationReport(t, peer, prior)
	check(1, "UNKNOWN", 10*time.Second)
	prior.ObservedUnix = now
	prior.Sequence++
	acceptCompleteObservationReport(t, peer, prior)
	check(1, "STALE", time.Minute)
	prior.Sequence++
	prior.InventoryState = "UNAVAILABLE"
	prior.Generations = []Generation{}
	acceptCompleteObservationReport(t, peer, prior)
	check(1, "UNKNOWN", time.Minute)
	progress := selected
	progress.Status, progress.Verification, progress.VerifiedUnix = "INCOMPLETE", "NONE", 0
	publishRetentionWitness(t, peer, 4, progress)
	check(1, "INCOMPLETE", time.Minute)
	peerDigest := publishRetentionWitness(t, peer, 5, selected)
	if item := check(2, "COMPLETE", time.Minute); item.ReportDigest != peerDigest {
		t.Fatal("old report reused", item)
	}
	fork := selected
	fork.Generation = id("different-at-same-sequence")
	publishRetentionWitness(t, peer, 6, fork)
	check(0, "CONFLICT", time.Minute)
	fork = selected
	fork.Objects++
	publishRetentionWitness(t, peer, 7, fork)
	check(0, "CONFLICT", time.Minute)
}

func TestManagementGenerationCoverageHTTPSUsesAssignedScope(t *testing.T) {
	h := newHTTPFixtureWithReportAge(t, false, time.Minute)
	f := h.f
	peer := coveragePeer(t, f, "untrusted")
	report := completeObservationReport(f, 1, 1, time.Now().Unix())
	item := report.Generations[0]
	raw := acceptCompleteObservationReport(t, f, report)
	publishRetentionWitness(t, peer, 1, item)
	path := h.base() + "/domains/" + report.Domain + "/generations/" + item.Generation + "/coverage"
	before, err := f.r.store.Read("registry.json")
	must(t, err)
	status, body := h.request(t, h.owner, http.MethodGet, path, nil)
	if status != http.StatusOK {
		t.Fatalf("owner read %d %s", status, body)
	}
	var got GenerationCoverage
	must(t, json.Unmarshal(body, &got))
	if got.Format != GenerationCoverageFormat || got.Tenant != f.e.Tenant || got.Domain != report.Domain || got.Generation != item.Generation || got.Node != f.e.Node || got.ConfigurationRevision != 1 || !storage.ID(got.ConfigurationDigest) || got.RegistryRevision == 0 || got.EvaluatedUnix < report.ObservedUnix || got.Confirmed != 1 || got.Assigned != 2 || len(got.Items) != 2 {
		t.Fatal(got)
	}
	trusted, other := got.Items[0], got.Items[1]
	if trusted.Target != f.e.Node || trusted.ReportDigest != storage.Hash(raw) || trusted.Verification != "NONE" || trusted.ObservedUnix != report.ObservedUnix || trusted.State != "COMPLETE" || other.Class != "untrusted" || other.Target != peer.e.Node || other.State != "REPORTED_COMPLETE" {
		t.Fatal(got)
	}
	for _, test := range []struct {
		client *http.Client
		query  string
		want   int
	}{
		{h.viewer, path, http.StatusForbidden},
		{h.owner, path + "?limit=1", http.StatusBadRequest},
		{h.owner, h.base() + "/domains/" + id("outside") + "/generations/" + item.Generation + "/coverage", http.StatusForbidden},
	} {
		status, body = h.request(t, test.client, http.MethodGet, test.query, nil)
		if status != test.want || bytes.Contains(body, []byte(peer.e.Node)) {
			t.Fatalf("invalid scope %d %s", status, body)
		}
	}
	after, err := f.r.store.Read("registry.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("coverage changed the durable registry")
	}
}

func TestManagementGenerationCoverageBindsAuditToActivePolicy(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	cfg := configFixture(t, f)
	domain := &cfg.Domains[0]
	profile := storage.Profile{Kind: "webdav", Endpoint: "https://target.invalid", Namespace: id(domain.Trust.Domain + "/" + domain.Trust.Repository), MaxObjectBytes: 65536, Concurrency: 1, RequestsPerSecond: 1, Attempts: 1, TimeoutMillis: 1000, CredentialScope: "namespace", NoDelete: true}
	cfg.Targets = []control.Target{{ID: profile.ID(), Profile: profile}}
	domain.ExternalAuditIntervalSeconds = 300
	domain.Placement.AllowedClasses = append(domain.Placement.AllowedClasses, "external")
	domain.Placement.Targets = []string{profile.ID()}
	domain.Placement.CloudEdges = []policy.CloudEdge{{Node: f.e.Node, Target: profile.ID()}}
	input := configurationMutation(t, f, cfg, "coverage-audit-policy", 0)
	input.PreviewDigest = storage.Hash(input.Document)
	_, err := f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	now := time.Now().Unix()
	report := completeObservationReport(f, 1, cfg.Revision, now)
	selected := &report.Generations[0]
	selected.CreatedUnix = cfg.NotBefore - 300
	target := cfg.Domains[0].Placement.Targets[0]
	job := Job{Operation: id("coverage-upload"), Domain: report.Domain, Generation: selected.Generation, Kind: "UPLOAD", Phase: "COMPLETE", UpdatedUnix: now}
	audit := &ExternalAuditObservation{State: "VERIFIED_CIPHERTEXT", ObservedUnix: cfg.NotBefore - 1, FinishedUnix: cfg.NotBefore - 1, ExpiresUnix: now + 60}
	report.Format = ExternalAuditReportFormat
	report.Jobs = []Job{job}
	report.ExternalState = "OBSERVED"
	report.ExternalCopies = []ExternalCopy{{Operation: job.Operation, Generation: selected.Generation, Target: target, State: "OBSERVED_COMPLETE", ReceiptDigest: id("coverage-upload-readback"), Verification: "cached-target-readback", VerifiedUnix: cfg.NotBefore - 10, Audit: audit}}
	check := func(expected int, want string) {
		t.Helper()
		raw := acceptCompleteObservationReport(t, f, report)
		got, err := f.r.GenerationCoverage(t.Context(), f.p, f.e.Tenant, f.e.Node, report.Domain, selected.Generation, time.Minute)
		must(t, err)
		if len(got.Items) != 2 || got.Assigned != 2 || got.Confirmed != expected || got.Items[0].Target != f.e.Node || got.Items[0].State != "COMPLETE" {
			t.Fatal("wrong holder and external assignments", got)
		}
		item := got.Items[1]
		if item.Target != target || item.Class != "external" || item.State != want || item.ReportDigest != storage.Hash(raw) || item.Observer != f.e.Node {
			t.Fatal("wrong external assignment", item)
		}
		report.Sequence++
	}
	// A current report cannot renew a check from before the admitted policy.
	check(1, "HISTORICAL")
	audit.ObservedUnix, audit.FinishedUnix = now, now
	check(2, "COMPLETE")
	audit.State = "MISSING"
	check(1, "MISSING")
}
