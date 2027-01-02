package management

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// The retiring node also reports three verified pins. Its own observations
// must never count towards the two remaining copies in this preview.
func retentionWitnessBrowserFixture(t *testing.T, dir string) map[string]any {
	t.Helper()
	const maxAge = 10 * time.Minute
	h := newHTTPFixtureWithBrowserRoles(t, false, maxAge, true)
	service := h.handler.(*httpService)
	service.origin = h.server.URL
	service.timeout = 5 * time.Second

	ctx, f := t.Context(), h.f
	f.enroll(t)
	base := configFixture(t, f)
	d := &base.Domains[0]
	d.RetirementMinimumCopies = 2
	d.PeerReadbackMaxAgeSeconds = int64(maxAge / time.Second)
	tenant, domain := f.e.Tenant, d.Trust.Domain
	peers := []*fixture{f}
	for range 2 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		peer := *f
		peer.e.Node, peer.e.PublicKey, peer.node = identity(pub), pub, key
		enrollment, err := SignEnrollment(peer.e, f.owner)
		must(t, err)
		_, err = f.r.ApplyEnrollment(ctx, f.p, id("witness-enroll-"+peer.e.Node), "INITIAL_ENROLLMENT", enrollment, 0)
		must(t, err)
		base.Nodes = append(base.Nodes, policy.Node{ID: peer.e.Node, Class: peer.e.Class})
		d.Placement.Holders = append(d.Placement.Holders, peer.e.Node)
		peers = append(peers, &peer)
	}

	request := RetentionCoverageRequest{
		Format: RetentionCoverageRequestFormat, Nodes: slices.Clone(d.Placement.Holders),
		RetiringNodes: []string{f.e.Node}, MinimumCopies: d.RetirementMinimumCopies,
		Generations: []string{id("witness-a"), id("witness-b"), id("witness-c")},
	}
	slices.Sort(request.Nodes)
	slices.Sort(request.Generations)
	digests := make(map[string]string)
	now := time.Now().Unix()
	for i, peer := range peers {
		cfg := base
		cfg.Node = peer.e.Node
		mutation := configurationMutation(t, f, cfg, "witness-config-"+cfg.Node, 0)
		preview, err := f.r.PreviewConfiguration(ctx, f.p, tenant, cfg.Node, mutation)
		must(t, err)
		mutation.PreviewDigest = preview.CandidateDigest
		_, err = f.r.ApplyConfiguration(ctx, f.p, tenant, cfg.Node, mutation)
		must(t, err)

		report := completeObservationReport(peer, 1, cfg.Revision, now)
		report.Generations = make([]Generation, len(request.Generations))
		for j, gen := range request.Generations {
			report.Generations[j] = Generation{
				Generation: gen, Target: cfg.Node, Sequence: uint64(j + 1), CreatedUnix: now - 30 + int64(j),
				Status: "COMPLETE", Verification: "CIPHERTEXT", VerifiedUnix: now, Pinned: true, Objects: 3,
			}
		}
		if i == 2 {
			// A complete but unpinned copy is insufficient. Two verified
			// pins with different object counts are conflicting evidence.
			report.Generations[1].Pinned = false
			report.Generations[2].Objects++
		}
		digests[cfg.Node] = storage.Hash(acceptCompleteObservationReport(t, peer, report))
	}
	view, err := f.r.DomainPolicy(ctx, f.p, tenant, f.e.Node, domain)
	must(t, err)
	if view.ConfigurationState != "ACTIVE" || view.TransferState != "ACTIVE" || view.ConfigurationRevision != base.Revision || view.RetirementMinimumCopies != request.MinimumCopies {
		t.Fatal("inactive retiring node in browser fixture")
	}
	expected, err := f.r.PreviewRetentionCoverage(ctx, f.p, tenant, domain, request, maxAge)
	must(t, err)
	states := []string{"OBSERVED_MINIMUM_MET", "INSUFFICIENT_EVIDENCE", "CONFLICTING_EVIDENCE"}
	survivors := []string{peers[1].e.Node, peers[2].e.Node}
	slices.Sort(survivors)
	if expected.Authorization != "NONE" || expected.MinimumCopies != 2 || len(expected.Generations) != len(states) {
		t.Fatal("unexpected browser coverage preview")
	}
	for i, row := range expected.Generations {
		want := survivors
		if i == 1 {
			want = []string{peers[1].e.Node}
		}
		if row.Generation != request.Generations[i] || row.State != states[i] || len(row.Witnesses) != len(want) {
			t.Fatal("unexpected retention evidence for browser generation", i)
		}
		for j, w := range row.Witnesses {
			if w.Node != want[j] || w.ReportDigest != digests[w.Node] {
				t.Fatal("wrong surviving report in browser preview", i)
			}
		}
	}

	client := func(role string, c *http.Client) map[string]string {
		t.Helper()
		cert := c.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		must(t, err)
		defer clear(key)
		stem := filepath.Join(dir, "retention-witness-"+role)
		must(t, os.WriteFile(stem+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
		must(t, os.WriteFile(stem+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
		return map[string]string{"certPath": stem + ".crt", "keyPath": stem + ".key"}
	}
	return map[string]any{
		"url": h.server.URL, "owner": client("owner", h.owner),
		"operator": client("operator", h.operator), "viewer": client("viewer", h.viewer),
		"tenant": tenant, "node": f.e.Node, "domain": domain, "configurationRevision": view.ConfigurationRevision,
		"request": request, "expected": expected,
	}
}
