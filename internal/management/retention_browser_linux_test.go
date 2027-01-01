package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// Keep this plan and its owner on a separate origin and registry. Only the
// browser stages the step. No worker runs or claims to have pinned a copy.
func retentionBrowserFixture(t *testing.T, dir string) map[string]any {
	t.Helper()
	const maxAge = 5 * time.Minute
	h := newHTTPFixtureWithReportAge(t, false, maxAge)
	h.handler.(*httpService).origin = h.server.URL
	h.handler.(*httpService).timeout = 5 * time.Second
	ctx, f := t.Context(), h.f
	now := time.Now().Unix()
	f.e.NotBefore = now - 1200
	f.enroll(t)
	target := *f
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	target.e.Node, target.e.PublicKey, target.node = identity(pub), pub, key
	enrollment, err := SignEnrollment(target.e, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(ctx, f.p, id("browser-retiring-node"), "INITIAL_ENROLLMENT", enrollment, 0)
	must(t, err)

	maintenance, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(signer)
	base := configFixture(t, f)
	base.NotBefore = now - 900
	base.Nodes = append(base.Nodes, policy.Node{ID: target.e.Node, Class: "trusted"})
	base.Domains[0].Placement.Holders = append(base.Domains[0].Placement.Holders, target.e.Node)
	base.Domains[0].Trust.Maintenance = maintenance
	base.Domains[0].RetirementMinimumCopies = 1
	trust, tenant := base.Domains[0].Trust, f.e.Tenant
	configure := func(peer *fixture, observed int64, kinds ...string) []byte {
		t.Helper()
		node := peer.e.Node
		cfg := base
		cfg.Node = node
		authority, err := command.SignAuthority(command.Authority{
			Format: command.AuthorityFormat, Service: f.options.Signer.Public().(ed25519.PublicKey), Node: node,
			Tenant: tenant, Domain: trust.Domain, Repository: trust.Repository, WriterEpoch: trust.Epoch,
			AuthorityEpoch: 1, Kinds: kinds, NotBefore: cfg.NotBefore, ExpiresUnix: cfg.ExpiresUnix,
		}, f.owner)
		must(t, err)
		cfg.Commands = []json.RawMessage{authority}
		mutation := configurationMutation(t, f, cfg, "browser-retention-config-"+node, 0)
		preview, err := f.r.PreviewConfiguration(ctx, f.p, tenant, node, mutation)
		must(t, err)
		mutation.PreviewDigest = preview.CandidateDigest
		_, err = f.r.ApplyConfiguration(ctx, f.p, tenant, node, mutation)
		must(t, err)

		report, err := VerifyReport(peer.report(t, 1, observed), peer.e, time.Now())
		must(t, err)
		report.Generations[0].Pinned = false
		raw, err := SignReport(report, peer.e, peer.node, time.Now())
		must(t, err)
		_, err = f.r.PublishReport(ctx, node, tenant, node, raw)
		must(t, err)
		return authority
	}
	// The selected holder has an old observation but a live command grant.
	// The retiring node's current report cannot stand in for a HOLD receipt.
	authority := configure(f, now-420, "retention")
	configure(&target, now, "retention", "maintenance")
	view, err := f.r.DomainPolicy(ctx, f.p, tenant, f.e.Node, trust.Domain)
	must(t, err)
	if view.ConfigurationState != "ACTIVE" || view.TransferState != "ACTIVE" || len(view.Capabilities) != 1 ||
		!slices.Equal(view.Capabilities[0].Kinds, []string{"retention"}) || !bytes.Equal(view.Capabilities[0].Authority, authority) {
		t.Fatal("missing browser retention capability")
	}

	operation, holdID, gen := id("browser-retire-plan"), id("browser-hold-command"), id("generation")
	plan, err := f.r.RegisterRetentionPlan(ctx, f.p, tenant, trust.Domain, RetentionDraftRequest{
		Format: RetentionPlanRequestFormat, HoldCommands: []string{holdID},
		Preview: generation.Permit{
			Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: 3, Operation: operation, Retire: []string{gen},
			Window: &generation.PermitWindow{Node: target.e.Node, StartUnix: now, ExpiresUnix: now + 1200},
		},
	})
	must(t, err)
	status, err := f.r.RetentionPlanStatus(ctx, f.p, tenant, trust.Domain, operation, maxAge)
	must(t, err)
	if status.State != "WAITING_FOR_HOLDS" || status.Authorization != "NONE" || status.Draft == nil ||
		status.Draft.Permit != nil || !slices.Equal(status.Draft.MissingGenerations, []string{gen}) {
		t.Fatal("unexpected initial browser retention state")
	}
	signed, err := generation.SignRetentionProtection(generation.RetentionProtection{
		Format: generation.RetentionProtectionFormat, Node: f.e.Node, Domain: trust.Domain, Repository: trust.Repository,
		Epoch: trust.Epoch, Operation: id("browser-holder-pin"), Generation: gen, Action: "HOLD",
		Retirement: &generation.RetirementBinding{Node: target.e.Node, Operation: operation},
		NotBefore:  now - 10, ExpiresUnix: now + 900,
	}, signer)
	must(t, err)
	in := RetentionStepInput{
		Format: RetentionStepInputFormat, Plan: plan, Authority: authority, ExpectedConfigurationRevision: view.ConfigurationRevision,
		OperationID: holdID, Action: "HOLD", ExpiresUnix: now - now%60 + 600, Node: f.e.Node,
	}
	selection, err := json.Marshal(in)
	must(t, err)
	step, err := BuildRetentionStep(in, signed, nil, trust, f.options.Owner, time.Now())
	must(t, err)
	must(t, f.r.store.WithLock(ctx, func() error {
		if err := f.r.check(ctx); err != nil {
			return err
		}
		state, err := f.r.load()
		if err != nil {
			return err
		}
		_, _, err = f.r.admitCommandPolicy(ctx, state, f.p, tenant, f.e.Node, step.Command)
		return err
	}))
	raw, err := json.Marshal(step)
	must(t, err)
	stepFile := filepath.Join(dir, "retention-hold.json")
	must(t, os.WriteFile(stepFile, raw, 0600))

	cert := h.owner.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	private, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	defer clear(private)
	certPath, keyPath := filepath.Join(dir, "retention-owner.crt"), filepath.Join(dir, "retention-owner.key")
	must(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
	must(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600))
	return map[string]any{
		"url": h.server.URL, "certPath": certPath, "keyPath": keyPath, "tenant": tenant, "domain": trust.Domain,
		"node": f.e.Node, "retiringNode": target.e.Node, "operationId": operation, "holdOperationId": holdID,
		"generation": gen, "stepFile": stepFile, "digest": storage.Hash(raw),
		"expiresUnix": in.ExpiresUnix, "configurationRevision": in.ExpectedConfigurationRevision,
		"selectionDigest": storage.Hash(selection),
	}
}
