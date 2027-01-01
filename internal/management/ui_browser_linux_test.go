package management

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
)

// The local keyboard exercise uses an independent throwaway owner. Check the
// generated document with the production reader before opening it in Chromium.
func TestManagementOfflineReviewPolicy(t *testing.T) {
	folder := os.Getenv("OUTPOST_REVIEW_ROOT")
	if folder == "" {
		t.Skip("offline browser review only")
	}
	if !filepath.IsAbs(folder) {
		t.Fatal("absolute review path required")
	}
	body, err := os.ReadFile(filepath.Join(folder, "manifest.json"))
	must(t, err)
	var m struct {
		Format         string `json:"format"`
		Node           string `json:"node"`
		Owner          []byte `json:"owner"`
		DocumentSHA256 string `json:"documentSHA256"`
	}
	must(t, json.Unmarshal(body, &m))
	raw, err := os.ReadFile(filepath.Join(folder, "review-policy.json"))
	must(t, err)
	if m.Format != "outpost-offline-review-1" || m.DocumentSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal("invalid review sample")
	}
	c, err := control.Verify(raw, m.Owner, m.Node)
	must(t, err)
	must(t, c.Active(time.Now()))
	if c.Revision != 2 || len(c.Domains) != 1 || len(c.Nodes) != 1 || c.Nodes[0].Endpoint != "https://node.invalid" || len(c.Targets) != 0 || len(c.Jobs) != 0 || len(c.Commands) != 0 {
		t.Fatal("unexpected review configuration")
	}
	fmt.Println("OUTPOST_REVIEW_POLICY_PASS", m.DocumentSHA256)
}

func browserMaintenancePolicy(t *testing.T, h *httpFixture) (control.Config, string, string, string) {
	t.Helper()
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(signer)
	cfg := domainPolicyWithMaintenanceKey(t, h, pub)
	f := h.f
	trust := cfg.Domains[0].Trust
	operation := id("browser-maintenance")
	plan := generation.Permit{
		Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Revision: 2, Operation: operation, Retire: []string{id("generation")},
		Window: &generation.PermitWindow{Node: cfg.Node, StartUnix: cfg.NotBefore, ExpiresUnix: cfg.ExpiresUnix},
	}
	raw, err := generation.SignPermit(plan, signer)
	must(t, err)
	// A second independent profile reviewed a different revision using
	// the same operation before either profile submitted its request.
	plan.Revision++
	other, err := generation.SignPermit(plan, signer)
	must(t, err)

	// Exercise the installed policy and owner admission checks without reserving
	// the operation. Only the browser may submit it, and no worker runs here.
	request := command.Request{
		Operation: operation, Reason: "OWNER_MAINTENANCE", Tenant: f.e.Tenant, Domain: trust.Domain,
		Kind: "maintenance", ExpectedRevision: cfg.Revision, Authority: cfg.Commands[0],
		MaintenancePermit: raw, ExpiresUnix: time.Now().Unix() + 600,
	}
	ctx := t.Context()
	must(t, f.r.store.WithLock(ctx, func() error {
		if err := f.r.check(ctx); err != nil {
			return err
		}
		state, err := f.r.load()
		if err != nil {
			return err
		}
		active, _, err := f.r.configuration(ctx, state, cfg.Node)
		if err != nil {
			return err
		}
		if _, err := active.MaintenancePermit(request); err != nil {
			return err
		}
		_, _, err = f.r.admitCommandPolicy(ctx, state, f.p, f.e.Tenant, cfg.Node, request)
		return err
	}))
	return cfg, string(raw), string(other), operation
}

// Exercise the real session and policy routes before handing the browser
// the isolated client certificates. The signed grant itself stays unchanged.
func checkBrowserRole(t *testing.T, h *httpFixture, cfg control.Config, client *http.Client, role string, kinds ...string) {
	t.Helper()
	scope := Scope{Tenant: h.f.e.Tenant, Domain: id("domain")}
	status, raw := h.request(t, client, http.MethodGet, "/api/v1/session", nil)
	var p Principal
	must(t, json.Unmarshal(raw, &p))
	if status != http.StatusOK || p.Validate() != nil || !slices.Equal(p.Roles, []string{role}) || !slices.Equal(p.Scopes, []Scope{scope}) {
		t.Fatal("unexpected browser session scope", role)
	}
	path := h.base() + "/domains/"
	status, raw = h.request(t, client, http.MethodGet, path+scope.Domain+"/policy", nil)
	var policy DomainPolicy
	must(t, json.Unmarshal(raw, &policy))
	if status != http.StatusOK || policy.ConfigurationRevision != cfg.Revision || policy.Domain != scope.Domain ||
		len(policy.Capabilities) != 1 || !slices.Equal(policy.Capabilities[0].Kinds, kinds) ||
		!slices.Equal(policy.Capabilities[0].Authority, []byte(cfg.Commands[0])) {
		t.Fatal("unexpected browser command capabilities", role)
	}
	if status, _ = h.request(t, client, http.MethodGet, path+id("second-domain")+"/policy", nil); status != http.StatusForbidden {
		t.Fatal("browser role crossed the domain boundary", role)
	}
}

// Opt-in loopback fixture for the isolated browser runner. This is not a
// product server or a substitute for worker execution/restore acceptance.
func TestManagementBrowserFixture(t *testing.T) {
	dir := os.Getenv("OUTPOST_BROWSER_FIXTURE")
	if dir == "" {
		t.Skip("isolated browser runner only")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("absolute fixture output required")
	}
	must(t, os.Mkdir(dir, 0700))
	h := newHTTPFixtureWithBrowserRoles(t, false, 5*time.Second, true)
	f := h.f
	// The owner explicitly admits the second metadata journal before unseen refusals.
	f.r.journalCopy = true
	must(t, f.r.store.WithLock(context.Background(), func() error { return f.r.enableRegistryJournal(context.Background()) }))
	f.options.JournalCopy = true
	cfg, permit, other, operation := browserMaintenancePolicy(t, h)
	pending := command.Request{Operation: id("browser-unpublished"), Reason: "OPERATOR_REQUEST", Tenant: f.e.Tenant, Domain: id("domain"), Kind: "pause", ExpectedRevision: cfg.Revision, Authority: cfg.Commands[0], ExpiresUnix: time.Now().Unix() + 600}
	f.r.Fault = interruptAt("management-command-intent-durable")
	if _, e := f.r.AdmitCommand(context.Background(), f.p, f.e.Tenant, f.e.Node, pending); e == nil {
		t.Fatal("missing pending fixture interruption")
	}
	f.r.Fault = nil
	h.handler.(*httpService).origin = h.server.URL
	h.handler.(*httpService).timeout = 5 * time.Second
	checkBrowserRole(t, h, cfg, h.operator, "operator", "pause", "resume", "retry", "scrub")
	checkBrowserRole(t, h, cfg, h.recovery, "recovery", "restore")
	view, e := VerifyReport(f.report(t, 1, time.Now().Unix()-20), f.e, time.Now())
	must(t, e)
	view.ConfigurationRevision = cfg.Revision
	for i := 0; i < 61; i++ {
		view.Jobs = append(view.Jobs, Job{Operation: id(fmt.Sprint("browser-job-", i)), Domain: view.Domain, Generation: id("generation"), Kind: "PEER", Phase: "QUEUED", UpdatedUnix: view.ObservedUnix})
	}
	view.Format = ExternalAuditReportFormat
	view.InventoryState = "OBSERVED"
	view.ExternalState = "OBSERVED"
	for i := 0; i < 2; i++ {
		view.Jobs[i].Kind = "UPLOAD"
	}
	view.Jobs[0].Phase = "COMPLETE"
	view.Jobs[1].Phase = "BLOCKED"
	view.Jobs[1].ErrorCode = "TARGET_CREDENTIALS_MISSING"
	view.ExternalCopies = []ExternalCopy{
		{Operation: view.Jobs[0].Operation, Generation: view.Jobs[0].Generation, Target: id("browser-cloud-target"), State: "OBSERVED_COMPLETE", Verification: "cached-target-readback", VerifiedUnix: view.ObservedUnix - 300, ReceiptDigest: id("browser-cloud-receipt"),
			Audit: &ExternalAuditObservation{State: "MISSING", ObservedUnix: view.ObservedUnix - 1, FinishedUnix: view.ObservedUnix - 1, ExpiresUnix: view.ObservedUnix + 600}},
		{Operation: view.Jobs[1].Operation, Generation: view.Jobs[1].Generation, Target: id("browser-pending-target"), State: "UNCONFIRMED", Verification: "NONE"},
	}
	raw, e := SignReport(view, f.e, f.node, time.Now())
	must(t, e)
	_, e = f.r.PublishReport(context.Background(), f.e.Node, f.e.Tenant, f.e.Node, raw)
	must(t, e)
	// A second preview at the same next revision changes only route permissions.
	// Keep the incoming push and give the holder a pull from the same source.
	routes := cfg
	routes.Revision++
	routes.Domains = slices.Clone(cfg.Domains)
	placement := &routes.Domains[0].Placement
	pull := placement.Edges[0]
	pull.Mode = "pull"
	placement.Edges = append(slices.Clone(placement.Edges), pull)
	placement.CloudEdges = placement.CloudEdges[1:]
	routeRaw, e := control.Sign(routes, f.owner)
	must(t, e)
	routeConfig := filepath.Join(dir, "policy-routes.json")
	must(t, os.WriteFile(routeConfig, routeRaw, 0600))

	cfg.Revision++
	cfg.Limits.Parallel++
	edge := cfg.Domains[0].Placement.Edges[0]
	cfg.Replication = []control.Replication{{
		Domain: cfg.Domains[0].Trust.Domain, From: edge.From, To: edge.To, Mode: edge.Mode,
		Epoch: 9007199254740993, PeerRevision: cfg.Revision, Repair: true,
	}}
	raw, e = control.Sign(cfg, f.owner)
	must(t, e)
	config := filepath.Join(dir, "policy-next.json")
	must(t, os.WriteFile(config, raw, 0600))
	cfg.Revision++
	cfg.Limits.Parallel++
	raw, e = control.Sign(cfg, f.owner)
	must(t, e)
	future := filepath.Join(dir, "policy-future.json")
	must(t, os.WriteFile(future, raw, 0600))
	clients := map[string]map[string]string{}
	for name, client := range map[string]*http.Client{
		"owner": h.owner, "viewer": h.viewer, "unknown": h.unknown,
		"operator": h.operator, "recovery": h.recovery,
	} {
		cert := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		must(t, e)
		certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		must(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
		must(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
		clients[name] = map[string]string{"certPath": certPath, "keyPath": keyPath}
	}
	meta := map[string]any{"url": h.server.URL, "clients": clients, "tenant": f.e.Tenant, "node": f.e.Node, "domain": id("domain"), "otherDomain": id("second-domain"), "generation": id("generation"), "preset": id("browser-recovery-preset"), "config": config, "futureConfig": future, "observedUnix": view.ObservedUnix, "pendingCommand": pending, "cloudTarget": id("browser-cloud-target"), "pendingTarget": id("browser-pending-target"), "cloudVerifiedUnix": view.ObservedUnix - 300, "otherTarget": cfg.Targets[1].ID}
	meta["maintenancePermit"], meta["maintenanceOperation"] = permit, operation
	meta["retentionWitness"] = retentionWitnessBrowserFixture(t, dir)
	meta["otherPermit"] = other
	meta["routeConfig"] = routeConfig
	meta["retainedVolume"] = retainedVolumeBrowserFixture(t, dir)
	meta["retention"] = retentionBrowserFixture(t, dir)
	meta["enrollment"] = enrollmentBrowserFixture(t, dir)
	meta["latestLogical"] = latestLogicalBrowserFixture(t, dir)
	raw, e = json.Marshal(meta)
	must(t, e)
	// The isolated parent can ask the fixture's test node to acknowledge one
	// browser pause. No testing route or signing key is exposed to the UI.
	pauseSignal := make(chan os.Signal, 1)
	signal.Notify(pauseSignal, syscall.SIGUSR1)
	defer signal.Stop(pauseSignal)
	must(t, os.WriteFile(filepath.Join(dir, "ready.json"), raw, 0600))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	deadline := time.After(6 * time.Minute)
	acknowledged := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			t.Fatal("browser runner deadline")
		case <-pauseSignal:
			if acknowledged {
				t.Fatal("duplicate acknowledgement trigger")
			}
			acknowledgeBrowserPause(t, h, dir)
			acknowledged = true
		}
	}
}

func acknowledgeBrowserPause(t *testing.T, h *httpFixture, dir string) {
	t.Helper()
	operation, err := os.ReadFile(filepath.Join(dir, "ack-pause"))
	must(t, err)
	if len(operation) != 64 {
		t.Fatal("invalid pause identifier")
	}
	f := h.f
	cfg := h.node.Transport.(*http.Transport).TLSClientConfig
	client, err := NewReportClient(h.server.URL, identity(f.options.Signer.Public().(ed25519.PublicKey)), f.e.Node, cfg.Certificates[0], cfg.RootCAs, 5*time.Second)
	must(t, err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var cursor string
	for {
		page, err := client.Commands(ctx, f.e, f.options.Owner, 32, cursor)
		must(t, err)
		for _, item := range page.Commands {
			env, _, err := command.VerifyEnvelope(item.Document, f.options.Owner)
			must(t, err)
			if env.Request.Operation != string(operation) {
				continue
			}
			if env.Request.Kind != "pause" || env.Request.Domain != id("domain") {
				t.Fatal("wrong pause scope")
			}
			ack := commandAck(t, f, item.Document)
			receipt, err := client.AcknowledgeCommand(ctx, f.e, f.options.Owner, item.Document, ack)
			must(t, err)
			if receipt.Operation != string(operation) || receipt.State != "COMPLETE" {
				t.Fatal("missing terminal pause receipt")
			}
			must(t, os.Rename(filepath.Join(dir, "ack-pause"), filepath.Join(dir, "ack-pause-done")))
			return
		}
		if len(page.Commands) == 0 || page.NextCursor == "" || page.NextCursor == cursor {
			t.Fatal("pause missing from authenticated queue")
		}
		cursor = page.NextCursor
	}
}
