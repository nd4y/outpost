package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

// Use signed replacement revisions instead of sleeping across second boundaries.
// A revision can be current on the node while one of its domains has expired.
func domainJobView(t *testing.T, w *Worker, cfg control.Config) *view {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	must(t, cfg.Active(time.Now()))
	must(t, w.admit(ctx, cfg))
	status, err := w.Status(ctx)
	must(t, err)
	scope, err := cfg.CompileAutonomy()
	must(t, err)
	v := &view{cfg: cfg, ctx: ctx, cancel: cancel, autonomy: scope, controls: status.Controls}
	must(t, w.resetDiscovery(ctx, v))
	return v
}

// Read back the signature that the fixture committed, just like Worker.start.
func signedDiscoveryView(t *testing.T, w *Worker) *view {
	t.Helper()
	cfg, err := w.cache.CurrentNow(t.Context())
	must(t, err)
	v := domainJobView(t, w, cfg)
	w.bindRequestPolicy(v)
	return v
}

func TestDomainExpiryPreservesDiscoveryAndAttempts(t *testing.T) {
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	w := f.nodes[0]
	rule, _ := f.rules()
	job := rule.Job(f.domain.Trust, f.generation)
	ctx := t.Context()
	f.replicationConfig(t, 0, 1, rule)
	active := signedDiscoveryView(t, w)
	entries := []generation.InventoryEntry{{Generation: f.generation, Sequence: 1}}
	must(t, w.admitDiscovered(ctx, active, rule, entries))
	must(t, w.recordDiscovery(ctx, active, rule, 1, nil))
	attempt, err := w.beginJob(active, job)
	must(t, err)
	if attempt != 1 {
		t.Fatal("missing initial attempt number")
	}
	active.cancel()

	f.domain.OfflineUntilUnix = f.cfg.NotBefore + 1
	expired := domainJobView(t, w, f.replicationConfig(t, 0, 2, rule))
	before, err := w.Status(ctx)
	must(t, err)
	if got := before.Jobs[job.Operation]; got.Phase != "QUEUED" || got.Attempts != 1 {
		t.Fatal("interrupted authorized job lost its place")
	}
	if attempt, err = w.beginJob(expired, job); attempt != 0 || !errors.Is(err, control.ErrInactive) {
		t.Fatal("expired job counted another attempt", err)
	}
	next := rule.Job(f.domain.Trust, storage.Hash([]byte("next")))
	if err = w.admitDerived(ctx, expired, []control.Job{next}); !errors.Is(err, control.ErrInactive) {
		t.Fatal("a late discovery queued a new job", err)
	}
	must(t, w.recordDiscovery(ctx, expired, rule, 0, context.DeadlineExceeded))
	discovery, err := w.DiscoveryStatus(ctx)
	must(t, err)
	if route := discovery.Routes[rule.ID(f.domain.Trust)]; route.Phase != "DISCOVERED" || route.Generations != 1 {
		t.Fatal("late timeout replaced the last successful inventory")
	}
	after, err := w.Status(ctx)
	must(t, err)
	if !reflect.DeepEqual(before.Jobs, after.Jobs) || expired.ctx.Err() != nil {
		t.Fatal("domain expiry modified the queue or stopped the node")
	}
	expired.cancel()

	f.domain.OfflineUntilUnix = 0
	renewed := domainJobView(t, w, f.replicationConfig(t, 0, 3, rule))
	attempt, err = w.beginJob(renewed, job)
	must(t, err)
	if attempt != 2 {
		t.Fatal("renewal returned the wrong attempt")
	}
	after, err = w.Status(ctx)
	must(t, err)
	if got := after.Jobs[job.Operation]; got.Phase != "RUNNING" || got.Attempts != 2 {
		t.Fatal("renewal did not resume the retained job")
	}
}

func TestExpiredDomainDiscoveryKeepsUnknownScopeDenied(t *testing.T) {
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	f.domain.OfflineUntilUnix = f.cfg.NotBefore + 1
	push, pull := f.rules()
	push.Repair = true
	w := f.nodes[1]
	// Deliberately admit the signed revision without opening a replica.
	// An expired domain must not turn into a permanent queue denial.
	w.active = domainJobView(t, w, f.replicationConfig(t, 1, 1, push, pull))
	defer func() { w.active = nil }()
	check := func(peer int, domain, resource, ruleID string, want int) {
		t.Helper()
		leaf := f.nodes[peer].cert.Leaf
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: f.ca.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		must(t, err)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/"+domain+"/"+resource, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
		r.Header.Set("Outpost-Replication", ruleID)
		r.Header.Set("Outpost-Required-Revision", "1")
		out := httptest.NewRecorder()
		if resource == "inventory" {
			w.serveInventory(out, r, domain)
		} else {
			w.serveDiscovery(out, r, domain, true)
		}
		retry, body := "", "denied\n"
		if want == http.StatusServiceUnavailable {
			retry, body = "1", "inactive\n"
		}
		if out.Code != want || out.Header().Get("Retry-After") != retry || out.Body.String() != body {
			t.Fatalf("%s to peer %d returned %d, want %d with the expected retry and no metadata", resource, peer, out.Code, want)
		}
	}
	unknown := storage.Hash([]byte("unknown"))
	for _, tc := range []struct {
		peer     int
		rule     control.Replication
		resource string
	}{{2, pull, "inventory"}, {0, push, "repair-needs"}} {
		id := tc.rule.ID(f.domain.Trust)
		check(tc.peer, tc.rule.Domain, tc.resource, id, http.StatusServiceUnavailable)
		check(tc.peer, unknown, tc.resource, id, http.StatusForbidden)
		check(tc.peer, tc.rule.Domain, tc.resource, unknown, http.StatusForbidden)
		check(2-tc.peer, tc.rule.Domain, tc.resource, id, http.StatusForbidden)
	}
}

func domainUploadFixture(t *testing.T) (*fixture, control.Job) {
	t.Helper()
	f := newFixture(t)
	w := f.nodes[0]
	pub, planner := key(t)
	f.domain.Planner = pub
	f.domain.ExternalAuditIntervalSeconds = 1800
	f.domain.Placement.Edges = nil
	f.domain.Placement.AllowedClasses = append(f.domain.Placement.AllowedClasses, "external")
	p := storage.Profile{Kind: "webdav", Endpoint: "https://storage.invalid/collection",
		Namespace: storage.Hash([]byte(f.domain.Trust.Domain + "/" + f.domain.Trust.Repository)), MaxObjectBytes: 64 << 10,
		Concurrency: 1, RequestsPerSecond: 1, Attempts: 1, TimeoutMillis: 1000, CredentialScope: "namespace", NoDelete: true}
	f.cfg.Targets = []control.Target{{ID: p.ID(), Profile: p}}
	f.domain.Placement.Targets = []string{p.ID()}
	f.domain.Placement.CloudEdges = []policy.CloudEdge{{Node: w.node, Target: p.ID()}}
	grant := upload.Delegation{Format: upload.DelegationFormat, Trust: f.domain.Trust, Epoch: 1, Profile: p, AllowedClasses: []string{"trusted"},
		Workers:     []upload.Worker{{ID: w.node, Class: "trusted", PublicKey: w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)}},
		StartMillis: f.cfg.NotBefore * 1000, ExpiresUnix: f.cfg.ExpiresUnix, SlotMillis: 1000}
	raw, err := upload.SignDelegation(grant, planner)
	must(t, err)
	f.cfg.Uploads = []json.RawMessage{raw}
	return f, control.UploadJob(raw, grant, f.generation, w.node)
}

func TestDomainExpiryPreservesUploadPlanAndPin(t *testing.T) {
	f, job := domainUploadFixture(t)
	w := f.nodes[0]
	ctx := t.Context()
	r, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	defer r.Close()
	active := domainJobView(t, w, f.config(t, 0, nil))
	active.domains = map[string]*domainState{job.Domain: {replica: r}}
	must(t, w.discoverUploads(active))
	plan, err := w.planUpload(ctx, active, job, r)
	must(t, err)
	active.cancel()

	f.domain.OfflineUntilUnix = f.cfg.NotBefore + 1
	f.cfg.Revision++
	expired := domainJobView(t, w, f.config(t, 0, nil))
	must(t, w.discoverUploads(expired))
	if _, err = w.planUpload(ctx, expired, job, r); !errors.Is(err, control.ErrInactive) {
		t.Fatal("expired domain resumed the cached upload", err)
	}
	saved, err := w.state.Read("upload-plan-" + job.Operation + ".json")
	must(t, err)
	status, err := r.Status(ctx)
	must(t, err)
	if _, ok := status.Pins[planningPin(job)]; !ok || !bytes.Equal(plan, saved) {
		t.Fatal("expiry changed the plan or released its pin")
	}
	route, err := w.DiscoveryStatus(ctx)
	must(t, err)
	queued, err := w.Status(ctx)
	must(t, err)
	if route.Routes[job.Delegation].Phase != "DISCOVERED" || queued.Jobs[job.Operation].Phase != "QUEUED" {
		t.Fatal("inactive upload discovery replaced earlier progress")
	}
}

func TestDomainExpiryBoundsExternalAuditEvidence(t *testing.T) {
	f, job := domainUploadFixture(t)
	w := f.nodes[0]
	ctx := t.Context()
	active := domainJobView(t, w, f.config(t, 0, nil))
	must(t, w.admitDerived(ctx, active, []control.Job{job}))
	// Seed only a historical receipt and audit. No target access is required
	// to report their scope or reject a new audit outside the domain window.
	now := time.Now().Unix()
	raw, err := json.Marshal(upload.Receipt{Target: job.Target, Generation: job.Generation, Operation: job.Operation,
		Executor: job.Executor, Verification: "full-target-readback", ObservedUnix: now})
	must(t, err)
	must(t, w.update(ctx, func(s *Status) error {
		item := s.Jobs[job.Operation]
		item.Phase, item.UpdatedUnix, item.Receipt = "COMPLETE", now, raw
		s.Jobs[job.Operation] = item
		return nil
	}))
	store, err := statefile.OpenAt(w.root, externalScheduleDirectory, 4096, true)
	must(t, err)
	defer store.Close()
	store.Admit = w.admission(externalScheduleDirectory)
	interval := f.domain.ExternalAuditIntervalSeconds
	record := w.externalAuditScope(job, interval)
	record.State, record.FinishedUnix, record.PolicyExpiresUnix = "MISSING", now, active.cfg.ExpiresUnix
	must(t, w.commitScheduledAudit(ctx, store, active.cfg.Revision, job.Domain, record))
	active.cancel()

	f.cfg.Revision++
	f.domain.OfflineUntilUnix = now + 600
	shorter := domainJobView(t, w, f.config(t, 0, nil))
	enrollment := workerEnrollment(t, f, 0)
	snapshot, err := w.ManagementSnapshot(ctx, enrollment, job.Domain)
	must(t, err)
	if len(snapshot.ExternalCopies) != 1 || snapshot.ExternalCopies[0].Audit == nil ||
		snapshot.ExternalCopies[0].Audit.ExpiresUnix != f.domain.OfflineUntilUnix {
		t.Fatal("audit freshness exceeded the shorter signed window")
	}
	shorter.cancel()

	f.cfg.Revision++
	f.domain.OfflineUntilUnix = f.cfg.NotBefore + 1
	expired := domainJobView(t, w, f.config(t, 0, nil))
	window := scheduledExternalProfile(job.Operation, interval)
	if _, err = w.auditRetainedUpload(ctx, job.Operation, window, true, nil, 0); !errors.Is(err, control.ErrInactive) {
		t.Fatal("expired audit reached the target or queue", err)
	}
	if _, err = w.ScheduledExternalAuditStatus(ctx, job.Operation); !errors.Is(err, control.ErrInactive) {
		t.Fatal("expired evidence was presented as current", err)
	}
	late := record
	late.State = "UNAVAILABLE"
	if err = w.commitScheduledAudit(ctx, store, expired.cfg.Revision, job.Domain, late); !errors.Is(err, control.ErrInactive) {
		t.Fatal("late audit committed after domain expiry", err)
	}
	retained, err := readScheduledExternalAudit(store, record)
	must(t, err)
	if !reflect.DeepEqual(retained, record) {
		t.Fatal("expiry replaced the historical audit")
	}
	snapshot, err = w.ManagementSnapshot(ctx, enrollment, job.Domain)
	must(t, err)
	if len(snapshot.ExternalCopies) != 1 || snapshot.ExternalCopies[0].Audit != nil ||
		snapshot.ExternalCopies[0].ReceiptDigest != storage.Hash(raw) {
		t.Fatal("inactive domain disclosed a current audit or lost its receipt")
	}
}
