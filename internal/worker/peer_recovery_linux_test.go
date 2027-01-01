package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// A already has a sealed generation. Add an unrelated file in G2 so a
// whole-generation restore cannot accidentally pass the selection checks.
func peerRecoverySecondGeneration(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := t.Context()
	trust := f.domain.Trust
	holder, err := generation.Open(filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica"), trust, false)
	must(t, err)
	defer holder.Close()
	store, err := filekit.OpenStore(filepath.Join(f.base, "source-kit"), f.dataOwner, false)
	must(t, err)
	defer store.Close()
	other := filepath.Join(f.base, "other")
	must(t, os.WriteFile(other, []byte("unselected"), 0600))
	stats, err := store.Backup(ctx, other, filekit.BackupOptions{Names: []string{"other.bin"}})
	must(t, err)
	id, err := generation.Seal(ctx, store, []string{f.version, stats.Version}, holder, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Sequence: 2, Parent: f.generation, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat,
	}, f.writer)
	must(t, err)
	return id
}

func peerRecoveryFixture(t *testing.T, second bool) (*fixture, control.Config, PeerRecoveryRequest, *atomic.Int64) {
	t.Helper()
	f := newFixture(t)
	holder, reader := f.nodes[0], f.nodes[1]
	id := f.generation
	if second {
		id = peerRecoverySecondGeneration(t, f)
	}
	server, err := holder.HTTPServer()
	must(t, err)
	requests := new(atomic.Int64)
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		holder.ServeHTTP(w, r)
	}))
	endpoint.TLS = server.TLSConfig
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)

	f.cfg.Limits.AttemptMillis = 60000
	f.cfg.Limits.OperationMillis = (3 * time.Minute).Milliseconds()
	f.cfg.Nodes = slices.Clone(f.cfg.Nodes[:2])
	f.cfg.Nodes[0].Endpoint = endpoint.URL
	f.domain.Placement.Holders = []string{holder.node, reader.node}
	f.domain.Placement.Edges = []policy.Edge{{From: holder.node, To: reader.node, Mode: "pull"}}
	job := control.Job{Operation: storage.Hash([]byte("selected restore")), Generation: id, Domain: f.domain.Trust.Domain,
		Kind: "pull", Peer: holder.node, Executor: reader.node, PeerRevision: 1}
	f.config(t, 0, []control.Job{job})
	cfg := f.config(t, 1, []control.Job{job})
	raw, err := reader.cache.Raw(t.Context())
	must(t, err)
	enrollment := workerEnrollment(t, f, 1)
	grant, err := management.VerifyEnrollment(enrollment, reader.owner)
	must(t, err)
	req := PeerRecoveryRequest{Format: PeerRecoveryFormat, Tenant: grant.Tenant, Domain: job.Domain, Peer: job.Peer,
		Operation: job.Operation, Generation: id, PolicySHA256: storage.Hash(raw), Enrollment: enrollment}

	// Only A runs its normal service. B must not run a background replication
	// job or obtain the data key to make the explicit recovery read succeed.
	start(t, holder)
	waitFor(t, time.Minute, func() bool {
		holder.mu.Lock()
		defer holder.mu.Unlock()
		return holder.active != nil && holder.active.ctx.Err() == nil
	})
	return f, cfg, req, requests
}

func TestWorkerPeerRecoverySelectedVersion(t *testing.T) {
	f, _, req, requests := peerRecoveryFixture(t, true)
	ctx := t.Context()
	reader := f.nodes[1]
	input := filepath.Join(f.base, "input")
	before, err := os.Stat(input)
	must(t, err)
	must(t, os.Remove(input))
	out := filepath.Join(f.base, "selected")
	calls := 0
	var selectedBytes int64
	result, err := reader.ReadPeerRecovery(ctx, req, func(call context.Context, trust generation.Trust, raw []byte, fetch func(context.Context, generation.Object) ([]byte, error)) error {
		calls++
		if trust.Domain != req.Domain || trust.Repository != f.domain.Trust.Repository || trust.Epoch != f.domain.Trust.Epoch ||
			!bytes.Equal(trust.Writer, f.domain.Trust.Writer) || !bytes.Equal(trust.Maintenance, f.domain.Trust.Maintenance) ||
			storage.Hash(raw) != req.Generation {
			t.Fatal("wrong recovery authority or catalog")
		}
		catalog, err := generation.VerifyCatalog(raw, trust)
		must(t, err)
		if len(catalog.Kits) != 2 {
			t.Fatal("expected a choice of two versions")
		}
		selected := make(map[generation.Object]bool)
		for _, k := range catalog.Kits {
			if k.Version == f.version {
				selected[k.Root] = true
				for _, obj := range k.Objects {
					selected[obj] = true
				}
			}
		}
		read := func(ctx context.Context, ref generation.Object) ([]byte, error) {
			if !selected[ref] {
				t.Fatal("requested an object outside the selected version")
			}
			data, err := fetch(ctx, ref)
			selectedBytes += int64(len(data))
			return data, err
		}
		owner, err := f.dataOwner.RecoveryMaterial()
		must(t, err)
		if len(owner.SigningKey) != 0 {
			t.Fatal("recovery reader received signing material")
		}
		receipt, err := generation.RecoverCatalog(call, req.Generation, raw, trust, owner,
			generation.RecoverySelection{Versions: []string{f.version}}, read, out)
		if err == nil && (!receipt.CheckpointMatch || receipt.Generation != req.Generation || receipt.Sequence != 2 ||
			receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(f.content))) {
			t.Fatal("wrong recovery receipt", receipt)
		}
		return err
	})
	must(t, err)
	if calls != 1 || result.CleanupPending || selectedBytes <= 0 || result.ObjectBytesReceived != selectedBytes || requests.Load() < 4 {
		t.Fatal("missing recovery read or unconfirmed lease release", result)
	}
	path := filepath.Join(out, "dataset", "данные.bin")
	got, err := os.ReadFile(path)
	must(t, err)
	info, err := os.Stat(path)
	must(t, err)
	if !bytes.Equal(got, f.content) || info.Mode().Perm() != before.Mode().Perm() || !info.ModTime().Equal(before.ModTime()) {
		t.Fatal("selected file or attributes differ")
	}
	if _, err := os.Lstat(filepath.Join(out, "other.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unselected file was published", err)
	}
	at := requests.Load()
	must(t, reader.ReleasePeerRecovery(ctx, req))
	if requests.Load() != at {
		t.Fatal("released operation made another request")
	}
	status, err := reader.Status(ctx)
	must(t, err)
	if len(status.Jobs) != 0 {
		t.Fatal("selected read admitted replication work")
	}
	dir := filepath.Join(DomainDirectory(reader.dir, f.domain.Trust), "replica")
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("selected read created local replica state", err)
	}
}

func TestWorkerPeerRecoveryRejectsInvalidScope(t *testing.T) {
	f, cfg, req, requests := peerRecoveryFixture(t, false)
	reader := f.nodes[1]
	ctx := t.Context()
	deny := func(t *testing.T, candidate PeerRecoveryRequest) {
		t.Helper()
		at := requests.Load()
		got, err := reader.ReadPeerRecovery(ctx, candidate, func(context.Context, generation.Trust, []byte, func(context.Context, generation.Object) ([]byte, error)) error {
			t.Fatal("unauthorized recovery reached the consumer")
			return nil
		})
		if !errors.Is(err, ErrDenied) || got.ObjectBytesReceived != 0 {
			t.Fatal("expected a local denial", got, err)
		}
		if err := reader.ReleasePeerRecovery(ctx, candidate); !errors.Is(err, ErrDenied) || requests.Load() != at {
			t.Fatal("unauthorized request reached the holder or acknowledged a release", err)
		}
		status, err := reader.Status(ctx)
		must(t, err)
		if status.Controls != nil && status.Controls.PeerRecoveryOnly {
			t.Fatal("denied request claimed the directory")
		}
	}
	t.Run("legacy state without signed controls", func(t *testing.T) {
		must(t, reader.MigrateControls(ctx, true))
		deny(t, req)
		must(t, reader.MigrateControls(ctx, false))
	})
	other := storage.Hash([]byte("different scope"))
	foreignEnrollment := workerEnrollment(t, f, 0)
	for name, replace := range map[string]func(*PeerRecoveryRequest){
		"format":       func(r *PeerRecoveryRequest) { r.Format = "" },
		"tenant":       func(r *PeerRecoveryRequest) { r.Tenant = other },
		"domain":       func(r *PeerRecoveryRequest) { r.Domain = other },
		"peer":         func(r *PeerRecoveryRequest) { r.Peer = other },
		"operation":    func(r *PeerRecoveryRequest) { r.Operation = other },
		"generation":   func(r *PeerRecoveryRequest) { r.Generation = other },
		"policy":       func(r *PeerRecoveryRequest) { r.PolicySHA256 = other },
		"another node": func(r *PeerRecoveryRequest) { r.Enrollment = foreignEnrollment },
	} {
		t.Run(name, func(t *testing.T) {
			bad := req
			replace(&bad)
			deny(t, bad)
		})
	}
	for name, change := range map[string]func(*management.Enrollment){
		"expired":    func(g *management.Enrollment) { g.ExpiresUnix = g.NotBefore + 1 },
		"future":     func(g *management.Enrollment) { g.NotBefore = g.ExpiresUnix - 1 },
		"revoked":    func(g *management.Enrollment) { g.Revoked = true },
		"class":      func(g *management.Enrollment) { g.Class = "untrusted" },
		"repository": func(g *management.Enrollment) { g.Domains[0].Repository = other },
		"epoch":      func(g *management.Enrollment) { g.Domains[0].Epoch++ },
		"signature":  func(g *management.Enrollment) {},
	} {
		t.Run(name, func(t *testing.T) {
			g, err := management.VerifyEnrollment(req.Enrollment, reader.owner)
			must(t, err)
			change(&g)
			signer := f.owner
			if name == "signature" {
				_, signer = key(t)
			}
			bad := req
			bad.Enrollment, err = management.SignEnrollment(g, signer)
			must(t, err)
			deny(t, bad)
		})
	}

	// Accept valid signed documents under new revisions and refresh the digest.
	// Each refusal must come from the document's contents, not a stale hash.
	revision := cfg.Revision
	install := func(t *testing.T, c control.Config) PeerRecoveryRequest {
		t.Helper()
		revision++
		c.Revision = revision
		raw, err := control.Sign(c, f.owner)
		must(t, err)
		must(t, reader.Accept(ctx, raw))
		r := req
		r.PolicySHA256 = storage.Hash(raw)
		return r
	}
	t.Run("source with push only", func(t *testing.T) {
		c := cfg
		d := f.domain
		d.Placement.Holders = []string{req.Peer}
		d.Placement.Transit = []string{reader.node}
		d.Placement.Edges = []policy.Edge{{From: reader.node, To: req.Peer, Mode: "push"}}
		c.Domains, c.Jobs = []control.Domain{d}, nil
		deny(t, install(t, c))
	})
	t.Run("transit node with pull but no holder admission", func(t *testing.T) {
		c := cfg
		d := f.domain
		d.Placement.Holders = []string{req.Peer}
		d.Placement.Transit = []string{reader.node}
		c.Domains = []control.Domain{d}
		deny(t, install(t, c))
	})
	t.Run("repair grant", func(t *testing.T) {
		c := cfg
		c.Jobs = slices.Clone(cfg.Jobs)
		c.Jobs[0].Repair = other
		deny(t, install(t, c))
	})
	t.Run("additional explicit job", func(t *testing.T) {
		c := cfg
		extra := cfg.Jobs[0]
		extra.Operation = other
		c.Jobs = []control.Job{cfg.Jobs[0], extra}
		deny(t, install(t, c))
	})
	t.Run("autonomous replication", func(t *testing.T) {
		c := cfg
		rule := control.Replication{Domain: req.Domain, From: req.Peer, To: reader.node, Mode: "pull", Epoch: 1, PeerRevision: 1}
		c.Jobs, c.Replication = nil, []control.Replication{rule}
		r := install(t, c)
		r.Operation = rule.Job(f.domain.Trust, req.Generation).Operation
		deny(t, r)
	})
	t.Run("untrusted reader", func(t *testing.T) {
		c := cfg
		c.Nodes = slices.Clone(cfg.Nodes)
		c.Nodes[1].Class = "untrusted"
		r := install(t, c)
		deny(t, r)
		g, err := management.VerifyEnrollment(r.Enrollment, reader.owner)
		must(t, err)
		g.Class = "untrusted"
		r.Enrollment, err = management.SignEnrollment(g, f.owner)
		must(t, err)
		deny(t, r)
	})
	t.Run("domain expired before policy", func(t *testing.T) {
		c := cfg
		c.Domains = slices.Clone(cfg.Domains)
		c.Domains[0].OfflineUntilUnix = c.NotBefore + 1
		deny(t, install(t, c))
	})
	t.Run("operator hold", func(t *testing.T) {
		controlled := *f
		controlled.cfg.Revision = revision + 1
		_, command := workerCommandFixture(t, &controlled, 1, cfg.Jobs)
		revision = controlled.cfg.Revision
		// Even before the pause, a command-enabled reader is not dedicated.
		raw, err := reader.cache.Raw(ctx)
		must(t, err)
		withCommands := req
		withCommands.PolicySHA256 = storage.Hash(raw)
		deny(t, withCommands)
		pause := command("pause", "", 1)
		ack, err := reader.ExecuteCommand(ctx, pause)
		must(t, err)
		if verifyWorkerAck(t, reader, pause, ack).State != "COMPLETE" {
			t.Fatal("pause did not take effect")
		}
		r := install(t, cfg)
		status, err := reader.Status(ctx)
		must(t, err)
		if !status.Controls.paused(req.Domain, req.Operation) {
			t.Fatal("signed hold did not survive the policy update")
		}
		deny(t, r)
	})
}

func TestWorkerPeerRecoveryReaderSurvivesRestart(t *testing.T) {
	f, cfg, req, requests := peerRecoveryFixture(t, false)
	reader := f.nodes[1]
	ctx := t.Context()
	if err := reader.ReleasePeerRecovery(ctx, req); !errors.Is(err, ErrDenied) || requests.Load() != 0 {
		t.Fatal("cleanup without a prior read was admitted", err)
	}
	s, err := reader.Status(ctx)
	must(t, err)
	before, err := json.Marshal(s.Controls)
	must(t, err)
	if s.Controls == nil || bytes.Contains(before, []byte(`"peerRecoveryOnly"`)) {
		t.Fatal("ordinary signed controls changed representation")
	}
	read := func(w *Worker) {
		t.Helper()
		result, err := w.ReadPeerRecovery(ctx, req, func(live context.Context, trust generation.Trust, raw []byte, fetch func(context.Context, generation.Object) ([]byte, error)) error {
			catalog, err := generation.VerifyCatalog(raw, trust)
			if err != nil {
				return err
			}
			_, err = fetch(live, catalog.Kits[0].Root)
			return err
		})
		must(t, err)
		if result.CleanupPending || result.ObjectBytesReceived == 0 {
			t.Fatal("missing selected data or lease release", result)
		}
	}
	read(reader)
	reopened, err := Open(Options{Directory: reader.dir, Node: reader.node, Owner: reader.owner, Certificate: reader.cert, Roots: reader.roots})
	must(t, err)
	defer reopened.Close()
	s, err = reopened.Status(ctx)
	must(t, err)
	if s.Controls == nil || !s.Controls.PeerRecoveryOnly {
		t.Fatal("reader role was not durable")
	}
	edited := *s.Controls
	edited.PeerRecoveryOnly = false
	if reopened.validateControls(&edited) == nil {
		t.Fatal("reader role was not signed")
	}
	mustDenyRun := func() {
		t.Helper()
		at := requests.Load()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := reopened.Run(bounded); !errors.Is(err, ErrDenied) {
			t.Fatal("scheduler entered a recovery directory", err)
		}
		status, err := reopened.Status(ctx)
		must(t, err)
		if requests.Load() != at || len(status.Jobs) != 0 || status.Revision != 0 {
			t.Fatal("scheduler fetched or admitted replication work")
		}
		dir := filepath.Join(DomainDirectory(reader.dir, f.domain.Trust), "replica")
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("scheduler created a replica", err)
		}
	}
	mustDenyRun()
	if err := reopened.MigrateControls(ctx, true); !errors.Is(err, ErrDenied) {
		t.Fatal("rollback removed the reader role", err)
	}
	// Reuse the same enrollment, signed policy digest and operation after RELEASED.
	read(reopened)
	cfg.Revision++
	raw, err := control.Sign(cfg, f.owner)
	must(t, err)
	must(t, reopened.Accept(ctx, raw))
	mustDenyRun()
}

func TestWorkerPeerRecoveryWaitingRunRechecksRole(t *testing.T) {
	f, _, req, requests := peerRecoveryFixture(t, false)
	reader := f.nodes[1]
	scheduler, err := Open(Options{Directory: reader.dir, Node: reader.node, Owner: reader.owner, Certificate: reader.cert, Roots: reader.roots})
	must(t, err)
	defer scheduler.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	// Run checks its guard at entry. Its monitor checks again only after
	// reading the initial status, while the execution lease is still ours.
	waiting := make(chan struct{})
	var checks atomic.Int64
	scheduler.guard = func(ctx context.Context) error {
		if checks.Add(1) == 2 {
			close(waiting)
		}
		return ctx.Err()
	}
	done := make(chan error, 1)
	started := false
	err = reader.lease.WithLock(ctx, func() error {
		route, err := reader.recoveryRoute(ctx, req)
		if err != nil {
			return err
		}
		started = true
		go func() { done <- scheduler.Run(ctx) }()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waiting:
		}
		// Stop at the durable boundary before creating the first peer journal.
		return reader.authorizeRecoveryRoute(ctx, route, true)
	})
	if err != nil {
		cancel()
	}
	if started {
		if runErr := <-done; !errors.Is(runErr, ErrDenied) {
			t.Fatalf("waiting scheduler used stale status: %v (admission %v)", runErr, err)
		}
	}
	must(t, err)
	s, err := reader.Status(t.Context())
	must(t, err)
	if requests.Load() != 0 || len(s.Jobs) != 0 || s.Revision != 0 || s.Controls == nil || !s.Controls.PeerRecoveryOnly {
		t.Fatal("scheduler crossed the durable reader boundary")
	}
}
