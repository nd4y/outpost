package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

// A delegated S3 upload covers both generations. Explicit WebDAV uploads
// repeat just the newer one. Neither route needs to remain scheduled.
func TestExternalPinsRetainIndependentTargetsAfterRestart(t *testing.T) {
	f := newFixture(t)
	w := f.nodes[0]
	ctx := t.Context()
	trust := f.domain.Trust
	base := DomainDirectory(w.dir, trust)
	replica, err := generation.Open(filepath.Join(base, "replica"), trust, false)
	must(t, err)
	defer replica.Close()
	store, err := filekit.OpenStore(filepath.Join(f.base, "source-kit"), f.dataOwner, false)
	must(t, err)
	defer store.Close()
	path := filepath.Join(f.base, "pin-input")
	must(t, os.WriteFile(path, []byte("second encrypted version"), 0600))
	version, err := store.Backup(ctx, path, filekit.BackupOptions{Names: []string{"dataset/данные.bin"}})
	must(t, err)
	next, err := generation.Seal(ctx, store, []string{version.Version}, replica, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch, Sequence: 2,
		Parent: f.generation, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat}, f.writer)
	must(t, err)

	pub, planner := key(t)
	f.domain.Planner = pub
	f.domain.Placement.Edges = nil
	f.domain.Placement.AllowedClasses = append(f.domain.Placement.AllowedClasses, "external")
	f.cfg.Limits.Parallel = 1
	f.cfg.Limits.AttemptMillis = 60000
	f.cfg.Limits.OperationMillis = upload.MaxAttemptMillis
	workers := []upload.Worker{{ID: w.node, Class: "trusted", PublicKey: w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)}}
	targets := map[string]*teststore.Server{}
	for _, kind := range []string{"s3", "webdav"} {
		s := teststore.New(t, teststore.Options{Kind: kind, MaxObject: 1 << 20,
			Namespace: storage.Hash([]byte(trust.Domain + "/" + trust.Repository)),
			Logins:    map[string]teststore.Login{w.node: {Secret: storage.Hash([]byte("fixture/" + kind))}}})
		profile := storage.Profile{Kind: kind, Endpoint: s.Endpoint(), Namespace: s.Options.Namespace, MaxObjectBytes: 1 << 20,
			Concurrency: 1, RequestsPerSecond: 1000, Attempts: 2, TimeoutMillis: 5000, CredentialScope: "namespace", NoDelete: true}
		if kind == "s3" {
			profile.Region = s.Options.Region
		}
		id := profile.ID()
		targets[id] = s
		f.cfg.Targets = append(f.cfg.Targets, control.Target{ID: id, Profile: profile})
		f.domain.Placement.Targets = append(f.domain.Placement.Targets, id)
		f.domain.Placement.CloudEdges = append(f.domain.Placement.CloudEdges, policy.CloudEdge{Node: w.node, Target: id})
	}
	w.resolve = func(_ context.Context, profile storage.Profile) (*storage.Backend, error) {
		s := targets[profile.ID()]
		if s == nil {
			return nil, ErrDenied
		}
		return storage.New(profile, storage.Credentials{Access: w.node, Secret: s.Options.Logins[w.node].Secret, ExpiresUnix: f.cfg.ExpiresUnix}, s.Roots)
	}
	a, b := f.cfg.Targets[0], f.cfg.Targets[1]
	raw, err := upload.SignDelegation(upload.Delegation{Format: upload.DelegationFormat, Trust: trust, Epoch: 1,
		Profile: a.Profile, AllowedClasses: []string{"trusted"}, Workers: workers,
		StartMillis: f.cfg.NotBefore * 1000, ExpiresUnix: f.cfg.ExpiresUnix, SlotMillis: 10000}, planner)
	must(t, err)
	f.cfg.Uploads = []json.RawMessage{raw}
	oldOp, newOp := upload.DelegatedOperation(raw, f.generation), upload.DelegatedOperation(raw, next)
	var jobs []control.Job
	for _, name := range []string{"first", "repeat"} {
		op := storage.Hash([]byte(name))
		body, err := upload.Build(ctx, replica, next, upload.Plan{Format: upload.Format, Operation: op, Profile: b.Profile,
			AllowExternal: true, AllowedClasses: []string{"trusted"}, Workers: workers, StartMillis: time.Now().UnixMilli(),
			ExpiresUnix: f.cfg.ExpiresUnix, SlotMillis: 10000}, planner)
		must(t, err)
		jobs = append(jobs, control.Job{Operation: op, Domain: trust.Domain, Executor: w.node, Target: b.ID, Kind: "upload", Generation: next, Plan: body})
	}
	f.config(t, 0, jobs)
	stop := start(t, w)
	waitFor(t, 90*time.Second, func() bool {
		return complete(w, oldOp) && complete(w, newOp) && complete(w, jobs[0].Operation) && complete(w, jobs[1].Operation)
	})
	stop()

	// Retire the older generation under actual local authority. Replacement
	// policy retains the destinations, but has no grants and no upload jobs.
	state, err := replica.Status(ctx)
	must(t, err)
	permit, err := generation.SignPermit(generation.Permit{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository,
		Epoch: trust.Epoch, Operation: storage.Hash([]byte("local retirement")), Revision: state.Revision, Retire: []string{f.generation}}, f.maintenance)
	must(t, err)
	_, err = replica.Maintain(ctx, permit)
	must(t, err)
	left, err := replica.Inventory(ctx)
	must(t, err)
	if len(left) != 1 || left[0].Generation != next {
		t.Fatal("local retirement did not leave exactly the newer generation")
	}
	f.cfg.Revision++
	f.cfg.Uploads = nil
	f.cfg.Limits.OperationMillis = 0
	cfg := f.config(t, 0, nil)
	must(t, w.admit(ctx, cfg))
	options := Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots}
	must(t, w.Close())
	reopened, err := Open(options)
	must(t, err)
	defer reopened.Close()
	reopened.resolve = func(context.Context, storage.Profile) (*storage.Backend, error) {
		t.Fatal("local observation tried to resolve storage")
		return nil, ErrDenied
	}
	check := func(t *testing.T, target, state string, want ...string) {
		t.Helper()
		report, err := reopened.ExternalPins(ctx, trust.Domain, target)
		must(t, err)
		slices.Sort(want)
		if report.Format != "outpost-external-pins-1" || report.Node != w.node || report.Domain != trust.Domain ||
			report.Repository != trust.Repository || report.Epoch != trust.Epoch || report.Target != target || report.Revision != cfg.Revision ||
			report.State != state || report.Generations == nil || !slices.Equal(report.Generations, want) {
			t.Fatalf("unexpected local set: state=%s size=%d", report.State, len(report.Generations))
		}
		encoded, err := json.Marshal(report)
		must(t, err)
		for _, private := range []string{f.base, a.Profile.Endpoint, b.Profile.Endpoint, oldOp, newOp, jobs[0].Operation} {
			if bytes.Contains(encoded, []byte(private)) {
				t.Fatal("pin report exposed local or operation detail")
			}
		}
	}
	check(t, a.ID, "OBSERVED", next, f.generation)
	check(t, b.ID, "OBSERVED", next)

	t.Run("receipt-disagreement", func(t *testing.T) {
		before, err := reopened.Status(ctx)
		must(t, err)
		original := before.Jobs[oldOp]
		must(t, reopened.update(ctx, func(s *Status) error {
			broken := original
			broken.Receipt = s.Jobs[newOp].Receipt
			s.Jobs[oldOp] = broken
			return nil
		}))
		defer func() {
			must(t, reopened.update(ctx, func(s *Status) error {
				s.Jobs[oldOp] = original
				return nil
			}))
		}()
		check(t, a.ID, "UNKNOWN", next)
		check(t, b.ID, "OBSERVED", next)
	})
	t.Run("missing-lock", func(t *testing.T) {
		name := filepath.Join(base, "uploads", oldOp, "queue.lock")
		must(t, os.Rename(name, name+".held"))
		defer func() { must(t, os.Rename(name+".held", name)) }()
		check(t, a.ID, "UNKNOWN", next)
		check(t, b.ID, "OBSERVED", next)
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("observation recreated the queue lock")
		}
	})
	t.Run("plan-damage", func(t *testing.T) {
		name := filepath.Join(base, "uploads", newOp, "queue.json")
		saved, err := os.ReadFile(name)
		must(t, err)
		defer func() { must(t, os.WriteFile(name, saved, 0600)) }()
		bad := bytes.Replace(saved, []byte(`"slotMillis":10000`), []byte(`"slotMillis":10001`), 1)
		if bytes.Equal(saved, bad) {
			t.Fatal("missing delegated plan")
		}
		must(t, os.WriteFile(name, bad, 0600))
		check(t, a.ID, "UNKNOWN", f.generation)
	})
	check(t, a.ID, "OBSERVED", next, f.generation)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := reopened.ExternalPins(canceled, trust.Domain, a.ID); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost")
	}
	if _, err := reopened.ExternalPins(ctx, storage.Hash([]byte("other domain")), a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("foreign domain allowed")
	}
	if _, err := reopened.ExternalPins(ctx, trust.Domain, storage.Hash([]byte("other target"))); !errors.Is(err, ErrDenied) {
		t.Fatal("foreign target allowed")
	}

	// Switch policy between snapshot and final read. The new signed policy
	// removes A's route, while its completed jobs remain on disk.
	cfg.Revision++
	cfg.Domains[0].Placement.CloudEdges = cfg.Domains[0].Placement.CloudEdges[1:]
	cfg.Domains[0].Placement.Targets = []string{b.ID}
	replacement, err := control.Sign(cfg, f.owner)
	must(t, err)
	checks := 0
	reopened.guard = func(context.Context) error {
		checks++
		if checks == 2 {
			return reopened.cache.Accept(ctx, replacement, time.Now())
		}
		return nil
	}
	report, err := reopened.ExternalPins(ctx, trust.Domain, a.ID)
	reopened.guard = nil
	if !errors.Is(err, control.ErrInactive) || len(report.Generations) != 0 {
		t.Fatal("obsolete policy returned pins")
	}
	if _, err = reopened.ExternalPins(ctx, trust.Domain, a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("withdrawn route returned pins")
	}
	must(t, reopened.admit(ctx, cfg))
	check(t, b.ID, "OBSERVED", next)
}
