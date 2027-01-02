package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

// A second, real generation is available to the same worker but must never
// leave it. Track both the references and the opaque bodies, including roots.
func placementLocalOnly(t *testing.T, f *fixture) (control.Domain, string, [][]byte) {
	t.Helper()
	ctx := t.Context()
	owner, err := filekit.NewOwner()
	must(t, err)
	writer, signing := key(t)
	maintenance, _ := key(t)
	planner, _ := key(t)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("local repository")), Epoch: 1, Writer: writer, Maintenance: maintenance}
	d := control.Domain{Trust: trust, Planner: planner, Placement: policy.Placement{
		Domain: owner.Domain, Holders: []string{f.nodes[0].node}, AllowedClasses: []string{"trusted"},
	}}
	store, err := filekit.OpenStore(filepath.Join(f.base, "local-kit"), owner, true)
	must(t, err)
	defer store.Close()
	const name = "restricted-sample.bin"
	marker := []byte("only the original local holder may store this sample")
	input := filepath.Join(f.base, name)
	must(t, os.WriteFile(input, bytes.Repeat(marker, 256), 0600))
	version, err := store.Backup(ctx, input, filekit.BackupOptions{Names: []string{name}})
	must(t, err)
	dir := filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica")
	must(t, os.MkdirAll(dir, 0700))
	replica, err := generation.Open(dir, trust, true)
	must(t, err)
	defer replica.Close()
	id, err := generation.Seal(ctx, store, []string{version.Version}, replica, generation.Catalog{
		Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1,
		Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1,
	}, signing)
	must(t, err)
	raw, err := replica.Catalog(ctx, id)
	must(t, err)
	refs, err := generation.Dependencies(raw, trust)
	must(t, err)
	if len(refs) < 3 {
		t.Fatal("local control needs a root, descriptor and payload")
	}
	denied := [][]byte{marker, []byte(name), []byte(id), []byte(version.Version), []byte(owner.Domain)}
	for _, ref := range refs {
		data, err := replica.ReadObject(ctx, id, ref)
		must(t, err)
		denied = append(denied, []byte(ref.ID), data)
	}
	return d, id, denied
}

type placementResponse struct {
	http.ResponseWriter
	body bytes.Buffer
}

// Preserve the worker's transport deadlines through the observation wrapper.
func (w *placementResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *placementResponse) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.body.Write(p[:n])
	return n, err
}

func TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	a, b, c := f.nodes[0], f.nodes[1], f.nodes[2]
	f.cfg.Limits.AttemptMillis = 60000
	f.domain.Placement.Holders = []string{a.node, c.node}
	f.domain.Placement.Transit = []string{b.node}
	local, localID, denied := placementLocalOnly(t, f)
	// The permitted file must also remain opaque, even at the trusted bridge.
	denied = append(denied, []byte("данные.bin"), f.content[:48], f.content[len(f.content)/2:][:48], f.content[len(f.content)-48:])
	var exposed atomic.Bool
	check := func(data []byte) {
		for _, marker := range denied {
			if bytes.Contains(data, marker) {
				exposed.Store(true)
			}
		}
	}
	inspect := func(r *http.Request, data []byte) {
		check([]byte(r.RequestURI))
		for name, values := range r.Header {
			check([]byte(name + " " + strings.Join(values, " ")))
		}
		check(data)
	}
	var pushed, pulled, cloudBalance, bridgeRequests atomic.Int64
	bridge := f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bridgeRequests.Add(1)
			var body bytes.Buffer
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(r.Body, &body), r.Body}
			out := &placementResponse{ResponseWriter: w}
			next.ServeHTTP(out, r)
			inspect(r, body.Bytes())
			check(out.body.Bytes())
			if strings.Contains(r.URL.Path, "/objects/") {
				if r.Method == http.MethodPut && r.Header.Get("Outpost-Mode") == "push" {
					pushed.Add(int64(body.Len()))
				}
				if r.Method == http.MethodGet && r.Header.Get("Outpost-Mode") == "pull" {
					pulled.Add(int64(out.body.Len()))
				}
			}
		})
	})
	push, pull := f.jobs()
	trust := f.domain.Trust
	pub, planner := key(t)
	f.domain.Planner = pub
	// Only A needs cloud profiles. B and C receive just their peer policy.
	public := f.domain
	public.Placement.AllowedClasses = append(public.Placement.AllowedClasses, "external")
	cfg := f.cfg
	cfg.Node, cfg.Jobs = a.node, []control.Job{push}
	source, err := generation.Open(filepath.Join(DomainDirectory(a.dir, trust), "replica"), trust, false)
	must(t, err)
	defer source.Close()
	targets := map[string]*teststore.Server{}
	for _, kind := range []string{"s3", "webdav"} {
		s := teststore.New(t, teststore.Options{
			Kind: kind, Namespace: storage.Hash([]byte(trust.Domain + "/" + trust.Repository)),
			Logins: map[string]teststore.Login{a.node: {Secret: storage.Hash([]byte("synthetic/" + kind))}},
			Before: func(_ http.ResponseWriter, r *http.Request, _, _ string, body []byte) bool {
				inspect(r, body)
				cloudBalance.Add(1)
				return false
			},
		})
		p := storage.Profile{Kind: kind, Endpoint: s.Endpoint(), Namespace: s.Options.Namespace, MaxObjectBytes: 64 << 10,
			Concurrency: 1, RequestsPerSecond: 1000, Attempts: 2, TimeoutMillis: 5000, CredentialScope: "namespace", NoDelete: true}
		if kind == "s3" {
			p.Region = s.Options.Region
		}
		targets[p.ID()] = s
		cfg.Targets = append(cfg.Targets, control.Target{ID: p.ID(), Profile: p})
		public.Placement.Targets = append(public.Placement.Targets, p.ID())
		public.Placement.CloudEdges = append(public.Placement.CloudEdges, policy.CloudEdge{Node: a.node, Target: p.ID()})
		op := storage.Hash([]byte("placement-" + kind))
		plan, err := upload.Build(ctx, source, f.generation, upload.Plan{
			Format: upload.Format, Operation: op, Profile: p, AllowExternal: true, AllowedClasses: []string{"trusted"},
			Workers:     []upload.Worker{{ID: a.node, Class: "trusted", PublicKey: a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)}},
			StartMillis: time.Now().UnixMilli(), ExpiresUnix: cfg.ExpiresUnix, SlotMillis: 10000,
		}, planner)
		must(t, err)
		cfg.Jobs = append(cfg.Jobs, control.Job{Operation: op, Kind: "upload", Domain: trust.Domain, Generation: f.generation, Executor: a.node, Target: p.ID(), Plan: plan})
	}
	cfg.Domains = []control.Domain{public, local}
	a.resolve = func(ctx context.Context, p storage.Profile) (*storage.Backend, error) {
		s := targets[p.ID()]
		if s == nil || ctx.Err() != nil {
			return nil, ErrDenied
		}
		return storage.New(p, storage.Credentials{Access: a.node, Secret: s.Options.Logins[a.node].Secret, ExpiresUnix: cfg.ExpiresUnix}, s.Roots)
	}
	signed, err := control.Sign(cfg, f.owner)
	must(t, err)
	bad, forbidden := cfg, push
	forbidden.Domain, forbidden.Generation = local.Trust.Domain, localID
	bad.Jobs = []control.Job{forbidden}
	if _, err := control.Sign(bad, f.owner); !errors.Is(err, control.ErrDenied) {
		t.Fatal("local-only generation allowed onto bridge")
	}
	bad = cfg
	withoutCloud := public
	withoutCloud.Placement.CloudEdges = nil
	bad.Domains = []control.Domain{withoutCloud, local}
	if _, err := control.Sign(bad, f.owner); !errors.Is(err, control.ErrDenied) {
		t.Fatal("signed upload plan overrode withdrawn cloud placement")
	}
	must(t, a.Accept(ctx, signed))
	f.config(t, 1, []control.Job{push})
	stopBridge := start(t, b)
	active := func(w *Worker, revision uint64) {
		t.Helper()
		wait(t, func() bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.active != nil && w.active.cfg.Revision == revision
		})
	}
	active(b, 1)
	stopSource := start(t, a)
	waitFor(t, 90*time.Second, func() bool {
		state, err := a.Status(ctx)
		for _, job := range cfg.Jobs {
			if err != nil || state.Jobs[job.Operation].Phase != "COMPLETE" {
				return false
			}
		}
		return true
	})
	stopSource()

	// Replay the same operation across admission and offline withdrawal.
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: f.ca.pool, Certificates: []tls.Certificate{c.cert},
	}}}
	defer client.CloseIdleConnections()
	lease := func(method string, want int) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, bridge.URL+"/v1/"+pull.Domain+"/generations/"+pull.Generation+"/lease", nil)
		must(t, err)
		r.Header.Set("Outpost-Operation", pull.Operation)
		r.Header.Set("Outpost-Mode", "pull")
		resp, err := client.Do(r)
		must(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("unexpected lease response %d, want %d", resp.StatusCode, want)
		}
	}
	lease(http.MethodPost, http.StatusForbidden)
	f.cfg.Revision = 2
	f.config(t, 1, []control.Job{push, pull})
	active(b, 2)
	granted := f.config(t, 2, []control.Job{pull})
	if node, ok := granted.NodeByID(c.node); !ok || node.Class != "untrusted" {
		t.Fatal("withdrawal requires an untrusted holder")
	}
	stopFollower := start(t, c)
	waitFor(t, 90*time.Second, func() bool { return complete(c, pull.Operation) })
	stopFollower()
	prior, err := c.Status(ctx)
	must(t, err)
	job := prior.Jobs[pull.Operation]
	var result peer.Result
	must(t, json.Unmarshal(job.Receipt, &result))
	if prior.Revision != 2 || len(prior.Jobs) != 1 || job.Phase != "COMPLETE" ||
		job.Binding != binding(pull) || job.Attempts == 0 || result.Receipt.Format != peer.WindowReceiptFormat ||
		result.Receipt.Operation != pull.Operation || result.Receipt.ObservedUnix <= 0 ||
		result.Receipt.Target != c.node || result.Receipt.Generation != f.generation ||
		result.Receipt.CatalogDigest != f.generation || result.Receipt.Verification != "local-window-read" {
		t.Fatal("missing original verified PULL on the untrusted holder")
	}
	checkHistory := func(revision uint64) {
		t.Helper()
		state, err := c.Status(ctx)
		must(t, err)
		if state.Revision != revision || state.Phase != "ACTIVE" || len(state.Rejected) != 0 ||
			!reflect.DeepEqual(state.Jobs, prior.Jobs) {
			t.Fatal("withdrawal changed the recorded transfer or admitted another job")
		}
	}
	lease(http.MethodDelete, http.StatusOK)
	f.cfg.Revision = 3
	f.domain.Placement.Holders = []string{a.node}
	f.domain.Placement.Edges = f.domain.Placement.Edges[:1]
	// Only the source receives both domains. Preserve its local-only policy
	// and cloud grants while removing the same holder and PULL edge as on B.
	public.Placement.Holders = f.domain.Placement.Holders
	public.Placement.Edges = f.domain.Placement.Edges
	cfg.Revision, cfg.Domains = f.cfg.Revision, []control.Domain{public, local}
	narrowed, err := control.Sign(cfg, f.owner)
	must(t, err)
	must(t, a.Accept(ctx, narrowed))
	f.config(t, 1, []control.Job{push})
	active(b, 3)
	lease(http.MethodDelete, http.StatusForbidden)
	lease(http.MethodPost, http.StatusForbidden)
	stopBridge()
	checkHistory(2)
	if media, err := c.ReplicaMediaStatus(ctx, trust.Domain); err != nil || media.Format != generation.RecordedMediaFormat {
		t.Fatal("offline holder lost its previously admitted scope", err)
	}
	if pushed.Load() < int64(len(f.content)) || pulled.Load() < int64(len(f.content)) {
		t.Fatal("missing peer object body observations")
	}
	owner := f.dataOwner
	owner.SigningKey = nil
	verify := func(path, role string) {
		t.Helper()
		out := filepath.Join(f.base, "restored-"+role)
		_, err := generation.RecoverMaterialized(ctx, path, f.generation, trust, owner, generation.RecoverySelection{}, out)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
		must(t, err)
		if !bytes.Equal(got, f.content) {
			t.Fatal("wrong independently restored bytes", role)
		}
	}
	scan := func(path string) {
		t.Helper()
		must(t, filepath.WalkDir(path, func(name string, d fs.DirEntry, err error) error {
			check([]byte(filepath.Base(name)))
			if err != nil || d.IsDir() {
				return err
			}
			if !d.Type().IsRegular() {
				return errors.New("unexpected receiver entry")
			}
			data, err := os.ReadFile(name)
			check(data)
			return err
		}))
	}
	for role, w := range map[string]*Worker{"bridge": b, "follower": c} {
		scan(w.dir)
		verify(filepath.Join(DomainDirectory(w.dir, trust), "replica"), role)
	}
	// The listener still counts requests while the bridge worker is stopped.
	// Rejoining under the narrower policy revokes access without erasing history.
	requests, cloud := bridgeRequests.Load(), cloudBalance.Load()
	f.config(t, 2, nil)
	stopFollower = start(t, c)
	active(c, 3)
	checkHistory(3)
	c.mu.Lock()
	withdrawn := c.active != nil && c.active.domains[trust.Domain] == nil
	c.mu.Unlock()
	if !withdrawn {
		t.Fatal("withdrawn domain remained active on the former holder")
	}
	if media, err := c.ReplicaMediaStatus(ctx, trust.Domain); !errors.Is(err, ErrDenied) || media != (generation.RecordedMedia{}) {
		t.Fatal("withdrawn holder still has access to replica status", err)
	}
	stopFollower()
	bridge.Close()
	checkHistory(3)
	if bridgeRequests.Load() != requests || cloudBalance.Load() != cloud {
		t.Fatal("withdrawn holder initiated another transfer")
	}
	scan(c.dir)
	verify(filepath.Join(DomainDirectory(c.dir, trust), "replica"), "withdrawn-follower")
	for _, target := range cfg.Targets {
		s := targets[target.ID]
		if s.Snapshot().Writes["complete-"+f.generation] != 1 {
			t.Fatal("missing unique target publication", target.Profile.Kind)
		}
		backend, err := a.resolve(ctx, target.Profile)
		must(t, err)
		defer backend.Close()
		dir := filepath.Join(f.base, "recovered-"+target.Profile.Kind)
		must(t, os.Mkdir(dir, 0700))
		replica, err := generation.Open(dir, trust, true)
		must(t, err)
		defer replica.Close()
		must(t, backend.Recover(ctx, f.generation, replica))
		s.HTTP.Close()
		cloudBalance.Add(-int64(s.Snapshot().Requests))
		scan(s.Options.Directory)
		verify(dir, target.Profile.Kind)
	}
	if exposed.Load() || cloudBalance.Load() != 0 {
		t.Fatal("private marker, local-only reference or uninspected request crossed the placement boundary")
	}
}
