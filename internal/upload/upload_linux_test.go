package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

type fixture struct {
	base, input, id, version     string
	data                         []byte
	owner                        filekit.Owner
	store                        *filekit.Store
	authority                    Authority
	planner, writer, maintenance ed25519.PrivateKey
	replicas                     []*generation.Replica
	dirs                         []string
	workers                      []Worker
	keys                         []ed25519.PrivateKey
	serial                       int
	childTimeout                 time.Duration
}

func newFixture(t *testing.T) *fixture {
	return fixtureBytes(t, 3<<20)
}
func fixtureBytes(t *testing.T, size int) *fixture {
	f := &fixture{base: teststore.Root(t)}
	var e error
	f.owner, e = filekit.NewOwner()
	must(t, e)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	maintenance, maintenanceKey, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	plannerPub, planner, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	f.writer = key
	f.planner = planner
	f.maintenance = maintenanceKey
	f.authority = Authority{generation.Trust{Domain: f.owner.Domain, Repository: storage.Hash([]byte("synthetic repository")), Epoch: 1, Writer: pub, Maintenance: maintenance}, plannerPub}
	f.store, e = filekit.OpenStore(filepath.Join(f.base, "source-store"), f.owner, true)
	must(t, e)
	t.Cleanup(func() { f.store.Close() })
	f.input = filepath.Join(f.base, "input")
	f.data = make([]byte, size)
	_, e = rand.Read(f.data)
	must(t, e)
	copy(f.data, []byte("private-source-marker-not-for-external-plaintext"))
	must(t, os.WriteFile(f.input, f.data, 0600))
	// The recovery assertion checks the group read bit even under a private umask.
	must(t, os.Chmod(f.input, 0640))
	for i := 0; i < 3; i++ {
		dir := filepath.Join(f.base, "replica-"+string(rune('a'+i)))
		must(t, os.Mkdir(dir, 0700))
		r, e := generation.Open(dir, f.authority.Generation, true)
		must(t, e)
		f.dirs = append(f.dirs, dir)
		f.replicas = append(f.replicas, r)
		t.Cleanup(func() { r.Close() })
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		f.workers = append(f.workers, Worker{ID: Identity(pub), Class: "trusted", PublicKey: pub})
		f.keys = append(f.keys, key)
	}
	f.id, f.version = f.capture(t, 1, "")
	return f
}
func (f *fixture) capture(t *testing.T, seq uint64, parent string) (string, string) {
	v, e := f.store.Backup(context.Background(), f.input, filekit.BackupOptions{Names: []string{"do-not-export-private-name.bin", "alias.bin"}})
	must(t, e)
	c := generation.Catalog{Format: generation.Format, Domain: f.authority.Generation.Domain, Repository: f.authority.Generation.Repository, Epoch: 1, Sequence: seq, Parent: parent, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat}
	id, e := generation.Seal(context.Background(), f.store, []string{v.Version}, f.replicas[0], c, f.writer)
	must(t, e)
	raw, e := f.replicas[0].Catalog(context.Background(), id)
	must(t, e)
	for _, r := range f.replicas[1:] {
		_, e = r.Receive(context.Background(), raw, func(ref generation.Object) ([]byte, error) {
			return f.replicas[0].ReadObject(context.Background(), id, ref)
		})
		must(t, e)
	}
	return id, v.Version
}
func (f *fixture) server(t *testing.T, kind string, delay time.Duration, before teststore.Hook) *teststore.Server {
	return f.externalServer(t, teststore.Options{Kind: kind, Delay: delay, Before: before})
}

func (f *fixture) externalServer(t *testing.T, options teststore.Options) *teststore.Server {
	t.Helper()
	logins := map[string]teststore.Login{}
	for i, w := range f.workers {
		logins[w.ID] = teststore.Login{Secret: "test-secret-" + string(rune('a'+i))}
	}
	options.Namespace = storage.Hash([]byte(f.authority.Generation.Domain + "/" + f.authority.Generation.Repository))
	options.Logins = logins
	return teststore.New(t, options)
}
func profile(s *teststore.Server) storage.Profile {
	p := storage.Profile{Kind: s.Options.Kind, Endpoint: s.Endpoint(), Namespace: s.Options.Namespace, MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 2, TimeoutMillis: 3000, CredentialScope: "namespace", NoDelete: true}
	if p.Kind == "s3" {
		p.Region = s.Options.Region
	}
	if s.Options.MoveOnly {
		p.WriteMode = storage.WebDAVMoveMode
		p.MaxStagingAttempts = 3
	}
	return p
}
func (f *fixture) backend(t *testing.T, s *teststore.Server, worker int) *storage.Backend {
	b, e := storage.New(profile(s), storage.Credentials{Access: f.workers[worker].ID, Secret: s.Options.Logins[f.workers[worker].ID].Secret, ExpiresUnix: f.expiresUnix()}, s.Roots)
	must(t, e)
	t.Cleanup(b.Close)
	return b
}
func (f *fixture) expiresUnix() int64 {
	return time.Now().Add(max(time.Minute, 2*f.childTimeout)).Unix()
}
func (f *fixture) plan(t *testing.T, s *teststore.Server, workers int, slot int64) []byte {
	return f.assignmentPlan(t, s, workers, slot, "")
}
func (f *fixture) assignmentPlan(t *testing.T, s *teststore.Server, workers int, slot int64, assignment string) []byte {
	t.Helper()
	p := Plan{Assignment: assignment, Format: Format, Operation: storage.Hash([]byte(s.Endpoint() + "/" + f.id)), Profile: profile(s), AllowExternal: true, AllowedClasses: []string{"trusted"}, Workers: f.workers[:workers], StartMillis: time.Now().Add(200 * time.Millisecond).UnixMilli(), ExpiresUnix: f.expiresUnix(), SlotMillis: slot}
	raw, e := Build(context.Background(), f.replicas[0], f.id, p, f.planner)
	must(t, e)
	return raw
}

type childConfig struct {
	Directory, Replica, Worker, Result, Access, Secret string
	Key                                                ed25519.PrivateKey
	Authority                                          Authority
	Profile                                            storage.Profile
	CA                                                 []byte
	ExpiresUnix                                        int64
	Timeout                                            time.Duration
}
type child struct {
	cmd    *exec.Cmd
	log    bytes.Buffer
	done   chan error
	onExit func(error)
	usage  uploadWorkerUsage
	config childConfig
	path   string
}

func (f *fixture) prepare(t *testing.T, s *teststore.Server, raw []byte, worker int) *child {
	f.serial++
	dir := filepath.Join(f.base, "job-"+string(rune('a'+f.serial)))
	must(t, os.Mkdir(dir, 0700))
	j, e := Open(dir, raw, f.workers[worker].ID, f.authority, true)
	must(t, e)
	must(t, j.Close())
	cfg := childConfig{Directory: dir, Replica: f.dirs[worker], Worker: f.workers[worker].ID, Result: dir + "/result.json", Access: f.workers[worker].ID, Secret: s.Options.Logins[f.workers[worker].ID].Secret, Key: f.keys[worker], Authority: f.authority, Profile: profile(s), CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.HTTP.Certificate().Raw}), ExpiresUnix: f.expiresUnix(), Timeout: max(20*time.Second, f.childTimeout)}
	data, e := json.Marshal(cfg)
	must(t, e)
	path := dir + "/child.json"
	must(t, os.WriteFile(path, data, 0600))
	return &child{config: cfg, path: path}
}
func (c *child) start(t *testing.T) {
	t.Helper()
	binary, e := os.Executable()
	must(t, e)
	c.cmd = exec.Command(binary, "-test.run=^TestExternalUploadWorkerProcess$", "-test.timeout="+(c.config.Timeout+5*time.Second).String())
	c.cmd.Env = append(os.Environ(), "OUTPOST_UPLOAD_CHILD="+c.path)
	c.cmd.Stdout = &c.log
	c.cmd.Stderr = &c.log
	c.done = make(chan error, 1)
	started := time.Now()
	must(t, c.cmd.Start())
	go c.waitForUpload(started)
	t.Cleanup(func() {
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
	})
}
func (c *child) wait(t *testing.T, success bool) {
	t.Helper()
	select {
	case e := <-c.done:
		if success && e != nil {
			t.Fatalf("worker failed: %v %s", e, c.log.String())
		}
		if !success && e == nil {
			t.Fatal("killed worker unexpectedly succeeded")
		}
	case <-time.After(c.config.Timeout + 5*time.Second):
		_ = c.cmd.Process.Kill()
		t.Fatal("worker deadline exceeded")
	}
}
func TestExternalUploadWorkerProcess(t *testing.T) {
	path := os.Getenv("OUTPOST_UPLOAD_CHILD")
	if path == "" {
		t.Skip("subprocess helper")
	}
	raw, e := os.ReadFile(path)
	must(t, e)
	var cfg childConfig
	must(t, json.Unmarshal(raw, &cfg))
	raw, e = os.ReadFile(cfg.Directory + "/plan.json")
	must(t, e)
	j, e := Open(cfg.Directory, raw, cfg.Worker, cfg.Authority, false)
	must(t, e)
	defer j.Close()
	r, e := generation.Open(cfg.Replica, cfg.Authority.Generation, false)
	must(t, e)
	defer r.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.CA) {
		t.Fatal("invalid test CA")
	}
	b, e := storage.New(cfg.Profile, storage.Credentials{Access: cfg.Access, Secret: cfg.Secret, ExpiresUnix: cfg.ExpiresUnix}, roots)
	must(t, e)
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	result, e := j.Run(ctx, r, b, cfg.Key)
	must(t, e)
	state, e := j.Status(ctx)
	must(t, e)
	if state.Phase != "COMPLETE" || state.Receipt == nil || result.CleanupPending {
		t.Fatal("worker did not durably complete")
	}
	data, e := json.Marshal(result)
	must(t, e)
	must(t, os.WriteFile(cfg.Result, data, 0600))
}
func recoverBytes(t *testing.T, f *fixture, s *teststore.Server, id, version string, want []byte) {
	t.Helper()
	base := teststore.Root(t)
	dir := filepath.Join(base, "replica")
	must(t, os.Mkdir(dir, 0700))
	r, e := generation.Open(dir, f.authority.Generation, true)
	must(t, e)
	defer r.Close()
	b := f.backend(t, s, 0)
	must(t, b.Recover(context.Background(), id, r))
	kit := filepath.Join(base, "kit")
	must(t, r.ExportKit(context.Background(), id, version, kit))
	owner := f.owner
	owner.SigningKey = nil
	store, e := filekit.OpenStore(kit, owner, false)
	must(t, e)
	defer store.Close()
	out := filepath.Join(base, "restored")
	desc, e := store.Restore(context.Background(), version, out)
	must(t, e)
	got, e := os.ReadFile(filepath.Join(out, desc.Names[0]))
	must(t, e)
	if !bytes.Equal(got, want) {
		t.Fatal("independent restored bytes differ")
	}
	a, e := os.Stat(filepath.Join(out, desc.Names[0]))
	must(t, e)
	alias, e := os.Stat(filepath.Join(out, desc.Names[1]))
	must(t, e)
	if !os.SameFile(a, alias) || a.Mode().Perm() != 0640 {
		t.Fatalf("restored attributes differ: same file=%t mode=%04o, want hard links and 0640", os.SameFile(a, alias), a.Mode().Perm())
	}
}

// Profile observations cover the whole process group: workers and the synthetic
// endpoint share the admitted CPU and HDD. They do not attribute a bottleneck.
func logUploadProfile(t *testing.T, phase string, s *teststore.Server, children []*child) {
	t.Helper()
	snapshot := s.Snapshot()
	var first, last time.Time
	var childCPU time.Duration
	for _, event := range snapshot.Events {
		if first.IsZero() || event.Start.Before(first) {
			first = event.Start
		}
		if event.End.After(last) {
			last = event.End
		}
	}
	for _, child := range children {
		if state := child.cmd.ProcessState; state != nil {
			childCPU += state.UserTime() + state.SystemTime()
		}
	}
	t.Logf("upload profile phase=%s requests=%d part-write-span=%s child-cpu=%s", phase, snapshot.Requests, last.Sub(first), childCPU)
	for _, name := range []string{"cpu.stat", "io.stat", "cpu.pressure", "io.pressure"} {
		if raw, err := os.ReadFile("/sys/fs/cgroup/" + name); err == nil {
			t.Logf("upload profile phase=%s cgroup-%s=%s", phase, name, strings.Join(strings.Fields(string(raw)), " "))
		}
	}
}

func TestThreeProcessesAndIndependentCloudRecovery(t *testing.T) {
	compareCloudRecovery(t, "", false)
}

func TestBalancedThreeProcessesAndIndependentCloudRecovery(t *testing.T) {
	compareCloudRecovery(t, BalancedAssignment, false)
}

func TestThreeIndependentAccountsAndRestrictedHolder(t *testing.T) {
	compareCloudRecovery(t, BalancedAssignment, true)
}

const accountRate = int64(192 << 10)

func accountEndpoint(t *testing.T, f *fixture, kind string, delay time.Duration, count int, limited bool) (*teststore.Server, *accountLimit) {
	t.Helper()
	if !limited {
		return f.server(t, kind, delay, nil), nil
	}
	gate := newAccountLimit(f.workers[:count], accountRate)
	return f.externalServer(t, teststore.Options{Kind: kind, BeforePartWrite: gate.beforePart}), gate
}

// Do not bill time spent waiting for the signed slot to begin to either
// measurement. Both still include process startup, verification and exit.
func waitForAccountSlot(t *testing.T, f *fixture, raw []byte) {
	t.Helper()
	plan, err := Verify(raw, f.authority)
	must(t, err)
	delay := time.Until(time.UnixMilli(plan.StartMillis))
	if delay > time.Second {
		t.Fatal("unexpected account slot start")
	}
	if delay > 0 {
		must(t, sleep(t.Context(), delay))
	}
}

func compareCloudRecovery(t *testing.T, assignment string, accounts bool) {
	latency := 40 * time.Millisecond
	profiled := !accounts && os.Getenv("OUTPOST_UPLOAD_LATENCY_PROFILE") == "1"
	if profiled {
		if os.Getenv("OUTPOST_TEST_ROOT") == "" {
			t.Fatal("OUTPOST_UPLOAD_LATENCY_PROFILE=1 requires nonempty OUTPOST_TEST_ROOT")
		}
		latency = 150 * time.Millisecond
	}
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			// Bound child execution and assignment independently of per-part delay.
			f.childTimeout = 120 * time.Second
			const slotMillis = 110000
			var restricted restrictedCloudHolder
			denied := 0
			baseline, singleGate := accountEndpoint(t, f, kind, latency, 1, accounts)
			singleRaw := f.assignmentPlan(t, baseline, 1, slotMillis, assignment)
			single := f.prepare(t, baseline, singleRaw, 0)
			if accounts {
				restricted.check(t, f, baseline, singleRaw)
				denied++
				waitForAccountSlot(t, f, singleRaw)
			}
			if profiled {
				logUploadProfile(t, kind+"-before-single", baseline, nil)
			}
			singleStart := time.Now()
			single.start(t)
			single.wait(t, true)
			singleEnd := time.Now()
			singleTime := singleEnd.Sub(singleStart)
			if profiled {
				logUploadProfile(t, kind+"-after-single", baseline, []*child{single})
			}
			target, parallelGate := accountEndpoint(t, f, kind, latency, 3, accounts)
			raw := f.assignmentPlan(t, target, 3, slotMillis, assignment)
			children := []*child{}
			for i := 0; i < 3; i++ {
				children = append(children, f.prepare(t, target, raw, i))
			}
			if profiled {
				logUploadProfile(t, kind+"-before-three", target, nil)
			}
			if accounts {
				restricted.check(t, f, target, raw)
				denied++
				waitForAccountSlot(t, f, raw)
			}
			parallelStart := time.Now()
			for _, c := range children {
				c.start(t)
			}
			for _, c := range children {
				c.wait(t, true)
			}
			parallelEnd := time.Now()
			parallelTime := parallelEnd.Sub(parallelStart)
			if profiled {
				logUploadProfile(t, kind+"-after-three", target, children)
			}
			speedup := float64(singleTime) / float64(parallelTime)
			snapshot := target.Snapshot()
			singleEvents := baseline.Snapshot().Events
			singleWorkers := checkPlannedPartWrites(t, singleRaw, f.authority, singleEvents)
			parallelWorkers := checkPlannedPartWrites(t, raw, f.authority, snapshot.Events)
			singleWindow, singleOK := measurePartWrites(singleStart, singleEnd, singleEvents, singleWorkers)
			parallelWindow, parallelOK := measurePartWrites(parallelStart, parallelEnd, snapshot.Events, parallelWorkers)
			if !singleOK || !parallelOK {
				t.Fatal("invalid successful part interval or assignment", singleOK, parallelOK)
			}
			singleWindow.log(t, kind+"-single")
			parallelWindow.log(t, kind+"-three")
			comparePartWrites(t, singleWindow, parallelWindow)
			var accountBytes int64
			var overlap time.Duration
			if accounts {
				baseBytes, baseOverlap := singleGate.check(t, singleEvents)
				accountBytes, overlap = parallelGate.check(t, snapshot.Events)
				// Every byte is charged within the measured process interval.
				// Check both relative speed and the absolute one-account ceiling.
				charged := accountBytes * int64(time.Second)
				if baseOverlap != 0 || overlap <= 0 || overlap > parallelTime || accountBytes != baseBytes ||
					accountBytes < int64(len(f.data)) || accountBytes > 4<<20 ||
					charged > accountRate*singleTime.Nanoseconds() ||
					charged > 3*accountRate*parallelTime.Nanoseconds() ||
					2*charged < 3*accountRate*parallelTime.Nanoseconds() || 2*singleTime < 3*parallelTime {
					t.Fatalf("independent account throughput outside bounds: bytes=%d single=%v three=%v active-three=%v", accountBytes, singleTime, parallelTime, overlap)
				}
			}
			actors := map[string]int{}
			for _, event := range snapshot.Events {
				actors[event.Actor]++
			}
			if len(actors) != 3 || snapshot.PeakWorkers != 3 {
				t.Fatal("three distinct concurrent uploaders not observed", actors, snapshot.PeakWorkers)
			}
			for key, count := range snapshot.Writes {
				if count != 1 {
					t.Fatal("physical object rewritten", key)
				}
			}
			t.Logf("bounded delayed-endpoint fixture: input-bytes=%d single=%s three=%s single-ns=%d three-ns=%d speedup=%.6f latency=%s workers=%d/%d physical-parts=%d", len(f.data), singleTime, parallelTime, singleTime.Nanoseconds(), parallelTime.Nanoseconds(), speedup, latency, 1, 3, len(snapshot.Events))
			if profiled && speedup < 1.5 {
				t.Errorf("latency profile speedup below 1.5: single=%s three=%s speedup=%.2f input-bytes=%d latency=%s workers=%d/%d events=%d", singleTime, parallelTime, speedup, len(f.data), latency, 1, 3, len(snapshot.Events))
			}
			// A later, incomplete generation cannot replace the retained complete one.
			oldID, oldVersion, oldBytes := f.id, f.version, append([]byte(nil), f.data...)
			changed := append([]byte(nil), f.data...)
			copy(changed[10000:18000], bytes.Repeat([]byte{91}, 8000))
			must(t, os.WriteFile(f.input, changed, 0640))
			next, nextVersion := f.capture(t, 2, oldID)
			catalog, e := f.replicas[0].Catalog(context.Background(), next)
			must(t, e)
			b := f.backend(t, target, 0)
			if e = b.Publish(context.Background(), catalog, f.authority.Generation); e == nil {
				t.Fatal("partial generation published")
			}
			if _, e = b.Catalog(context.Background(), next, f.authority.Generation); !storage.Missing(e) {
				t.Fatal("partial complete marker visible", e)
			}
			// Even a forged complete marker plus a valid signed catalog cannot
			// substitute for its missing dependencies or replace a local old copy.
			catalogRef := generation.Object{ID: next, Bytes: len(catalog)}
			must(t, b.PutBlob(context.Background(), catalogRef, catalog))
			marker, e := json.Marshal(storage.Complete{Format: storage.CompleteFormat, Domain: f.authority.Generation.Domain, Repository: f.authority.Generation.Repository, Epoch: 1, Generation: next, Catalog: catalogRef})
			must(t, e)
			must(t, b.Put(context.Background(), "complete-"+next, marker))
			localDir := filepath.Join(f.base, "retained-local")
			must(t, os.Mkdir(localDir, 0700))
			local, e := generation.Open(localDir, f.authority.Generation, true)
			must(t, e)
			must(t, b.Recover(context.Background(), oldID, local))
			if e = b.Recover(context.Background(), next, local); e == nil {
				t.Fatal("forged marker certified absent parts")
			}
			status, e := local.Status(context.Background())
			must(t, e)
			if status.LatestComplete != oldID {
				t.Fatal("forged marker replaced old complete")
			}
			must(t, local.Close())
			// The cached-plan workers can finish the missing closure despite the
			// untrusted marker; both retained versions must then recover alone.
			f.id = next
			f.version = nextVersion
			nextRaw := f.assignmentPlan(t, target, 3, slotMillis, assignment)
			if accounts {
				restricted.check(t, f, target, nextRaw)
				denied++
				if len(restricted.versions) != 2 {
					t.Fatal("missing local-only history")
				}
				// Remove only C's private t.TempDir, before cloud recovery.
				must(t, os.RemoveAll(restricted.dir))
			}
			secondWorkers := []*child{}
			for i := 0; i < 3; i++ {
				secondWorkers = append(secondWorkers, f.prepare(t, target, nextRaw, i))
			}
			for _, c := range secondWorkers {
				c.start(t)
			}
			for _, c := range secondWorkers {
				c.wait(t, true)
			}
			for _, r := range f.replicas {
				r.Close()
			}
			for _, dir := range f.dirs {
				must(t, os.RemoveAll(dir))
			}
			f.store.Close()
			must(t, os.RemoveAll(filepath.Join(f.base, "source-store")))
			must(t, os.Remove(f.input))
			recoverBytes(t, f, target, oldID, oldVersion, oldBytes)
			recoverBytes(t, f, target, next, nextVersion, changed)
			entries, e := os.ReadDir(target.Options.Directory)
			must(t, e)
			verifiedPlan, e := Verify(raw, f.authority)
			must(t, e)
			verifiedNext, e := Verify(nextRaw, f.authority)
			must(t, e)
			verifiedSingle, e := Verify(singleRaw, f.authority)
			must(t, e)
			for _, plan := range []Plan{verifiedSingle, verifiedPlan, verifiedNext} {
				if plan.Assignment != assignment {
					t.Fatal("upload assignment differs from requested comparison")
				}
			}
			knownPlans := map[string]Plan{storage.Hash(raw): verifiedPlan, storage.Hash(nextRaw): verifiedNext}
			claims := 0
			for _, entry := range entries {
				data, e := os.ReadFile(filepath.Join(target.Options.Directory, entry.Name()))
				must(t, e)
				if strings.Contains(entry.Name(), "-claim-") {
					var c Claim
					must(t, json.Unmarshal(data, &c))
					known, ok := knownPlans[c.Plan]
					if !ok {
						t.Fatal("unknown claim plan")
					}
					must(t, VerifyClaim(data, known, c.Plan))
					claims++
				}
				if bytes.Contains(data, []byte("do-not-export-private-name")) || bytes.Contains(data, []byte("private-source-marker-not-for-external-plaintext")) {
					t.Fatal("plaintext leaked to target")
				}
			}
			if claims == 0 {
				t.Fatal("no signed assignment claims observed")
			}
			if accounts {
				if denied != 3 {
					t.Fatal("missing refusal for C")
				}
				usage, err := json.Marshal([4]uploadWorkerUsage{
					single.checkedUsage(t), children[0].checkedUsage(t), children[1].checkedUsage(t), children[2].checkedUsage(t),
				})
				must(t, err)
				t.Logf("AT-14 accounts rate=%d parts=%d bytes=%d singleNS=%d threeNS=%d threeActiveNS=%d denied=%d restores=2 usage=%s", accountRate, len(snapshot.Events), accountBytes, singleTime.Nanoseconds(), parallelTime.Nanoseconds(), overlap.Nanoseconds(), denied, usage)
			}
			if profiled {
				t.Log("latency profile correctness: false marker rejected; old and new versions restored independently after source replicas removed; signed claims and ciphertext confidentiality checked")
			}
		})
	}
}
func TestWorkerSIGKILLReassignmentAndRestart(t *testing.T) {
	testWorkerSIGKILLReassignment(t, 0, "")
}

func TestWeightedWorkerSIGKILLReassignmentAndRestart(t *testing.T) {
	testWorkerSIGKILLReassignment(t, MaxWorkerWeight, "")
}

func TestBalancedWorkerSIGKILLReassignmentAndRestart(t *testing.T) {
	testWorkerSIGKILLReassignment(t, 0, BalancedAssignment)
}

func testWorkerSIGKILLReassignment(t *testing.T, weight int, assignment string) {
	t.Helper()
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.workers[0].Weight = weight
			blocked := make(chan string, 1)
			var once sync.Once
			var enabled atomic.Bool
			enabled.Store(true)
			marker := "complete-" + f.id
			var timing failoverTiming
			var cost failoverCost
			before := func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
				if enabled.Load() && actor == f.workers[0].ID && r.Method == "PUT" && strings.HasPrefix(key, "part-") {
					once.Do(func() {
						timing.lost.Store(&key)
						blocked <- key
					})
					<-r.Context().Done()
					return true
				}
				if actor != f.workers[0].ID {
					if r.Method == http.MethodGet {
						timing.observeRead(f.workers[1:], actor, key, marker)
					}
					timing.attempt(r.Method, key)
					cost.attempt(r.Method, key)
				}
				return false
			}
			target := f.externalServer(t, teststore.Options{
				Kind: kind, Delay: time.Millisecond, Before: before, AfterWrite: timing.watchPublication(f.id),
			})
			raw := f.assignmentPlan(t, target, 3, 1000, assignment)
			children := []*child{}
			for i := 0; i < 3; i++ {
				children = append(children, f.prepare(t, target, raw, i))
			}
			for i, c := range children[1:] {
				c.onExit = timing.watchExit(i)
			}
			for _, c := range children {
				c.start(t)
			}
			var part string
			select {
			case part = <-blocked:
			case <-time.After(6 * time.Second):
				t.Fatal("worker did not reach cut point")
			}
			if _, e := os.Stat(target.Path("complete-" + f.id)); !os.IsNotExist(e) {
				t.Fatal("incomplete target published before cut")
			}
			failedAt := time.Now()
			cost.live.Store(true)
			must(t, children[0].cmd.Process.Kill())
			elapsed := func() time.Duration {
				// Report on failure too, outside the measured interval and before restart.
				defer timing.reportReads(t)
				defer cost.report(t, target, raw, f.authority, failedAt)
				defer timing.report(t, target, raw, f.authority, failedAt)
				children[0].wait(t, false)
				enabled.Store(false)
				children[1].wait(t, true)
				children[2].wait(t, true)
				return time.Since(failedAt)
			}()
			if elapsed > 10*time.Second {
				t.Fatal("bounded reassignment exceeded", elapsed)
			}
			snapshot := target.Snapshot()
			published := timing.publication.Load()
			if published == nil || published.After(failedAt.Add(elapsed)) || snapshot.Writes["complete-"+f.id] != 1 {
				t.Fatal("survivors did not durably publish the generation before exit")
			}
			found := false
			for _, event := range snapshot.Events {
				if event.End.Before(event.Start) || event.End.After(*published) {
					t.Fatal("part was not durably written before publication")
				}
				if event.Key == part && (event.Actor == f.workers[1].ID || event.Actor == f.workers[2].ID) {
					if event.Start.Before(failedAt) {
						t.Fatal("replacement write started before the cut")
					}
					found = true
				}
			}
			if !found {
				t.Fatal("failed assignment was not completed by another worker")
			}
			t.Logf("actual SIGKILL; durable completion by surviving workers within %s", elapsed)
			beforeRestart := failoverObjectHashes(t, target, snapshot.Writes)
			restarted := &child{config: children[0].config, path: children[0].path}
			restarted.start(t)
			restarted.wait(t, true)
			if !maps.Equal(beforeRestart, failoverObjectHashes(t, target, target.Snapshot().Writes)) {
				t.Fatal("restart changed the published object set or its bytes")
			}
			recoverBytes(t, f, target, f.id, f.version, f.data)
		})
	}
}

// The conditional-write fixture only records durable, immutable keys in Writes.
// Exclude claims, probes and temporary files. Read after the workers have exited.
func failoverObjectHashes(t *testing.T, target *teststore.Server, writes map[string]int) map[string]string {
	t.Helper()
	hashes := make(map[string]string)
	for key, count := range writes {
		if !strings.HasPrefix(key, "part-") && !strings.HasPrefix(key, "blob-") && !strings.HasPrefix(key, "complete-") {
			continue
		}
		if count != 1 {
			t.Fatal("unexpected repeat write to an immutable object")
		}
		data, err := os.ReadFile(target.Path(key))
		must(t, err)
		hashes[key] = storage.Hash(data)
	}
	return hashes
}

func TestPlanPolicyIdentityAndDurableBinding(t *testing.T) {
	f := newFixture(t)
	target := f.server(t, "s3", 0, nil)
	raw := f.plan(t, target, 3, 1000)
	p, e := Verify(raw, f.authority)
	must(t, e)
	denied := p
	denied.AllowExternal = false
	if _, e = Build(context.Background(), f.replicas[0], f.id, denied, f.planner); !errors.Is(e, ErrDenied) {
		t.Fatal("external denial bypassed", e)
	}
	denied = p
	denied.Workers = append([]Worker(nil), p.Workers...)
	denied.Workers[0].Class = "untrusted"
	if _, e = Build(context.Background(), f.replicas[0], f.id, denied, f.planner); !errors.Is(e, ErrDenied) {
		t.Fatal("trusted-only domain bypassed", e)
	}
	denied.AllowedClasses = []string{"trusted", "untrusted"}
	denied.Profile.CredentialScope = "account"
	if _, e = Build(context.Background(), f.replicas[0], f.id, denied, f.planner); !errors.Is(e, ErrDenied) {
		t.Fatal("broad credentials delegated to untrusted worker", e)
	}
	bad := append([]byte(nil), raw...)
	bad[len(bad)-4] ^= 1
	if _, e = Verify(bad, f.authority); e == nil {
		t.Fatal("bad signature accepted")
	}
	child := f.prepare(t, target, raw, 0)
	j, e := Open(child.config.Directory, raw, f.workers[0].ID, f.authority, false)
	must(t, e)
	defer j.Close()
	b := f.backend(t, target, 0)
	if _, e = j.Run(context.Background(), f.replicas[0], b, f.keys[1]); !errors.Is(e, ErrDenied) {
		t.Fatal("wrong worker identity accepted", e)
	}
	if target.Snapshot().Requests != 0 {
		t.Fatal("denied plan reached target")
	}
	expired := p
	expired.StartMillis = time.Now().Add(-5 * time.Second).UnixMilli()
	expired.ExpiresUnix = time.Now().Add(-time.Second).Unix()
	expiredRaw, e := Build(context.Background(), f.replicas[0], f.id, expired, f.planner)
	must(t, e)
	expiredChild := f.prepare(t, target, expiredRaw, 0)
	expiredJournal, e := Open(expiredChild.config.Directory, expiredRaw, f.workers[0].ID, f.authority, false)
	must(t, e)
	defer expiredJournal.Close()
	if _, e = expiredJournal.Run(context.Background(), f.replicas[0], b, f.keys[0]); !errors.Is(e, ErrDenied) || target.Snapshot().Requests != 0 {
		t.Fatal("expired plan started requests", e)
	}
	invalid := p
	invalid.ExpiresUnix = int64(^uint64(0) >> 1)
	if invalid.policy() == nil {
		t.Fatal("timestamp overflow admitted")
	}
	if VerifyClaim([]byte("{}"), Plan{}, storage.Hash(raw)) == nil {
		t.Fatal("invalid claim plan admitted")
	}
	p.Operation = storage.Hash([]byte("other operation"))
	changed, e := Build(context.Background(), f.replicas[0], f.id, p, f.planner)
	must(t, e)
	if changedJournal, e := Open(child.config.Directory, changed, f.workers[0].ID, f.authority, false); e == nil {
		changedJournal.Close()
		t.Fatal("journal rebound")
	}
}
