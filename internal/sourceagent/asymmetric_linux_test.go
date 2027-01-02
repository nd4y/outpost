package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

// This is a capture-library reference, not an extra CLI routing mode. Control
// methods are promoted unchanged from the real pair: no proof is synthesized.
type asymmetricSingleSink struct{ *parallelSink }

func (s *asymmetricSingleSink) ParallelWrites() int { return 1 }
func (s *asymmetricSingleSink) Read(ctx context.Context, ref filekit.Object) ([]byte, error) {
	return s.Client.Read(ctx, ref)
}
func (s *asymmetricSingleSink) Check(ctx context.Context, ref filekit.Object) error {
	return s.Client.Check(ctx, ref)
}
func (s *asymmetricSingleSink) Write(ctx context.Context, ref filekit.Object, body []byte) (bool, error) {
	if err := s.Client.Check(ctx, ref); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	created, err := s.Client.Write(ctx, ref, body)
	if err == nil && (!s.split || s.splitOwner(ref) == 1) {
		// Preserve the paired sink's actual full-copy or stable-partition
		// delivery. Only initial placement is fixed; the source sends no body
		// directly to B. Coverage itself never imports a missing assigned part.
		err = s.relayAcceptedStaged(ctx, s.companion, s.Client, ref)
	}
	return created, err
}

type asymmetricCapture struct {
	job   *capture.Job
	cache *filekit.Store
	close func()
}

// Construct the ordinary, non-routed capture components with the same signed
// inputs. Only the initial data sink differs. After completion Agent.Run can
// export the actual completed job through the normal coordinator path.
func openAsymmetricCapture(t *testing.T, ctx context.Context, a *Agent, single bool) asymmetricCapture {
	t.Helper()
	s, err := a.load()
	must(t, err)
	if s.Phase != "PREPARING" || a.b.Companion == nil || a.b.Standby || a.b.Reserve != nil || a.routed() {
		t.Fatal("reference requires a new ordinary paired capture")
	}
	i, err := a.stateIntent(s)
	must(t, err)
	prefix := path.Join("operations", i.Operation)
	limits := peer.Limits{Concurrency: 1, Timeout: 30 * time.Second, Attempts: 1}
	client, err := ingress.NewClient(a.b.Endpoint, a.intentAuthority(s), s.Intent, a.b.Local.Owner, a.cert, a.roots, limits)
	must(t, err)
	provider, err := a.openProvider(ctx, prefix, i, true)
	must(t, err)
	group, err := a.openParallelSink(i, prefix, a.companion.Ingress, a.b.Companion.Endpoint, a.companionAuthority, client, limits, true, false, nil)
	must(t, err)
	var sink capture.Sink = group
	if single {
		sink = &asymmetricSingleSink{group}
	}
	cache, err := filekit.OpenStreamingStoreAt(a.root, "cache", a.owner, true, sink)
	must(t, err)
	cache.Admit = a.admission("cache")
	inputs, err := statefile.OpenAt(a.root, prefix+"/input", maxState, true)
	must(t, err)
	inputs.Admit = a.admission(prefix + "/input")
	expected, err := json.Marshal(s.Previous)
	must(t, err)
	must(t, inputs.WithLock(ctx, func() error {
		raw, err := inputs.Read("previous.json")
		if errors.Is(err, os.ErrNotExist) {
			return inputs.Write("previous.json", expected)
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, expected) {
			return ErrInvalid
		}
		return nil
	}))
	must(t, inputs.Close())
	profile := a.b.Profile
	profile.View = i.Operation
	job, err := capture.Open(ctx, capture.Options{
		Parent: a.root, Directory: prefix + "/job", Initialize: true,
		Profile: profile, Authority: a.intentAuthority(s), Intent: s.Intent,
		Owner: a.b.Local.Owner, Data: a.owner, Writer: a.writer, Provider: provider,
		Sink: sink, Cache: cache, Previous: s.Previous, Copies: a.copies,
		Guard: a.guard, Admission: func(name string) statefile.Admission { return a.admission(prefix + "/job/" + name) },
	})
	must(t, err)
	job.Fault = a.Fault
	must(t, a.fenceCapture(ctx, &s))
	closed := false
	close := func() {
		if closed {
			return
		}
		closed = true
		job.Close()
		must(t, cache.Close())
		must(t, provider.Close())
		group.Close()
	}
	t.Cleanup(close)
	return asymmetricCapture{job: job, cache: cache, close: close}
}

// Application-body shaping is declared separately from TCP/TLS wire rates.
// A path waits for the latest reservation across its gates, not their sum.
type asymmetricRate struct {
	mu    sync.Mutex
	bytes int64
	next  time.Time
}

func (g *asymmetricRate) reserve(now time.Time, n int) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.next.Before(now) {
		g.next = now
	}
	g.next = g.next.Add(time.Duration(int64(n) * int64(time.Second) / g.bytes))
	return g.next
}

func asymmetricWait(ctx context.Context, n int, gates ...*asymmetricRate) error {
	now, until := time.Now(), time.Now()
	for _, gate := range gates {
		if gate != nil {
			deadline := gate.reserve(now, n)
			if deadline.After(until) {
				until = deadline
			}
		}
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type asymmetricBody struct {
	io.ReadCloser
	ctx     context.Context
	gates   []*asymmetricRate
	observe func(int)
}

func (r *asymmetricBody) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	if n > 0 {
		r.observe(n)
		if wait := asymmetricWait(r.ctx, n, r.gates...); wait != nil {
			return n, wait
		}
	}
	return n, err
}

type asymmetricResponse struct {
	http.ResponseWriter
	ctx     context.Context
	gates   []*asymmetricRate
	observe func(int, int)
	status  int
	failed  bool
}

func (w *asymmetricResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *asymmetricResponse) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *asymmetricResponse) Write(b []byte) (int, error) {
	if err := asymmetricWait(w.ctx, len(b), w.gates...); err != nil {
		w.failed = true
		return 0, err
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.failed = w.failed || err != nil || n != len(b)
	w.observe(w.status, n)
	return n, err
}

type asymmetricEvent struct {
	Node, Object, Operation string
	Bytes                   int64
	Start, End              time.Time
	StartNS, EndNS          int64 // monotonic offsets from the same origin as SealedNS
	Status                  int
	scope                   string // capture route, excluded from the result document
}

type asymmetricRelay struct {
	node, actor, resource string
	bytes                 int64
}

type asymmetricTraffic struct {
	calls               int64
	mu                  sync.Mutex
	source              string
	input, output       map[string]*asymmetricRate
	sourceOut, sourceIn *asymmetricRate
	requests, responses map[string]int64
	transfers           map[string]int64
	puts                []asymmetricEvent
	relays              map[asymmetricRelay]bool
	peerBytes           int64
	forwardedBeforeSeal int64
	sealedAt            time.Time
	follower            asymmetricPull
}

func newAsymmetricTraffic(source, a, b, c string) *asymmetricTraffic {
	return &asymmetricTraffic{source: source,
		input:     map[string]*asymmetricRate{a: {bytes: 500_000_000 / 8}, b: {bytes: 500_000_000 / 8}, c: {bytes: 100_000_000 / 8}},
		output:    map[string]*asymmetricRate{a: {bytes: 500_000_000 / 8}, b: {bytes: 500_000_000 / 8}, c: {bytes: 100_000_000 / 8}},
		sourceOut: &asymmetricRate{bytes: 1_000_000_000 / 8}, sourceIn: &asymmetricRate{bytes: 1_000_000_000 / 8},
		requests: map[string]int64{}, responses: map[string]int64{}, transfers: map[string]int64{}}
}

func (m *asymmetricTraffic) watch(node string, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		entered := time.Now()
		m.mu.Lock()
		m.calls++
		m.mu.Unlock()
		actor := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
			actor = peer.Identity(r.TLS.PeerCertificates[0])
		}
		started := time.Now()
		var received, written int64
		incoming := []*asymmetricRate{m.input[node]}
		if actor == m.source {
			incoming = append(incoming, m.sourceOut)
		}
		if r.Body != nil {
			r.Body = &asymmetricBody{ReadCloser: r.Body, ctx: r.Context(), gates: incoming, observe: func(n int) {
				received += int64(n)
				m.mu.Lock()
				m.requests[actor+">"+node] += int64(n)
				m.mu.Unlock()
			}}
		}
		outgoing := []*asymmetricRate{m.output[node]}
		if actor == m.source {
			outgoing = append(outgoing, m.sourceIn)
		} else {
			outgoing = append(outgoing, m.input[actor])
		}
		// A GET transfers new content to the requesting holder during staged
		// forwarding or PULL. Inventory, acknowledgements and readback do not.
		transfer := r.Method == http.MethodGet && m.input[actor] != nil && actor != node &&
			(strings.HasSuffix(path.Dir(r.URL.Path), "/staged") ||
				r.Header.Get("Outpost-Mode") == "pull" && strings.Contains(r.URL.Path, "/generations/") &&
					(strings.HasSuffix(r.URL.Path, "/catalog") || strings.HasSuffix(path.Dir(r.URL.Path), "/objects")))
		out := &asymmetricResponse{ResponseWriter: w, ctx: r.Context(), gates: outgoing, observe: func(status, n int) {
			m.mu.Lock()
			defer m.mu.Unlock()
			written += int64(n)
			m.responses[node+">"+actor] += int64(n)
			if transfer && status == http.StatusOK {
				m.transfers[actor] += int64(n)
			}
			if actor != m.source && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/staged/") {
				m.peerBytes += int64(n)
			}
		}}
		next.ServeHTTP(out, r)
		m.observeFollower(node, actor, r, entered, out, written)
		m.observeRelay(node, actor, r, out.status, written)
		if actor == m.source && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/objects/") {
			// Bind the operation to the request itself. Keep malformed PUTs in
			// the observations so they fail validation rather than disappearing.
			scope, object := path.Dir(path.Dir(r.URL.Path)), path.Base(r.URL.Path)
			var operation string
			if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && !out.failed &&
				r.URL.RequestURI() == scope+"/objects/"+object && storage.ID(path.Base(scope)) {
				operation = path.Base(scope)
			}
			m.mu.Lock()
			// Read End while holding the same lock that orders the appends.
			m.puts = append(m.puts, asymmetricEvent{
				Node: node, Object: object, Operation: operation, Bytes: received,
				Start: started, End: time.Now(), Status: out.status, scope: scope,
			})
			m.mu.Unlock()
		}
	}
}

// Match a complete staged body to its synchronous import. An error body or
// queue acknowledgement cannot prove the destination received the object.
func (m *asymmetricTraffic) observeRelay(node, actor string, r *http.Request, status int, written int64) {
	if status != http.StatusOK {
		return
	}
	read := r.Method == http.MethodGet && actor != m.source && strings.Contains(r.URL.Path, "/staged/")
	imported := r.Method == http.MethodPut && actor == m.source && strings.Contains(r.URL.Path, "/imports/")
	if !read && !imported {
		return
	}
	n, err := strconv.ParseInt(r.Header.Get("Outpost-Bytes"), 10, 64)
	if err != nil || n <= 0 || read && n != written {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.sealedAt.IsZero() {
		return
	}
	if m.relays == nil {
		m.relays = make(map[asymmetricRelay]bool)
	}
	m.relays[asymmetricRelay{node, actor, r.URL.Path, n}] = true
}

func (m *asymmetricTraffic) checkRelays(a, b string, split bool) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.puts) == 0 {
		return 0, errors.New("no initial PUTs before seal")
	}
	var verifiedBytes int64
	required := 0
	for _, put := range m.puts {
		if put.Status != http.StatusOK || put.Bytes <= 0 {
			return 0, errors.New("initial PUT did not confirm object acceptance")
		}
		to := b
		if put.Node == b {
			to = a
		} else if put.Node != a {
			return 0, errors.New("initial PUT outside ingress pair")
		}
		// A direct PUT to the assigned split holder needs no peer copy.
		if split && ingress.CoverageHolder(put.Object, a, b) == put.Node {
			continue
		}
		required++
		read := asymmetricRelay{put.Node, to, put.scope + "/staged/" + put.Object, put.Bytes}
		imported := asymmetricRelay{to, m.source, put.scope + "/imports/" + put.Object, put.Bytes}
		if !m.relays[read] || !m.relays[imported] {
			return 0, fmt.Errorf("missing pre-seal read or import for %s from %s to %s", put.Object, put.Node, to)
		}
		verifiedBytes += put.Bytes
	}
	m.forwardedBeforeSeal = verifiedBytes
	return required, nil
}

type asymmetricSnapshot struct {
	calls               int64 // handler entries, including rejected requests
	Requests, Responses map[string]int64
	Puts                []asymmetricEvent
	PeerBytes, PreSeal  int64
	transfers           map[string]int64 // per-holder GET bodies, outside the existing JSON contract
}

func (m *asymmetricTraffic) snapshot() asymmetricSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return asymmetricSnapshot{
		calls:    m.calls,
		Requests: maps.Clone(m.requests), Responses: maps.Clone(m.responses), transfers: maps.Clone(m.transfers),
		Puts: append([]asymmetricEvent(nil), m.puts...), PeerBytes: m.peerBytes, PreSeal: m.forwardedBeforeSeal,
	}
}

func (m *asymmetricTraffic) begin() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = 0
	m.follower = asymmetricPull{}
	m.requests, m.responses = map[string]int64{}, map[string]int64{}
	m.transfers = map[string]int64{}
	m.puts, m.relays, m.peerBytes, m.forwardedBeforeSeal, m.sealedAt = nil, nil, 0, 0, time.Time{}
}

// Order the first seal with relay admission and PUT completion. Retain both
// clocks from the same observation, even if the durable hook is retried.
func (m *asymmetricTraffic) seal() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sealedAt.IsZero() {
		m.sealedAt = time.Now()
	}
	return m.sealedAt
}

// The same generation can be acknowledged repeatedly. Observe its first
// durable publication on each holder, independently of readback and polling.
type asymmetricPublications struct {
	mu           sync.Mutex
	byGeneration map[string][3]time.Time
}

func (p *asymmetricPublications) record(id string, holder int, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.byGeneration == nil {
		p.byGeneration = make(map[string][3]time.Time)
	}
	stamps := p.byGeneration[id]
	if stamps[holder].IsZero() {
		stamps[holder] = now
		p.byGeneration[id] = stamps
	}
}

func (p *asymmetricPublications) offsets(r asymmetricResult, started, observed time.Time) ([3]int64, error) {
	p.mu.Lock()
	stamps := p.byGeneration[r.Generation]
	p.mu.Unlock()
	var offsets [3]int64
	for n, stamp := range stamps {
		if stamp.IsZero() || !stamp.After(started) {
			return [3]int64{}, errors.New("missing or stale replica publication")
		}
		elapsed := stamp.Sub(started)
		seconds := elapsed.Seconds()
		if n == 2 {
			// The follower starts only after the two-replica checkpoint.
			if seconds < r.CompleteSeconds || stamp.After(observed) {
				return [3]int64{}, errors.New("follower publication outside pull window")
			}
		} else {
			earliest, latest := r.SealedSeconds, r.ReleasedSeconds
			if r.ReleasePolicy == capture.PairedSplitCoverage {
				// This fixture holds publication until coverage releases the source.
				earliest, latest = r.ReleasedSeconds, r.CompleteSeconds
			}
			if seconds < earliest || seconds > latest {
				return [3]int64{}, errors.New("replica publication outside release policy window")
			}
		}
		offsets[n] = elapsed.Nanoseconds()
	}
	return offsets, nil
}

func TestAsymmetricReplicaPublicationTimes(t *testing.T) {
	start := time.Now()
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	result := asymmetricResult{Generation: storage.Hash([]byte("next")), SealedSeconds: 1, ReleasedSeconds: 4, CompleteSeconds: 7}
	var p asymmetricPublications
	p.record(result.Generation, 1, at(2))
	p.record(result.Generation, 0, at(3))
	p.record(result.Generation, 1, at(6)) // never replace the first observation
	p.record(storage.Hash([]byte("other")), 2, at(8))
	if _, err := p.offsets(result, start, at(9)); err == nil {
		t.Fatal("counted publication of a different generation")
	}
	p.record(result.Generation, 2, at(8))
	got, err := p.offsets(result, start, at(9))
	must(t, err)
	if got != [3]int64{3e9, 2e9, 8e9} {
		t.Fatal("incorrect first publication offsets", got)
	}
	for _, tc := range []struct {
		name, policy string
		a, b, c      int
		wantError    bool
	}{
		{"split after coverage", capture.PairedSplitCoverage, 6, 5, 8, false},
		{"split before release", capture.PairedSplitCoverage, 3, 5, 8, true},
		{"split after checkpoint", capture.PairedSplitCoverage, 6, 8, 8, true},
		{"before capture", "", -1, 2, 8, true},
		{"before seal", "", 0, 3, 8, true},
		{"full after release", "", 3, 5, 8, true},
		{"early follower", "", 2, 3, 6, true},
		{"late follower", "", 2, 3, 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events asymmetricPublications
			for i, secs := range [3]int{tc.a, tc.b, tc.c} {
				events.record(result.Generation, i, at(secs))
			}
			r := result
			r.ReleasePolicy = tc.policy
			if _, err := events.offsets(r, start, at(9)); (err != nil) != tc.wantError {
				t.Fatalf("unexpected publication window result: %v", err)
			}
		})
	}
}

type asymmetricFixture struct {
	published              asymmetricPublications
	f                      *fixture
	traffic                *asymmetricTraffic
	workers                [3]*worker.Worker
	dirs, ids              [3]string
	stopA, stopB           func()
	proof, publication     atomic.Bool
	withheld               atomic.Int64
	split                  bool
	retained               map[string]asymmetricExpected
	removeVerifiedRestores bool
	deferRecoveries        bool
	beforeSourcePut        func(string, http.ResponseWriter, *http.Request) bool
}

func newAsymmetricFixture(t *testing.T, epoch *fixtureEpoch, payload []byte, split bool) *asymmetricFixture {
	t.Helper()
	return newAsymmetricFixtureOptions(t, epoch, split, 2*time.Hour, time.Hour, fixtureOptions{
		MaxSourceBytes: int64(len(payload)), MaxBytes: 64 << 20, MaxObjects: 4096,
		InitialSource: func(t *testing.T, tree string) {
			must(t, os.WriteFile(filepath.Join(tree, "private.bin"), payload, 0640))
		},
	}, control.Limits{Parallel: 2, AttemptMillis: 30000, PollSeconds: 1, CapacityBytes: 256 << 20, ReserveBytes: 16 << 20, SpoolBytes: 64 << 20, TelemetryBytes: 1 << 20})
}

func checkAsymmetricObservationWindow(sourceBytes, maximumPassBytes, pollSeconds, observationAgeSeconds int64) error {
	// Productive verification may use up the interval itself. Even with
	// incompressible data at the full byte ceiling, the last pass cannot
	// start before all preceding polling intervals have elapsed.
	if sourceBytes < 0 || maximumPassBytes <= 0 || pollSeconds <= 0 || observationAgeSeconds <= 0 {
		return errors.New("invalid observation window inputs")
	}
	intervals := max(sourceBytes-1, 0) / maximumPassBytes
	// Compare without multiplying the two potentially large operands.
	if intervals > (observationAgeSeconds-1)/pollSeconds {
		return fmt.Errorf("observation age %d seconds cannot fit %d intervals of %d seconds plus the final pass", observationAgeSeconds, intervals, pollSeconds)
	}
	return nil
}

func TestAsymmetricObservationPollingFloor(t *testing.T) {
	maximumPassBytes := int64(worker.ObservationVerificationPassMaxBytes)
	for _, tc := range []struct {
		name                                                      string
		sourceBytes, maximumPassBytes, pollSeconds, maxAgeSeconds int64
		wantError                                                 bool
	}{
		{"single pass", maximumPassBytes, maximumPassBytes, 60, 60, false},
		{"second pass consumes the full age", maximumPassBytes + 1, maximumPassBytes, 60, 60, true},
		{"second pass has time left for work", maximumPassBytes + 1, maximumPassBytes, 60, 61, false},
		{"100 GiB final pass at expiry", 100 << 30, maximumPassBytes, 1, 1599, true},
		{"100 GiB final pass before expiry", 100 << 30, maximumPassBytes, 1, 1600, false},
		{"zero batch ceiling", 1, 0, 1, 1, true},
		{"zero polling interval", 1, maximumPassBytes, 0, 1, true},
		{"large interval count cannot wrap", 1 << 62, 1, 8, 3600, true},
		{"legacy 100 GiB polling floor exceeds one hour", 100 << 30, generation.MaxObject, 1, 3600, true},
		{"current 100 GiB polling floor fits the case age", 100 << 30, maximumPassBytes, 1, 96 * 3600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkAsymmetricObservationWindow(tc.sourceBytes, tc.maximumPassBytes, tc.pollSeconds, tc.maxAgeSeconds); (err != nil) != tc.wantError {
				t.Fatalf("unexpected observation-window admission: %v", err)
			}
		})
	}
}

// The follower verifies the entire local generation, including profiles with
// a 100 GiB file and additional exports. Keep each HTTP request bounded.
func asymmetricHolderLimits(limits control.Limits, maxSourceBytes int64, holder int) control.Limits {
	if holder == 2 && maxSourceBytes >= 100<<30 {
		limits.OperationMillis = (12 * time.Hour).Milliseconds()
	}
	return limits
}

func TestAsymmetricFollowerOperationWindow(t *testing.T) {
	base := control.Limits{Parallel: 2, AttemptMillis: 30000, PollSeconds: 1, CapacityBytes: 512 << 30, ReserveBytes: 16 << 30, SpoolBytes: 256 << 30, TelemetryBytes: 1 << 20}
	for _, tc := range []struct {
		sourceBytes, followerMillis int64
	}{
		{24 << 20, 0},
		{128 << 20, 0},
		{(100 << 30) - 1, 0},
		{100 << 30, 43_200_000},
		{(100 << 30) + 1, 43_200_000},
		{(100 << 30) + (8 << 20), 43_200_000},
	} {
		for holder := range 3 {
			want := base
			wantTimeout := 30 * time.Second
			if holder == 2 && tc.followerMillis != 0 {
				want.OperationMillis = tc.followerMillis
				wantTimeout = 12 * time.Hour
			}
			got := asymmetricHolderLimits(base, tc.sourceBytes, holder)
			must(t, got.Validate())
			if got != want || got.AttemptMillis != 30_000 || got.OperationTimeout() != wantTimeout {
				t.Fatalf("source bytes %d holder %d got %+v (%s), want %+v (%s)", tc.sourceBytes, holder, got, got.OperationTimeout(), want, wantTimeout)
			}
		}
	}
}

func newAsymmetricFixtureOptions(t *testing.T, epoch *fixtureEpoch, split bool, authorityLifetime, observationAge time.Duration, options fixtureOptions, limits control.Limits) *asymmetricFixture {
	t.Helper()
	observationAgeSeconds := int64(observationAge / time.Second)
	must(t, checkAsymmetricObservationWindow(options.MaxSourceBytes, worker.ObservationVerificationPassMaxBytes, limits.PollSeconds, observationAgeSeconds))
	t.Logf("ASYMMETRIC_OBSERVATION_WINDOW max-age-seconds=%d poll-seconds=%d max-bytes-per-pass=%d",
		observationAgeSeconds, limits.PollSeconds, worker.ObservationVerificationPassMaxBytes)
	var follower tls.Certificate
	f := newFixtureWithOptions(t, int64(authorityLifetime/time.Second), &follower, epoch, options)
	x := &asymmetricFixture{f: f, split: split, retained: map[string]asymmetricExpected{}}
	id := func(cert tls.Certificate) string {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		must(t, err)
		return peer.Identity(leaf)
	}
	x.ids = [3]string{f.grant.Ingress, id(f.replicaCertificate), id(follower)}
	x.traffic = newAsymmetricTraffic(f.grant.Source, x.ids[0], x.ids[1], x.ids[2])
	certs := [3]tls.Certificate{f.destination, f.replicaCertificate, follower}
	for n := range 3 {
		dir := filepath.Join(f.base, "asymmetric-holder-"+string(rune('a'+n)))
		opts := worker.Options{Directory: dir, Node: x.ids[n], Owner: f.b.Local.Owner, Certificate: certs[n], Roots: f.roots, Initialize: true}
		if options.ConfigureHolder != nil {
			options.ConfigureHolder(t, n, &opts)
		}
		x.dirs[n] = opts.Directory
		w, err := worker.Open(opts)
		must(t, err)
		x.workers[n] = w
		w.OnReplicaPublished = func(generationID string) {
			x.published.record(generationID, n, time.Now())
		}
		t.Cleanup(func() { must(t, w.Close()) })
		if n < 2 {
			w.Fault = func(point string) error {
				if point == "capture-coverage-before-publication" && !x.publication.Load() {
					return errors.New("test publication gate")
				}
				return nil
			}
		}
	}
	filter := func(node int, w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/objects/") && x.beforeSourcePut != nil &&
			r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && peer.Identity(r.TLS.PeerCertificates[0]) == f.grant.Source && x.beforeSourcePut(x.ids[node], w, r) {
			return
		}
		// Withhold only the required proof, not source object acceptance. A
		// named hit plus exact capture state are required by the negative test.
		if !x.proof.Load() && ((split && node == 1 && (strings.HasSuffix(r.URL.Path, "/coverage") || strings.HasSuffix(r.URL.Path, "/partition"))) ||
			(!split && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/observations/"))) {
			x.withheld.Add(1)
			http.Error(w, "test required proof unavailable", http.StatusPreconditionFailed)
			return
		}
		x.workers[node].ServeHTTP(w, r)
	}
	aHandler := x.traffic.watch(x.ids[0], http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { filter(0, w, r) }))
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool { aHandler(w, r); return true }
	bServer := httptest.NewUnstartedServer(x.traffic.watch(x.ids[1], http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { filter(1, w, r) })))
	bTLS, err := peer.AuthenticatedServerTLS(f.replicaCertificate, f.roots, x.ids[1])
	must(t, err)
	bServer.TLS = bTLS
	bServer.StartTLS()
	t.Cleanup(bServer.Close)
	companionGrant := f.grant
	companionGrant.Ingress = x.ids[1]
	companion, err := ingress.SignAuthority(companionGrant, f.ownerSigner)
	must(t, err)
	proof, err := observation.SignGrant(observation.Grant{Format: observation.GrantFormat, Trust: f.grant.Trust, Reader: f.grant.Source, Collector: x.ids[0], Targets: []string{x.ids[1]}, Epoch: 1, NotBefore: f.grant.NotBefore, ExpiresUnix: f.grant.ExpiresUnix, MaxAgeSeconds: observationAgeSeconds}, f.ownerSigner)
	must(t, err)
	planner, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	domain := control.Domain{CaptureStagingPeers: []string{x.ids[1]}, Trust: f.grant.Trust, Planner: planner, Placement: policy.Placement{
		Domain: f.grant.Trust.Domain, AllowedClasses: []string{"trusted"}, Holders: x.ids[:], Transit: []string{f.grant.Source},
		Edges: []policy.Edge{{From: f.grant.Source, To: x.ids[0], Mode: "push"}, {From: f.grant.Source, To: x.ids[1], Mode: "push"},
			{From: x.ids[0], To: x.ids[1], Mode: "pull"}, {From: x.ids[1], To: x.ids[0], Mode: "pull"}, {From: x.ids[0], To: x.ids[2], Mode: "pull"}},
	}}
	follow := control.Replication{Domain: f.grant.Trust.Domain, From: x.ids[0], To: x.ids[2], Mode: "pull", Epoch: 1, PeerRevision: 1}
	cfg := control.Config{Format: control.SettlementConfigFormat, Node: x.ids[0], Revision: 1, NotBefore: f.grant.NotBefore, ExpiresUnix: f.grant.ExpiresUnix,
		Nodes:   []policy.Node{{ID: f.grant.Source, Class: "trusted"}, {ID: x.ids[0], Class: "trusted", Endpoint: f.server.URL}, {ID: x.ids[1], Class: "trusted", Endpoint: bServer.URL}, {ID: x.ids[2], Class: "trusted"}},
		Domains: []control.Domain{domain}, Observations: []json.RawMessage{proof}, Ingress: []json.RawMessage{f.authority}, Replication: []control.Replication{follow},
	}
	for n := range 3 {
		if n == 1 {
			cfg.Node, cfg.Ingress, cfg.Replication = x.ids[1], []json.RawMessage{companion}, nil
			cfg.Domains[0].CaptureStagingPeers = []string{x.ids[0]}
		} else if n == 2 {
			cfg.Node, cfg.Ingress, cfg.Observations = x.ids[2], nil, nil
			cfg.Domains[0].CaptureStagingPeers = nil
			cfg.Replication = []control.Replication{follow}
		}
		cfg.Limits = asymmetricHolderLimits(limits, options.MaxSourceBytes, n)
		raw, err := control.Sign(cfg, f.ownerSigner)
		must(t, err)
		must(t, x.workers[n].Accept(t.Context(), raw))
	}
	x.publication.Store(!split)
	x.stopA = runCaptureWorker(t, t.Context(), x.workers[0])
	x.stopB = runCaptureWorker(t, t.Context(), x.workers[1])
	must(t, f.a.Close())
	f.a = nil
	f.b.Local.Directory = filepath.Join(filepath.Dir(f.b.Local.Directory), "asymmetric-agent")
	f.b.Profile.MinimumCopies, f.b.Profile.CopyTargets = 2, []string{x.ids[0], x.ids[1]}
	if split {
		f.b.Profile.ReleasePolicy = capture.PairedSplitCoverage
	}
	f.b.ObservationFile = filepath.Join(f.base, "asymmetric-observation.json")
	f.b.Companion = &CompanionIngress{Endpoint: bServer.URL, AuthorityFile: filepath.Join(f.base, "asymmetric-companion.json")}
	must(t, os.WriteFile(f.b.ObservationFile, proof, 0600))
	must(t, os.WriteFile(f.b.Companion.AuthorityFile, companion, 0600))
	f.a, err = Open(t.Context(), f.b, true)
	must(t, err)
	return x
}

type asymmetricResult struct {
	Strategy, ReleasePolicy, Generation, Operation                   string
	InputSHA256                                                      string
	SourceBytes, InitialBytes, RetryBytes                            int64
	CiphertextReadbackBytes                                          int64
	RequiredProofRefused                                             bool
	LargeWriteOverlap                                                bool
	SourceReadBytesPerSecond, InitialBodyBytesPerSecond              float64
	SealedSeconds, ReleasedSeconds, CompleteSeconds, FollowerSeconds float64
	SealedNS                                                         int64 // source-catalog-durable, before catalog publication
	SealedUTC                                                        time.Time
	PublishedNS                                                      [3]int64 // A, B and C, monotonic offsets from capture start
	FollowerStartedNS, FollowerRequestNS                             int64    // C startup and first successful catalog GET at A, same origin
	Milestones                                                       *Milestones
	Traffic                                                          asymmetricSnapshot
	deferred                                                         asymmetricDeferredTiming // private to the producer, never part of the result JSON
}

type asymmetricDeferredTiming struct {
	started, cObserved time.Time
	readback           [2]int64
	cUpdatedUnix       int64
}

// Keep the monotonic readings until both captures have durable recovery
// artifacts. UTC anchors correlate separate processes but cannot establish
// elapsed time on their own if the wall clock changes.
func (r asymmetricResult) deferredTimingLine(name, phase string, ready time.Time) (string, error) {
	d := r.deferred
	if !storage.ID(r.Generation) || d.started.IsZero() || d.cObserved.IsZero() || ready.IsZero() ||
		d.readback[0] <= 0 || d.readback[1] <= 0 || d.cUpdatedUnix <= 0 ||
		!d.cObserved.After(d.started) || ready.Before(d.cObserved) {
		return "", errors.New("incomplete or unordered deferred capture observations")
	}
	return fmt.Sprintf("ASYMMETRIC_DEFERRED_TIMING case=%s phase=%s generation=%s captureStartedUTC=%s "+
		"aReadbackUnix=%d bReadbackUnix=%d cPullUpdatedUnix=%d cCompleteObservedUTC=%s cCompleteObservedNS=%d "+
		"caseArtifactsReadyUTC=%s caseArtifactsReadyNS=%d independent-process-consumers=pending",
		name, phase, r.Generation, d.started.UTC().Format(time.RFC3339Nano),
		d.readback[0], d.readback[1], d.cUpdatedUnix, d.cObserved.UTC().Format(time.RFC3339Nano), d.cObserved.Sub(d.started).Nanoseconds(),
		ready.UTC().Format(time.RFC3339Nano), ready.Sub(d.started).Nanoseconds()), nil
}

type asymmetricExpected struct {
	Bytes   int64
	SHA256  string
	Mode    os.FileMode
	MtimeNS int64
	Verify  func(*testing.T, string) string
}

func asymmetricBytes(b []byte) asymmetricExpected {
	return asymmetricExpected{Bytes: int64(len(b)), SHA256: storage.Hash(b)}
}

func (e asymmetricExpected) verify(t *testing.T, name string) string {
	t.Helper()
	info, err := os.Stat(name)
	must(t, err)
	if info.Size() != e.Bytes || info.Mode().Perm() != e.Mode || info.ModTime().UnixNano() != e.MtimeNS {
		t.Fatal("retained attributes differ", info.Size(), info.Mode().Perm(), info.ModTime().UnixNano())
	}
	var hash string
	if e.Verify != nil {
		hash = e.Verify(t, name)
	} else {
		file, err := os.Open(name)
		must(t, err)
		digest := sha256.New()
		n, err := io.Copy(digest, file)
		must(t, err)
		must(t, file.Close())
		if n != e.Bytes {
			t.Fatal("recovery read length differs", n)
		}
		hash = hex.EncodeToString(digest.Sum(nil))
	}
	if !storage.ID(hash) || (e.SHA256 != "" && hash != e.SHA256) {
		t.Fatal("retained bytes differ", hash, e.SHA256)
	}
	return hash
}

// Checkpoint receipts are sorted by target ID, not by fixture role.
func asymmetricReadbackTimes(ids [3]string, cp capture.Checkpoint) ([2]int64, error) {
	var times [2]int64
	if len(cp.Copies) != len(times) || ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
		return times, errors.New("expected two receipts and three distinct assigned holders")
	}
	for _, receipt := range cp.Copies {
		n := slices.Index(ids[:2], receipt.Target)
		if n < 0 || times[n] != 0 || receipt.Generation != cp.Generation ||
			receipt.Verification != "ciphertext-readback" || receipt.ObservedUnix <= 0 {
			return [2]int64{}, errors.New("unexpected required holder readback")
		}
		times[n] = receipt.ObservedUnix
	}
	return times, nil
}

func asymmetricRecoveryOrder(current string, retained map[string]asymmetricExpected) []string {
	order := []string{current}
	for generationID := range retained {
		if generationID != current {
			order = append(order, generationID)
		}
	}
	slices.Sort(order[1:])
	return order
}

func asymmetricFirstRestore(observed time.Duration, restored [3]time.Duration) (time.Duration, error) {
	first := slices.Min(restored[:])
	if observed <= 0 || first < observed || !slices.IsSorted(restored[:]) {
		return 0, errors.New("missing or out-of-order current-generation verification")
	}
	return first, nil
}

func TestAsymmetricVerificationTimingScope(t *testing.T) {
	ids := [3]string{"z", "b", "c"}
	cp := capture.Checkpoint{Generation: "current", Copies: []capture.CopyReceipt{
		{Target: "b", Generation: "current", Verification: "ciphertext-readback", ObservedUnix: 9},
		{Target: "z", Generation: "current", Verification: "ciphertext-readback", ObservedUnix: 7},
	}}
	if got, err := asymmetricReadbackTimes(ids, cp); err != nil || got != [2]int64{7, 9} {
		t.Fatal("checkpoint times must follow A/B identities", got, err)
	}
	if _, err := asymmetricReadbackTimes([3]string{"z", "b", "z"}, cp); err == nil {
		t.Fatal("C cannot also be a required ingress holder")
	}
	for _, mutate := range []func(*capture.CopyReceipt){
		func(r *capture.CopyReceipt) { r.Target = ids[0] },
		func(r *capture.CopyReceipt) { r.Target = ids[2] },
		func(r *capture.CopyReceipt) { r.Generation = "previous" },
		func(r *capture.CopyReceipt) { r.Verification = "other" },
		func(r *capture.CopyReceipt) { r.ObservedUnix = 0 },
	} {
		bad := cp
		bad.Copies = slices.Clone(cp.Copies)
		mutate(&bad.Copies[0])
		if _, err := asymmetricReadbackTimes(ids, bad); err == nil {
			t.Fatal("accepted invalid checkpoint timing", bad.Copies[0])
		}
	}
	if first, err := asymmetricFirstRestore(4, [3]time.Duration{7, 8, 9}); err != nil || first != 7 {
		t.Fatal("expected the first successful restore, not follower completion", first, err)
	}
	for _, invalid := range [][3]time.Duration{{7, 8, 0}, {3, 7, 8}, {7, 9, 8}} {
		if _, err := asymmetricFirstRestore(4, invalid); err == nil {
			t.Fatal("accepted invalid serial restore offsets", invalid)
		}
	}
	retained := map[string]asymmetricExpected{"z": {}, "b": {}, "a": {}}
	if got := asymmetricRecoveryOrder("z", retained); !slices.Equal(got, []string{"z", "a", "b"}) {
		t.Fatal("current recovery must precede all retained history", got)
	}
}

// Both policies release the provider before saving the subsequent job state.
// In split mode the later durable event pauses execution before publication.
func (r *asymmetricResult) observeRelease(point string, elapsed time.Duration, pause error) error {
	switch point {
	case "source-provider-released":
		if elapsed <= 0 || elapsed.Seconds() < r.SealedSeconds {
			return errors.New("provider release before the durable seal")
		}
		if r.ReleasedSeconds == 0 {
			r.ReleasedSeconds = elapsed.Seconds()
		}
	case "source-coverage-release-durable":
		if r.ReleasePolicy != capture.PairedSplitCoverage || r.ReleasedSeconds == 0 || elapsed.Seconds() < r.ReleasedSeconds {
			return errors.New("coverage release without a prior provider release")
		}
		return pause
	}
	return nil
}

func TestAsymmetricProviderReleaseTiming(t *testing.T) {
	pause := errors.New("pause before publication")
	for _, policy := range []string{"", capture.PairedSplitCoverage} {
		r := asymmetricResult{ReleasePolicy: policy, SealedSeconds: 1}
		if err := r.observeRelease("source-provider-released", time.Millisecond, pause); err == nil {
			t.Fatal("provider release accepted before the seal")
		}
		if err := r.observeRelease("source-coverage-release-durable", 2*time.Second, pause); err == nil || errors.Is(err, pause) {
			t.Fatal("durable stop accepted without a provider release")
		}
		must(t, r.observeRelease("source-coverage-checkpoint-durable", 2*time.Second, pause))
		if r.ReleasedSeconds != 0 {
			t.Fatal("checkpoint counted as provider release")
		}
		first := 3*time.Second + time.Nanosecond
		must(t, r.observeRelease("source-provider-released", first, pause))
		must(t, r.observeRelease("source-provider-released", 4*time.Second, pause))
		if policy == capture.PairedSplitCoverage {
			if err := r.observeRelease("source-coverage-release-durable", 5*time.Second, pause); !errors.Is(err, pause) {
				t.Fatal("missing durable stop after split release", err)
			}
		}
		if r.ReleasedSeconds != first.Seconds() {
			t.Fatal("lost the original provider release time", policy)
		}
	}
}

func TestAsymmetricDeferredTimingScope(t *testing.T) {
	started := time.Date(2026, 1, 2, 4, 0, 0, 1, time.FixedZone("fixture", 3600))
	ready := started.Add(10 * time.Second)
	r := asymmetricResult{Generation: storage.Hash([]byte("generation"))}
	before, err := json.Marshal(r)
	must(t, err)
	r.deferred = asymmetricDeferredTiming{
		started: started, cObserved: started.Add(3 * time.Second),
		readback: [2]int64{11, 12}, cUpdatedUnix: 13,
	}
	after, err := json.Marshal(r)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("producer-only timing changed the capture result JSON")
	}
	line, err := r.deferredTimingLine("split-single", "base", ready)
	must(t, err)
	if line != "ASYMMETRIC_DEFERRED_TIMING case=split-single phase=base generation="+r.Generation+
		" captureStartedUTC=2026-01-02T03:00:00.000000001Z aReadbackUnix=11 bReadbackUnix=12 cPullUpdatedUnix=13"+
		" cCompleteObservedUTC=2026-01-02T03:00:03.000000001Z cCompleteObservedNS=3000000000"+
		" caseArtifactsReadyUTC=2026-01-02T03:00:10.000000001Z caseArtifactsReadyNS=10000000000 independent-process-consumers=pending" {
		t.Fatal("incorrect deferred timing or completion claim", line)
	}
	if _, err := r.deferredTimingLine("split-single", "base", started); err == nil {
		t.Fatal("accepted artifacts before follower completion")
	}
	r.deferred.cObserved = started.Add(-time.Second)
	if _, err := r.deferredTimingLine("split-single", "base", ready); err == nil {
		t.Fatal("accepted follower completion before capture")
	}
	r.deferred = asymmetricDeferredTiming{}
	if _, err := r.deferredTimingLine("split-single", "base", ready); err == nil {
		t.Fatal("accepted a capture without deferred observations")
	}
}

func (x *asymmetricFixture) capture(t *testing.T, ctx context.Context, single bool, expected asymmetricExpected) asymmetricResult {
	t.Helper()
	f := x.f
	info, err := os.Stat(filepath.Join(f.tree, "private.bin"))
	must(t, err)
	expected.Mode, expected.MtimeNS = info.Mode().Perm(), info.ModTime().UnixNano()
	if x.deferRecoveries && expected.SHA256 == "" {
		// Diagnostic/preparation read, before capture timing and source counters.
		// Later consumers must verify this exact version independently.
		expected.SHA256 = expected.verify(t, filepath.Join(f.tree, "private.bin"))
	}
	x.traffic.begin()
	x.proof.Store(false)
	x.publication.Store(!x.split)
	before := x.withheld.Load()
	started := time.Now()
	must(t, f.a.Next(ctx))
	pause := errors.New("test durable boundary")
	var sealedAt time.Time
	f.a.Fault = func(point string) error {
		if point == "source-catalog-durable" {
			sealedAt = x.traffic.seal()
			return pause
		}
		return nil
	}
	var c asymmetricCapture
	must(t, f.a.lease.WithLock(ctx, func() error { c = openAsymmetricCapture(t, ctx, f.a, single); return nil }))
	run := func() error { return f.a.lease.WithLock(ctx, func() error { return c.job.Run(ctx) }) }
	if err := run(); !errors.Is(err, pause) {
		t.Fatal("capture did not reach durable seal", err)
	}
	sealed := sealedAt.Sub(started)
	r := asymmetricResult{Strategy: "paired-adaptive", ReleasePolicy: f.b.Profile.ReleasePolicy,
		SealedSeconds: sealed.Seconds(), SealedNS: sealed.Nanoseconds(), SealedUTC: sealedAt.UTC(), SourceBytes: c.cache.Stats.SourceBytes}
	r.InputSHA256 = expected.SHA256
	r.CiphertextReadbackBytes = c.cache.Stats.VerifiedReadBytes
	if single {
		r.Strategy = "single-initial-recipient-reference"
	}
	if r.SourceBytes != expected.Bytes {
		t.Fatal("source read counter differs", r.SourceBytes, expected.Bytes)
	}
	required, err := x.traffic.checkRelays(x.ids[0], x.ids[1], x.split)
	must(t, err)
	t.Logf("ASYMMETRIC_PRESEAL split=%t verified-handoffs=%d", x.split, required)
	c.job.Fault = func(point string) error {
		return r.observeRelease(point, time.Since(started), pause)
	}
	err = run()
	if x.split {
		if !errors.Is(err, ingress.ErrIncomplete) {
			t.Fatal("missing partition proof was not refused", err)
		}
	} else if !errors.Is(err, observation.ErrPending) {
		t.Fatal("missing full-copy observation was not refused", err)
	}
	s, err := f.a.Status(ctx)
	must(t, err)
	if x.withheld.Load() == before || r.ReleasedSeconds != 0 || s.Job == nil || s.Job.StagedRelease != "" || s.Milestones == nil || s.Milestones.ProviderReleaseUnix != 0 {
		t.Fatal("required proof did not block provider release", s)
	}
	r.RequiredProofRefused = true
	x.proof.Store(true)
	if x.split {
		if err = run(); !errors.Is(err, pause) {
			t.Fatal("coverage did not release before publication", err)
		}
		s, err = f.a.Status(ctx)
		must(t, err)
		if s.Job.Phase != "SEALED" || s.Job.StagedRelease != "RELEASED" || s.Job.Receipt != nil || s.Milestones.ProviderReleaseUnix == 0 || s.Milestones.FirstReplicaVerifiedUnix != 0 {
			t.Fatal("partition release was confused with a full copy", s)
		}
		// Removing the path after the durable release keeps the same inode for
		// the next incremental generation, while all publication runs without it.
		must(t, os.Rename(filepath.Join(f.tree, "private.bin"), filepath.Join(f.base, "offline.bin")))
		x.publication.Store(true)
	}
	for {
		err = run()
		if err == nil {
			break
		}
		if !errors.Is(err, capture.ErrCopies) && !errors.Is(err, observation.ErrPending) {
			t.Fatal("capture completion", err)
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if r.ReleasedSeconds == 0 {
		t.Fatal("actual provider release boundary was not observed")
	}
	checkpoint, _, err := c.job.Export(ctx)
	must(t, err)
	verified, err := capture.VerifyCheckpoint(checkpoint, f.grant.Trust)
	must(t, err)
	if len(verified.Copies) != 2 {
		t.Fatal("complete-copy threshold changed")
	}
	if verified.Operation != s.Operation || verified.Receipt.Tenant != f.grant.Tenant || verified.Generation != s.Job.Generation {
		t.Fatal("checkpoint differs from active capture")
	}
	r.Generation, r.Operation = verified.Generation, verified.Operation
	x.retained[r.Generation] = expected
	c.close()
	// Use the normal coordinator to advance lineage from the actual completed
	// job, without synthesizing or directly editing any state/checkpoint.
	must(t, f.a.Run(ctx))
	s, err = f.a.Status(ctx)
	must(t, err)
	checkReplicaMilestones(t, s.Milestones, verified.Copies)
	r.Milestones = s.Milestones
	r.CompleteSeconds = time.Since(started).Seconds()
	must(t, f.a.Close())
	f.a = nil
	if !x.split {
		must(t, os.Rename(filepath.Join(f.tree, "private.bin"), filepath.Join(f.base, "offline.bin")))
	}
	// C has no server and no route to B or source. It was not running at
	// provider release and now catches up by an authenticated pull from A.
	job := control.Replication{Domain: f.grant.Trust.Domain, From: x.ids[0], To: x.ids[2], Mode: "pull", Epoch: 1, PeerRevision: 1}.Job(f.grant.Trust, r.Generation)
	var completion followerCompletion
	x.traffic.startFollower(job)
	stopC := runCaptureWorker(t, ctx, x.workers[2])
	for {
		state, err := x.workers[2].Status(ctx)
		must(t, err)
		observed := time.Now()
		if state.Node != x.ids[2] {
			t.Fatal("completion does not identify the assigned follower")
		}
		done := state.Jobs[job.Operation]
		released, err := completion.observe(job, done, observed)
		must(t, err)
		if released {
			break
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("outbound follower PULL or lease release", ctx.Err(), done.Phase, done.ErrorCode)
		}
	}
	stopC()
	// Shutdown includes any lease retries. The first COMPLETE does not.
	r.FollowerSeconds = time.Since(started).Seconds()
	r.PublishedNS, err = x.published.offsets(r, started, completion.first)
	must(t, err)
	must(t, x.traffic.followerTiming(started, &r))
	cObserved, cUpdatedUnix := completion.first.Sub(started), completion.updatedUnix
	r.Traffic = x.traffic.snapshot()
	must(t, r.directPutTiming(started, f.grant.Tenant, f.grant.Trust.Domain, x.ids))
	seen := map[string]bool{}
	latest := map[string]time.Time{}
	for _, event := range r.Traffic.Puts {
		if event.Status < 200 || event.Status >= 300 {
			t.Fatal("source PUT did not receive durable acceptance", event)
		}
		if single && event.Node != x.ids[0] {
			t.Fatal("reference initially uploaded to companion")
		}
		if seen[event.Object] {
			r.RetryBytes += event.Bytes
		} else {
			r.InitialBytes += event.Bytes
			seen[event.Object] = true
		}
		for node, end := range latest {
			if node != event.Node && event.Bytes > 1<<20 && event.Start.Before(end) {
				r.LargeWriteOverlap = true
			}
		}
		if event.Bytes > 1<<20 && event.End.After(latest[event.Node]) {
			latest[event.Node] = event.End
		}
	}
	// A capture can be source/readback limited, or contain too few new packs
	// for actual PUT intervals to overlap. Record that result as measured.
	// TestSplitIngressColdSameOwnerUsesTwoInitialRecipients independently
	// requires actual two-node overlap when both payloads are already ready.
	if r.RetryBytes != 0 || r.InitialBytes == 0 {
		t.Fatal("initial data distribution or duplicate body accounting", r)
	}
	r.SourceReadBytesPerSecond = float64(r.SourceBytes) / r.SealedSeconds
	r.InitialBodyBytesPerSecond = float64(r.InitialBytes) / r.SealedSeconds
	if !x.split && r.Traffic.PreSeal == 0 {
		t.Fatal("complete-copy forwarding did not overlap capture")
	}
	if _, err := os.Stat(filepath.Join(f.tree, "private.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source input unexpectedly available during recovery")
	}
	readback, err := asymmetricReadbackTimes(x.ids, verified)
	must(t, err)
	if x.deferRecoveries {
		r.deferred.started, r.deferred.cObserved = started, completion.first
		r.deferred.readback, r.deferred.cUpdatedUnix = readback, cUpdatedUnix
	}
	// Measure the existing serial checks after catch-up, never publication time.
	// Check this capture first so retained versions cannot inflate its timings.
	var restored [3]time.Duration
	for _, generationID := range asymmetricRecoveryOrder(r.Generation, x.retained) {
		if x.deferRecoveries {
			continue // mandatory fresh executable recovery remains pending
		}
		original := x.retained[generationID]
		for n, dir := range x.dirs {
			replica := filepath.Join(worker.DomainDirectory(dir, f.grant.Trust), "replica")
			out := filepath.Join(f.base, "restore-"+r.Generation+"-"+generationID+"-"+string(rune('a'+n)))
			_, err := generation.RecoverMaterialized(ctx, replica, generationID, f.grant.Trust, f.owner, generation.RecoverySelection{}, out)
			must(t, err)
			hash := original.verify(t, filepath.Join(out, "private.bin"))
			if generationID == r.Generation {
				restored[n] = time.Since(started)
			}
			if original.SHA256 == "" {
				original.SHA256 = hash
				x.retained[generationID] = original
			}
			if generationID == r.Generation {
				r.InputSHA256 = hash
			}
			t.Logf("ASYMMETRIC_RESTORE capture=%s generation=%s holder=%d bytes=%d sha256=%s", r.Generation, generationID, n, original.Bytes, hash)
			if x.removeVerifiedRestores {
				if filepath.Dir(out) != f.base || !strings.HasPrefix(filepath.Base(out), "restore-") {
					t.Fatal("restore cleanup outside owned fixture")
				}
				must(t, os.RemoveAll(out))
			}
		}
	}
	must(t, os.Rename(filepath.Join(f.base, "offline.bin"), filepath.Join(f.tree, "private.bin")))
	f.a, err = Open(ctx, f.b, false)
	must(t, err)
	raw, err := json.Marshal(r)
	must(t, err)
	t.Logf("ASYMMETRIC_CAPTURE %s", raw)
	if !x.deferRecoveries {
		first, err := asymmetricFirstRestore(cObserved, restored)
		must(t, err)
		// All NS fields are monotonic offsets from capture start. The earliest
		// successful check is an upper bound and depends on A/B/C reader order.
		t.Logf("ASYMMETRIC_VERIFICATION_TIMING generation=%s aReadbackUnix=%d bReadbackUnix=%d cPullUpdatedUnix=%d cCompleteObservedNS=%d "+
			"aRestoreVerifiedNS=%d bRestoreVerifiedNS=%d cRestoreVerifiedNS=%d firstRestoreVerifiedNS=%d",
			r.Generation, readback[0], readback[1], cUpdatedUnix, cObserved.Nanoseconds(),
			restored[0].Nanoseconds(), restored[1].Nanoseconds(), restored[2].Nanoseconds(), first.Nanoseconds())
	}
	if x.deferRecoveries {
		t.Logf("ASYMMETRIC_RECOVERY_PENDING generation=%s bytes=%d retained=%d holders=3 mode=fresh-executable-required", r.Generation, expected.Bytes, len(x.retained))
	}
	return r
}

func TestAsymmetricSourceComparison(t *testing.T) {
	if os.Getenv("OUTPOST_ASYMMETRIC_SOURCE") != "1" {
		t.Skip("opt-in application-body rate model; not a wire-throughput benchmark")
	}
	payload, patch := make([]byte, 24<<20), make([]byte, 8<<20)
	_, err := rand.Read(payload)
	must(t, err)
	_, err = rand.Read(patch)
	must(t, err)
	var epoch fixtureEpoch
	epoch.owner, err = filekit.NewOwner()
	must(t, err)
	writer, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	maint, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	epoch.writer, epoch.trust = private, generation.Trust{Domain: epoch.owner.Domain, Repository: storage.Hash([]byte("asymmetric-repo")), Epoch: 1, Writer: writer, Maintenance: maint}
	for _, split := range []bool{false, true} {
		for _, single := range []bool{true, false} {
			name := "complete/paired"
			if split {
				name = "split/paired"
			}
			if single {
				name = strings.TrimSuffix(name, "paired") + "single"
			}
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Minute)
				defer cancel()
				x := newAsymmetricFixture(t, &epoch, payload, split)
				x.capture(t, ctx, single, asymmetricBytes(payload))
				input := filepath.Join(x.f.tree, "private.bin")
				info, err := os.Stat(input)
				must(t, err)
				file, err := os.OpenFile(input, os.O_WRONLY, 0)
				must(t, err)
				_, err = file.WriteAt(patch, 4<<20)
				must(t, err)
				must(t, file.Sync())
				must(t, file.Close())
				must(t, os.Chtimes(input, info.ModTime(), info.ModTime()))
				changed := bytes.Clone(payload)
				copy(changed[4<<20:], patch)
				r := x.capture(t, ctx, single, asymmetricBytes(changed))
				if r.InitialBytes >= int64(len(payload)) {
					t.Fatal("incremental capture retransmitted the full source", r.InitialBytes)
				}
			})
		}
	}
}

func TestAsymmetricPreSealEvidence(t *testing.T) {
	const scope = "/v1/tenants/test/domains/data/captures/current"
	object := strings.Repeat("0", 64) // assigned to a
	m := newAsymmetricTraffic("source", "a", "b", "c")
	begin := func(node string) {
		m.begin()
		m.puts = []asymmetricEvent{{Node: node, Object: object, Bytes: 7, Status: http.StatusOK, scope: scope}}
	}
	observe := func(node, actor, method, resource string, code int, written int64) {
		r := httptest.NewRequest(method, scope+resource+object, nil)
		r.Header.Set("Outpost-Bytes", "7")
		m.observeRelay(node, actor, r, code, written)
	}
	read := func() { observe("b", "a", http.MethodGet, "/staged/", http.StatusOK, 7) }
	accept := func() { observe("a", "source", http.MethodPut, "/imports/", http.StatusOK, 0) }
	check := func(split bool, want int) {
		t.Helper()
		n, err := m.checkRelays("a", "b", split)
		if want < 0 && err == nil || want >= 0 && (err != nil || n != want) {
			t.Fatalf("split=%t got %d, %v, want %d (-1 means refusal)", split, n, err, want)
		}
	}
	begin("b")
	observe("b", "a", http.MethodGet, "/staged/", http.StatusNotFound, 7)
	observe("b", "a", http.MethodGet, "/staged/", http.StatusOK, 6)
	observe("b", "c", http.MethodGet, "/staged/", http.StatusOK, 7)
	accept()
	check(true, -1)
	if m.forwardedBeforeSeal != 0 {
		t.Fatal("failed or partial reads counted as forwarded bytes", m.forwardedBeforeSeal)
	}
	read()
	check(true, 1)
	check(false, 1)
	if m.forwardedBeforeSeal != 7 {
		t.Fatal("expected only the confirmed transfer for this pair", m.forwardedBeforeSeal)
	}

	begin("b") // no evidence inherited from the previous capture
	read()
	observe("a", "source", http.MethodPut, "/queued-imports/", http.StatusAccepted, 0)
	check(false, -1)
	seal := m.seal()
	accept()
	if seal.IsZero() || m.seal() != seal {
		t.Fatal("retry moved the pre-seal boundary")
	}
	check(true, -1)

	begin("b")
	read()
	accept()
	m.seal()
	check(true, 1)
	m.puts[0].scope = scope + "-another"
	check(true, -1)
	m.puts[0].scope = scope
	m.puts[0].Bytes++
	check(true, -1)

	begin("a")
	check(true, 0)
	check(false, -1)
}

func TestAsymmetricTargetBodyAccounting(t *testing.T) {
	cert := func(label string) *x509.Certificate { return &x509.Certificate{RawSubjectPublicKeyInfo: []byte(label)} }
	source, a, b, c := cert("source"), cert("a"), cert("b"), cert("c")
	ids := [3]string{peer.Identity(a), peer.Identity(b), peer.Identity(c)}
	m := newAsymmetricTraffic(peer.Identity(source), ids[0], ids[1], ids[2])
	exchange := func(actor, server *x509.Certificate, method, mode, route, request, response string, status int) {
		t.Helper()
		r := httptest.NewRequest(method, route, strings.NewReader(request))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{actor}}
		r.Header.Set("Outpost-Mode", mode)
		m.watch(peer.Identity(server), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(io.Discard, r.Body)
			must(t, err)
			w.WriteHeader(status)
			_, err = io.WriteString(w, response)
			must(t, err)
		})).ServeHTTP(httptest.NewRecorder(), r)
	}
	const stage = "/v1/tenants/t/domains/d/captures/op/staged/object"
	const generationPath = "/v1/d/generations/id/"
	exchange(source, a, "PUT", "", "/captures/op/objects/object", "body", "ack", 200)
	exchange(source, b, "PUT", "", "/captures/op/partition", "meta", "proof", 200)
	exchange(b, a, "GET", "", stage, "", "body", 200)
	exchange(a, b, "GET", "", stage, "", "other", 200)
	exchange(c, a, "GET", "pull", generationPath+"catalog", "", "catalog", 200)
	exchange(c, a, "GET", "pull", generationPath+"objects/object", "", "body", 200)
	// These responses appear in the raw network counters only.
	exchange(source, a, "GET", "", stage, "", "readback", 200)
	exchange(b, a, "GET", "push", generationPath+"objects/object", "", "audit", 200)
	exchange(c, a, "GET", "pull", "/v1/d/inventory", "", "poll", 200)
	exchange(a, b, "GET", "", stage, "", "failed", 404)
	r := asymmetricResult{Generation: "generation", InitialBytes: 4, Traffic: m.snapshot()}
	m.begin()
	if len(m.snapshot().transfers) != 0 || r.Traffic.Responses[ids[0]+">"+ids[1]] != 9 {
		t.Fatal("transfer counters leaked across captures or replaced raw responses")
	}
	line, err := r.targetBodiesLine("split-single", "patched", peer.Identity(source), ids)
	must(t, err)
	if !strings.Contains(line, " aBytes=9 bBytes=8 cBytes=11 aInitialBytes=4 bInitialBytes=0 ") {
		t.Fatal("readback was counted as delivery or a transfer was lost", line)
	}
}

func TestAsymmetricBodyRateReservations(t *testing.T) {
	now := time.Now()
	fast, slow := &asymmetricRate{bytes: 100}, &asymmetricRate{bytes: 50}
	if got := fast.reserve(now, 100).Sub(now); got != time.Second {
		t.Fatal(got)
	}
	if got := fast.reserve(now, 100).Sub(now); got != 2*time.Second {
		t.Fatal("concurrent reservations did not share the cap", got)
	}
	if got := slow.reserve(now, 100).Sub(now); got != 2*time.Second {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := asymmetricWait(ctx, 10, &asymmetricRate{bytes: 1}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSplitIngressColdSameOwnerUsesTwoInitialRecipients(t *testing.T) {
	x := newAsymmetricFixture(t, nil, make([]byte, 32<<10), true)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	var mu sync.Mutex
	nodes := map[string]bool{}
	both := make(chan struct{})
	x.beforeSourcePut = func(node string, w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		nodes[node] = true
		if len(nodes) == 2 {
			select {
			case <-both:
			default:
				close(both)
			}
		}
		mu.Unlock()
		timer := time.NewTimer(8 * time.Second)
		defer timer.Stop()
		select {
		case <-both:
			return false
		case <-timer.C:
			http.Error(w, "same-owner initial writes did not use idle peer", http.StatusServiceUnavailable)
			return true
		case <-r.Context().Done():
			return true
		}
	}
	a := x.f.a
	must(t, a.Next(ctx))
	s, err := a.load()
	must(t, err)
	i, err := a.stateIntent(s)
	must(t, err)
	primary, err := ingress.NewClient(a.b.Endpoint, a.intentAuthority(s), s.Intent, a.b.Local.Owner, a.cert, a.roots, sourceFixtureLimits)
	must(t, err)
	group, err := a.openParallelSink(i, path.Join("operations", i.Operation), a.companion.Ingress, a.b.Companion.Endpoint, a.companionAuthority, primary, sourceFixtureLimits, true, false, nil)
	must(t, err)
	defer group.Close()
	must(t, group.Begin(ctx))
	type item struct {
		body []byte
		ref  filekit.Object
	}
	objects := make([]item, 2)
	for n := range objects {
		body := make([]byte, 2<<20)
		_, err = rand.Read(body)
		must(t, err)
		for attempt := 0; ; attempt++ {
			if attempt == 256 {
				t.Fatal("could not choose two distinct same-owner ciphertext objects")
			}
			body[0] = byte(attempt)
			ref := filekit.Object{ID: storage.Hash(body), Bytes: len(body)}
			if group.splitOwner(ref) == 0 {
				objects[n] = item{body, ref}
				break
			}
		}
	}
	done := make(chan error, 2)
	for _, object := range objects {
		go func() {
			created, err := group.Write(ctx, object.ref, object.body)
			if err == nil && !created {
				err = errors.New("new object was not created")
			}
			done <- err
		}()
	}
	var failures []error
	for range objects {
		if err := <-done; err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) != 0 {
		t.Fatal("cold same-owner writes failed actual two-node rendezvous", failures)
	}
	mu.Lock()
	count := len(nodes)
	mu.Unlock()
	if count != 2 {
		t.Fatal("initial source requests used only one node", count)
	}
	required, err := x.traffic.checkRelays(x.ids[0], x.ids[1], true)
	must(t, err)
	if required != 1 {
		t.Fatal("expected one cross-holder delivery for two same-owner objects", required)
	}
	traffic := x.traffic.snapshot()
	counts := map[string]int{}
	for _, event := range traffic.Puts {
		if event.Status < 200 || event.Status >= 300 {
			t.Fatal("PUT not durably accepted", event)
		}
		counts[event.Object]++
	}
	for _, object := range objects {
		if counts[object.ref.ID] != 1 {
			t.Fatal("source sent the same object more than once", counts)
		}
		body, err := group.Client.Read(ctx, object.ref)
		must(t, err)
		if !bytes.Equal(body, object.body) {
			t.Fatal("assigned owner did not receive exact peer ciphertext")
		}
	}
	t.Log("two cold same-owner objects used distinct actual source PUT recipients, one body per object, and exact assigned-owner peer delivery")
}
