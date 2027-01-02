package sourceagent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

type asymmetricPull struct {
	job              control.Job
	started, request time.Time
	incomplete       bool
}

func (m *asymmetricTraffic) startFollower(job control.Job) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.follower = asymmetricPull{job: job, started: time.Now()}
}

// A PULL opens a lease before reading the catalog. Keep the entry time of
// the first successful catalog GET, even if a later request finishes first.
func (m *asymmetricTraffic) observeFollower(node, actor string, r *http.Request, entered time.Time, out *asymmetricResponse, written int64) {
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/catalog") ||
		r.Header.Get("Outpost-Mode") != "pull" || r.Header.Get("Outpost-Repair") != "" ||
		r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || out.status != http.StatusOK || written <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := &m.follower
	j := p.job
	if p.started.IsZero() || !entered.After(p.started) || j.Kind != "pull" || node != j.Peer || actor != j.Executor ||
		r.Header.Get("Outpost-Operation") != j.Operation || r.URL.RequestURI() != "/v1/"+j.Domain+"/generations/"+j.Generation+"/catalog" {
		return
	}
	// These bytes already count towards C's transfer. A later successful
	// retry cannot supply a valid start for a truncated first response.
	if out.failed || out.Header().Get("Content-Length") != strconv.FormatInt(written, 10) {
		p.incomplete = true
		return
	}
	if p.request.IsZero() || entered.Before(p.request) {
		p.request = entered
	}
}

func (m *asymmetricTraffic) followerTiming(capture time.Time, result *asymmetricResult) error {
	m.mu.Lock()
	p := m.follower
	m.mu.Unlock()
	start := p.started.Sub(capture)
	request := p.request.Sub(capture)
	if capture.IsZero() || p.incomplete || p.started.IsZero() || p.request.IsZero() || p.job.Generation != result.Generation ||
		!(result.CompleteSeconds > 0 && start.Seconds() >= result.CompleteSeconds) ||
		request <= start || request-start > time.Minute || request.Nanoseconds() > result.PublishedNS[2] {
		return errors.New("missing or out-of-window follower catalog request")
	}
	result.FollowerStartedNS, result.FollowerRequestNS = start.Nanoseconds(), request.Nanoseconds()
	return nil
}

func TestAsymmetricFollowerRequestTiming(t *testing.T) {
	c := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("follower")}
	b := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("other")}
	a := storage.Hash([]byte("bridge"))
	m := newAsymmetricTraffic(storage.Hash([]byte("source")), a, peer.Identity(b), peer.Identity(c))
	job := control.Job{Kind: "pull", Domain: storage.Hash([]byte("domain")), Peer: a, Executor: peer.Identity(c),
		Generation: storage.Hash([]byte("catalog")), Operation: storage.Hash([]byte("operation"))}
	catalog := "/v1/" + job.Domain + "/generations/" + job.Generation + "/catalog"
	exchange := func(node string, actor *x509.Certificate, mode, operation, route string, status int, body string) time.Time {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, route, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{actor}, VerifiedChains: [][]*x509.Certificate{{actor}}}
		r.Header.Set("Outpost-Mode", mode)
		r.Header.Set("Outpost-Operation", operation)
		var handling time.Time
		m.watch(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handling = time.Now()
			w.Header().Set("Content-Length", "7")
			w.WriteHeader(status)
			_, err := io.WriteString(w, body)
			must(t, err)
		})).ServeHTTP(httptest.NewRecorder(), r)
		return handling
	}
	exchange(a, c, "pull", job.Operation, catalog, 200, "catalog")
	m.startFollower(job)
	exchange(a, c, "pull", job.Operation, "/v1/"+job.Domain+"/inventory", 200, "catalog")
	exchange(a, c, "pull", job.Operation, catalog, 503, "catalog")
	exchange(a, c, "pull", storage.Hash([]byte("other operation")), catalog, 200, "catalog")
	exchange(a, c, "pull", job.Operation, strings.Replace(catalog, job.Generation, storage.Hash([]byte("old")), 1), 200, "catalog")
	exchange(a, c, "push", job.Operation, catalog, 200, "catalog")
	exchange(a, b, "pull", job.Operation, catalog, 200, "catalog")
	exchange(peer.Identity(b), c, "pull", job.Operation, catalog, 200, "catalog")
	start := m.follower.started
	origin := start.Add(-2 * time.Second)
	r := asymmetricResult{Generation: job.Generation, CompleteSeconds: 2, PublishedNS: [3]int64{0, 0, int64(62 * time.Second)}}
	if m.followerTiming(origin, &r) == nil {
		t.Fatal("unrelated or failed request credited to C")
	}
	handling := exchange(a, c, "pull", job.Operation, catalog, 200, "catalog")
	exchange(a, c, "pull", job.Operation, catalog, 200, "catalog")
	must(t, m.followerTiming(origin, &r))
	if r.FollowerStartedNS != int64(2*time.Second) || r.FollowerRequestNS > handling.Sub(origin).Nanoseconds() {
		t.Fatal("lost the original request entry time")
	}
	m.follower.request = start.Add(time.Minute)
	must(t, m.followerTiming(origin, &r))
	if r.FollowerRequestNS != r.PublishedNS[2] {
		t.Fatal("incorrect capture origin at the one-minute boundary")
	}
	r.PublishedNS[2]++
	m.follower.request = start.Add(time.Minute + time.Nanosecond)
	if m.followerTiming(origin, &r) == nil {
		t.Fatal("late request passed the reconnect bound")
	}
	m.follower.request = start
	if m.followerTiming(origin, &r) == nil {
		t.Fatal("request did not follow startup")
	}
	m.follower.request = start.Add(time.Second)
	r.PublishedNS[2] = int64(3*time.Second) - 1
	if m.followerTiming(origin, &r) == nil {
		t.Fatal("request after publication")
	}
	r.PublishedNS[2]++
	r.CompleteSeconds = 2.000000001
	if m.followerTiming(origin, &r) == nil {
		t.Fatal("follower started before source completion")
	}
	m.begin()
	if !m.follower.request.IsZero() {
		t.Fatal("previous capture contributed a follower request")
	}
	m.startFollower(job)
	exchange(a, c, "pull", job.Operation, catalog, 200, "short")
	exchange(a, c, "pull", job.Operation, catalog, 200, "catalog")
	r.CompleteSeconds, r.PublishedNS[2] = 2, int64(62*time.Second)
	if m.followerTiming(m.follower.started.Add(-2*time.Second), &r) == nil {
		t.Fatal("a retry hid a partial 200 catalog response")
	}
}
