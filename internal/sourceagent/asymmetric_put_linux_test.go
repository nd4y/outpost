package sourceagent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Object PUTs include the roots returned by BuildCatalog. They must finish
// before source-catalog-durable. The subsequent PUT of the catalog itself
// belongs to publication and is never part of these intervals.
func (r *asymmetricResult) directPutTiming(started time.Time, tenant, domain string, ids [3]string) error {
	if started.IsZero() || !r.SealedUTC.After(started.UTC()) || r.SealedNS <= 0 || time.Duration(r.SealedNS).Seconds() != r.SealedSeconds ||
		!storage.ID(tenant) || !storage.ID(domain) || !storage.ID(r.Operation) || len(r.Traffic.Puts) == 0 {
		return errors.New("missing direct PUT capture boundary")
	}
	scope := "/v1/tenants/" + tenant + "/domains/" + domain + "/captures/" + r.Operation
	var lastEnd int64
	var lastUTC time.Time
	for i := range r.Traffic.Puts {
		put := &r.Traffic.Puts[i]
		if put.scope != scope || put.Operation != r.Operation || !storage.ID(put.Object) ||
			put.Node != ids[0] && put.Node != ids[1] || put.Status != http.StatusOK || put.Bytes <= 0 {
			return errors.New("direct PUT outside the accepted capture scope")
		}
		start, end := put.Start.Sub(started).Nanoseconds(), put.End.Sub(started).Nanoseconds()
		if start <= 0 || end <= start || end < lastEnd || end > r.SealedNS {
			return errors.New("direct PUT outside capture interval or out of completion order")
		}
		// UTC is a separate consistency check. Never derive the wall-clock
		// boundary by adding the monotonic duration to the start.
		beginUTC, endUTC := put.Start.UTC(), put.End.UTC()
		if beginUTC.Before(started.UTC()) || !endUTC.After(beginUTC) || endUTC.Before(lastUTC) || endUTC.After(r.SealedUTC) {
			return errors.New("direct PUT outside UTC capture interval or out of completion order")
		}
		put.StartNS, put.EndNS = start, end
		lastEnd, lastUTC = end, endUTC
	}
	return nil
}

func TestAsymmetricDirectPutTiming(t *testing.T) {
	origin := time.Now()
	tenant, domain := storage.Hash([]byte("tenant")), storage.Hash([]byte("domain"))
	operation := storage.Hash([]byte("operation"))
	scope := "/v1/tenants/" + tenant + "/domains/" + domain + "/captures/" + operation
	ids := [3]string{"a", "b", "c"}
	event := func(node string, start, end time.Duration) asymmetricEvent {
		return asymmetricEvent{Node: node, Operation: operation, scope: scope, Object: storage.Hash([]byte(node)),
			Start: origin.Add(start), End: origin.Add(end), Status: http.StatusOK, Bytes: 1}
	}
	measure := func(puts ...asymmetricEvent) error {
		r := asymmetricResult{Operation: operation, SealedNS: 10, SealedSeconds: (10 * time.Nanosecond).Seconds(), SealedUTC: origin.Add(10).UTC()}
		r.Traffic.Puts = puts
		return r.directPutTiming(origin, tenant, domain, ids)
	}
	// The longer request enters first but finishes last. Never sort these
	// events by start time or infer completion order from a node label.
	puts := []asymmetricEvent{event("a", 3, 5), event("b", 1, 10)}
	must(t, measure(puts...))
	if puts[0].StartNS != 3 || puts[0].EndNS != 5 || puts[1].StartNS != 1 || puts[1].EndNS != 10 {
		t.Fatal("incorrect capture offsets", puts)
	}
	must(t, measure(event("a", 1, 9), event("b", 2, 9)))
	for name, invalid := range map[string][]asymmetricEvent{
		"empty":        nil,
		"before":       {event("a", -1, 5)},
		"at origin":    {event("a", 0, 5)},
		"empty span":   {event("a", 1, 1)},
		"reversed":     {event("b", 3, 2)},
		"after seal":   {event("a", 1, 11)},
		"out of order": {event("a", 2, 8), event("b", 1, 7)},
		"follower":     {event("c", 1, 5)},
	} {
		if measure(invalid...) == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestAsymmetricDirectPutUTC(t *testing.T) {
	origin := time.Now()
	tenant, domain := storage.Hash([]byte("tenant")), storage.Hash([]byte("domain"))
	operation := storage.Hash([]byte("operation"))
	scope := "/v1/tenants/" + tenant + "/domains/" + domain + "/captures/" + operation
	ids := [3]string{"a", "b", "c"}
	end := origin.Add(9 * time.Second)
	r := asymmetricResult{Operation: operation, SealedNS: 10 * int64(time.Second), SealedSeconds: 10}
	r.Traffic.Puts = []asymmetricEvent{{
		Node: ids[0], Operation: operation, scope: scope, Object: storage.Hash([]byte("object")),
		Status: http.StatusOK, Bytes: 1, Start: origin.Add(time.Second), End: end,
	}}
	for _, invalid := range []time.Time{{}, origin.UTC(), end.Add(-time.Nanosecond).UTC()} {
		r.SealedUTC = invalid
		if r.directPutTiming(origin, tenant, domain, ids) == nil {
			t.Fatal("accepted a missing UTC seal or a PUT beyond the UTC seal")
		}
	}
	// The wall-clock span may differ from the monotonic span.
	r.SealedUTC = end.UTC()
	must(t, r.directPutTiming(origin, tenant, domain, ids))
	r.SealedUTC = end.Add(2 * time.Second).UTC()
	must(t, r.directPutTiming(origin, tenant, domain, ids))
}

func TestAsymmetricDirectPutScope(t *testing.T) {
	cert := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("source")}
	tenant, domain := storage.Hash([]byte("tenant")), storage.Hash([]byte("domain"))
	operation, other := storage.Hash([]byte("capture")), storage.Hash([]byte("other"))
	ids := [3]string{"a", "b", "c"}
	m := newAsymmetricTraffic(peer.Identity(cert), ids[0], ids[1], ids[2])
	scope := "/v1/tenants/" + tenant + "/domains/" + domain + "/captures/" + operation
	resource := scope + "/objects/" + storage.Hash([]byte("object"))
	handle := m.watch("a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		must(t, err)
		w.WriteHeader(http.StatusOK)
	}))
	exchange := func(route string) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, route, strings.NewReader("payload"))
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains: [][]*x509.Certificate{{cert}}}
		handle.ServeHTTP(httptest.NewRecorder(), r)
	}
	m.begin()
	origin := time.Now().Add(-time.Second)
	exchange(resource)
	sealedAt := m.seal()
	sealed := sealedAt.Sub(origin)
	exchange(scope + "/catalog")
	r := asymmetricResult{Operation: operation, SealedNS: sealed.Nanoseconds(), SealedSeconds: sealed.Seconds(), SealedUTC: sealedAt.UTC(), Traffic: m.snapshot()}
	must(t, r.directPutTiming(origin, tenant, domain, ids))
	if len(r.Traffic.Puts) != 1 || r.Traffic.Puts[0].Operation != operation || r.Traffic.Puts[0].Bytes != 7 {
		t.Fatal("expected exactly one direct object PUT")
	}
	raw, err := json.Marshal(r.Traffic.Puts[0])
	must(t, err)
	if strings.Contains(string(raw), scope) || !strings.Contains(string(raw), `"Operation":"`+operation+`"`) {
		t.Fatal("unexpected capture identity in PUT document")
	}
	r.SealedNS++
	if r.directPutTiming(origin, tenant, domain, ids) == nil {
		t.Fatal("inconsistent seal offsets accepted")
	}
	r.SealedNS--
	r.Traffic.Puts[0].Operation = other
	if r.directPutTiming(origin, tenant, domain, ids) == nil {
		t.Fatal("event from a different operation accepted")
	}
	for _, route := range []string{
		strings.Replace(resource, operation, other, 1),
		strings.Replace(resource, domain, other, 1),
		strings.Replace(resource, tenant, other, 1),
		resource + "?unexpected=1",
	} {
		m.begin()
		exchange(route)
		at := m.seal()
		elapsed := at.Sub(origin)
		r.Traffic, r.SealedNS, r.SealedSeconds, r.SealedUTC = m.snapshot(), elapsed.Nanoseconds(), elapsed.Seconds(), at.UTC()
		if len(r.Traffic.Puts) != 1 || r.directPutTiming(origin, tenant, domain, ids) == nil {
			t.Error("unrelated PUT was hidden or accepted")
		}
	}
}
