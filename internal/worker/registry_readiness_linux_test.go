package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestReceiverReadinessUsesRegistryStateReservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 25000
	source, holder := f.nodes[0], f.nodes[1]
	endpoint := f.endpoint(t, nil)
	a := ingress.Authority{
		Format: ingress.AuthorityFormat, Tenant: storage.Hash([]byte("accepted-view tenant")),
		Profile: storage.Hash([]byte("accepted-view profile")), Source: source.node, Ingress: holder.node,
		Revision: 1, NotBefore: f.cfg.NotBefore, ExpiresUnix: f.cfg.ExpiresUnix,
		Trust: f.domain.Trust, MaxBytes: 32 << 20, MaxObjects: 64,
	}
	grant, err := ingress.SignAuthority(a, f.owner)
	must(t, err)
	f.cfg.Ingress = []json.RawMessage{grant}
	f.config(t, 1, nil)
	first, err := holder.cache.CurrentNow(ctx)
	must(t, err)

	// Start the v1 view directly, without the Run loop that would
	// replace it as soon as the accepted policy changes.
	active, err := holder.start(ctx, first)
	must(t, err)
	defer func() { must(t, holder.stop(active)) }()
	intent := ingress.Intent{
		Format: ingress.IntentFormat, Operation: storage.Hash([]byte("new capture under old placement")),
		Authority: storage.Hash(grant), Tenant: a.Tenant, Profile: a.Profile, Source: a.Source, Ingress: a.Ingress,
		Domain: a.Trust.Domain, Repository: a.Trust.Repository, Epoch: a.Trust.Epoch, Sequence: 1, Policy: 1,
		SnapshotUnix: time.Now().Unix(), NotBefore: a.NotBefore, ExpiresUnix: a.ExpiresUnix,
		MaxBytes: a.MaxBytes, MaxObjects: a.MaxObjects,
	}
	signedIntent, err := ingress.SignIntent(intent, grant, holder.owner, f.writer, time.Now())
	must(t, err)
	client, _, err := peer.AuthenticatedHTTP(endpoint.URL, source.cert, f.ca.pool, source.node, holder.node,
		peer.Limits{Concurrency: 1, Attempts: 1, Timeout: 25 * time.Second})
	must(t, err)
	defer client.CloseIdleConnections()
	path := endpoint.URL + "/v1/tenants/" + a.Tenant + "/domains/" + a.Trust.Domain + "/captures/" + intent.Operation
	request := func(resource string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, path+"/"+resource, bytes.NewReader(signedIntent))
		must(t, err)
		req.Header.Set("Outpost-Authority", intent.Authority)
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		must(t, err)
		if res.StatusCode == http.StatusServiceUnavailable && res.Header.Get("Retry-After") != "1" {
			t.Fatal("busy receiver omitted retry advice")
		}
		return res.StatusCode, body
	}
	dir := filepath.Join(DomainDirectory(holder.dir, a.Trust), "ingress")
	actual := filepath.Join(dir, "state", "registry.json")
	read := func() []byte {
		t.Helper()
		data, err := os.ReadFile(actual)
		must(t, err)
		return data
	}
	initial := read()
	reserve := func(path string, fn func()) {
		t.Helper()
		finish, err := holder.budget.Reserve(ctx, filepath.ToSlash(holder.relative(path)), len(initial)+1024)
		must(t, err)
		defer func() { must(t, finish(false)) }()
		fn()
	}
	expectReady := func() {
		t.Helper()
		code, data := request("readiness")
		var result struct {
			Operation string
			Sequence  uint64
		}
		if code != http.StatusOK || json.Unmarshal(data, &result) != nil || result.Operation != intent.Operation || result.Sequence != intent.Sequence {
			t.Fatalf("receiver should allow checking this new slot, HTTP %d", code)
		}
	}
	expectReady()
	// A similarly named file one level above the state directory must
	// neither bypass a real reservation nor spuriously block admission.
	reserve(filepath.Join(dir, "registry.json"), expectReady)
	reserve(actual, func() {
		for _, action := range []string{"readiness", "intent"} {
			code, body := request(action)
			if code != http.StatusServiceUnavailable || !bytes.Equal(body, []byte(http.StatusText(code)+"\n")) {
				t.Fatalf("pending registry reservation did not give a temporary failure for %s, HTTP %d", action, code)
			}
			if !bytes.Equal(read(), initial) {
				t.Fatal("busy admission changed the registry")
			}
		}
	})
	expectReady()
	if !bytes.Equal(read(), initial) {
		t.Fatal("successful preview took the slot")
	}
	code, _ := request("intent")
	if code != http.StatusOK || bytes.Equal(read(), initial) {
		t.Fatalf("release did not allow a new intent, HTTP %d", code)
	}
	committed := read()
	code, _ = request("intent")
	if code != http.StatusOK || !bytes.Equal(committed, read()) {
		t.Fatal("exact retry did not retain the original registry entry")
	}
}
