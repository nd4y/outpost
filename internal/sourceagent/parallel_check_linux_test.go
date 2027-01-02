package sourceagent

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestParallelCheckWaitsForBothReceivers(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	shared, primaryOnly := []byte("both receivers"), []byte("primary receiver only")
	both := filekit.Object{ID: storage.Hash(shared), Bytes: len(shared)}
	one := filekit.Object{ID: storage.Hash(primaryOnly), Bytes: len(primaryOnly)}
	wrongSize := one
	wrongSize.Bytes++
	checks := []struct {
		ref  filekit.Object
		want error
	}{
		{both, nil},
		{one, os.ErrNotExist},
		{wrongSize, ingress.ErrConflict}, // Primary length conflict takes precedence over a missing copy.
	}

	// Neither mTLS endpoint may answer a HEAD until its peer has received
	// the same check. Leave the actual replies to the two ingress registries.
	arrived := make([][2]chan struct{}, len(checks))
	for i := range arrived {
		arrived[i] = [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	}
	var calls [2]atomic.Int32
	block := func(holder int, w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodHead {
			return false
		}
		i := int(calls[holder].Add(1)) - 1
		if i < len(checks) && strings.HasSuffix(r.URL.Path, "/objects/"+checks[i].ref.ID) &&
			r.Header.Get("Outpost-Bytes") == strconv.Itoa(checks[i].ref.Bytes) {
			close(arrived[i][holder])
			select {
			case <-arrived[i][1-holder]:
				return false
			case <-r.Context().Done():
				return true
			case <-time.After(5 * time.Second):
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool { return block(0, w, r) }
	f.registryMu.Unlock()

	leaf, err := x509.ParseCertificate(f.replicaCertificate.Certificate[0])
	must(t, err)
	grant := f.grant
	grant.Ingress = peer.Identity(leaf)
	authority, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	dir := filepath.Join(f.base, "second-replica")
	must(t, os.Mkdir(dir, 0700))
	replica, err := generation.Open(dir, grant.Trust, true)
	must(t, err)
	t.Cleanup(func() { must(t, replica.Close()) })
	registry, err := ingress.OpenRegistry(ctx, ingress.RegistryOptions{
		Directory: filepath.Join(f.base, "second-registry"), Authority: authority, Owner: f.b.Local.Owner,
		Replica: replica, Certificate: f.replicaCertificate, Roots: f.roots, Limits: sourceFixtureLimits, Initialize: true,
	})
	must(t, err)
	t.Cleanup(func() { must(t, registry.Close()) })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !block(1, w, r) {
			registry.ServeHTTP(w, r)
		}
	}))
	server.TLS, err = peer.AuthenticatedServerTLS(f.replicaCertificate, f.roots, grant.Ingress)
	must(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)

	a := f.a
	raw := f.intent(t, 1, "")
	intent, _, err := ingress.VerifyIntent(raw, f.authority, a.b.Local.Owner, time.Now())
	must(t, err)
	_, second, err := a.receiverIntent(intent, grant.Ingress, authority)
	must(t, err)
	primary, err := ingress.NewClient(f.server.URL, f.authority, raw, a.b.Local.Owner, a.cert, a.roots, sourceFixtureLimits)
	must(t, err)
	t.Cleanup(primary.Close)
	companion, err := ingress.NewClient(server.URL, authority, second, a.b.Local.Owner, a.cert, a.roots, sourceFixtureLimits)
	must(t, err)
	t.Cleanup(companion.Close)
	sink := &parallelSink{Client: primary, companion: companion}
	must(t, sink.Begin(ctx))
	for _, holder := range []*ingress.Client{primary, companion} {
		_, err = holder.Write(ctx, both, shared)
		must(t, err)
	}
	_, err = primary.Write(ctx, one, primaryOnly)
	must(t, err)

	for i, check := range checks {
		err := sink.Check(ctx, check.ref)
		if calls[0].Load() != int32(i+1) || calls[1].Load() != int32(i+1) {
			t.Fatalf("check %d did not issue exactly one HEAD to each receiver", i)
		}
		if !errors.Is(err, check.want) || (check.want == ingress.ErrConflict && errors.Is(err, os.ErrNotExist)) {
			t.Fatalf("check %d returned %v, want %v", i, err, check.want)
		}
	}
}
