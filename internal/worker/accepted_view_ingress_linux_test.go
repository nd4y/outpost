package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestIngressAdmissionRejectsStaleActiveView(t *testing.T) {
	for _, tc := range []struct {
		name   string
		future bool
	}{
		{"active-revocation", false},
		{"future-revocation", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			f := newFixture(t)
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
				peer.Limits{Concurrency: 1, Attempts: 1, Timeout: 5 * time.Second})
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
				return res.StatusCode, body
			}

			// Readiness evaluates the exact new intent without occupying its slot.
			code, body := request("readiness")
			var ready struct {
				Operation string `json:"operation"`
				Sequence  uint64 `json:"sequence"`
			}
			if code != http.StatusOK || json.Unmarshal(body, &ready) != nil ||
				ready.Operation != intent.Operation || ready.Sequence != intent.Sequence {
				t.Fatalf("v1 did not admit the source's readiness check, HTTP %d", code)
			}
			registryPath := filepath.Join(DomainDirectory(holder.dir, a.Trust), "ingress", "state", "registry.json")
			registry, err := os.ReadFile(registryPath)
			must(t, err)

			second, err := Open(Options{
				Directory: holder.dir, Node: holder.node, Owner: holder.owner, Certificate: holder.cert, Roots: holder.roots,
			})
			must(t, err)
			defer func() { must(t, second.Close()) }()
			next := first
			next.Revision++
			next.Ingress = nil
			if tc.future {
				next.NotBefore = time.Now().Add(5 * time.Minute).Unix()
			}
			signedNext, err := control.Sign(next, f.owner)
			must(t, err)
			must(t, second.Accept(ctx, signedNext))
			accepted, err := holder.cache.Raw(ctx)
			must(t, err)
			if !bytes.Equal(accepted, signedNext) {
				t.Fatal("serving handle did not see the durable replacement")
			}
			if tc.future {
				if _, err := holder.cache.CurrentNow(ctx); !errors.Is(err, control.ErrInactive) {
					t.Fatal("future replacement unexpectedly active")
				}
			}
			holder.mu.Lock()
			stale := holder.active == active && active.cfg.Revision == 1 && active.ctx.Err() == nil
			holder.mu.Unlock()
			if !stale {
				t.Fatal("fixture did not retain the old serving view")
			}

			code, body = request("intent")
			if code != http.StatusForbidden && code != http.StatusServiceUnavailable {
				t.Fatalf("new capture crossed the durable revocation, HTTP %d", code)
			}
			if len(body) > 128 || bytes.Contains(body, []byte(intent.Operation)) ||
				bytes.Contains(body, []byte(intent.Authority)) || bytes.Contains(body, []byte(`"sequence"`)) {
				t.Fatal("denial disclosed capture data")
			}
			observed, err := os.ReadFile(registryPath)
			must(t, err)
			if !bytes.Equal(observed, registry) {
				t.Fatal("denied capture changed the ingress registry")
			}
		})
	}
}
