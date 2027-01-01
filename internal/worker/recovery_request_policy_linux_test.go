package worker

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerRecoveryRequestRechecksPolicyAfterLeaseStarts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failLease bool
	}{{"next-request-and-cleanup", false}, {"retry-and-cleanup", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, req, _ := peerRecoveryFixture(t, false)
			holder, reader := f.nodes[0], f.nodes[1]
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			second, err := Open(Options{
				Directory: reader.dir, Node: reader.node, Owner: reader.owner,
				Certificate: reader.cert, Roots: reader.roots,
			})
			must(t, err)
			defer second.Close()

			server, err := holder.HTTPServer()
			must(t, err)
			var requests atomic.Int64
			var armed atomic.Bool
			arrived, resume := make(chan struct{}), make(chan struct{})
			endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
					peer.Identity(r.TLS.PeerCertificates[0]) != reader.node || r.Header.Get("Outpost-Operation") != req.Operation {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method == http.MethodPost && path.Base(r.URL.Path) == "lease" && armed.CompareAndSwap(true, false) {
					close(arrived)
					select {
					case <-resume:
					case <-r.Context().Done():
						return
					}
					if tc.failLease {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				}
				holder.ServeHTTP(w, r)
			}))
			endpoint.TLS = server.TLSConfig
			endpoint.StartTLS()
			defer func() {
				cancel()
				endpoint.Close()
			}()

			cfg.Nodes = slices.Clone(cfg.Nodes)
			for i := range cfg.Nodes {
				if cfg.Nodes[i].ID == holder.node {
					cfg.Nodes[i].Endpoint = endpoint.URL
				}
			}
			cfg.Revision++
			raw, err := control.Sign(cfg, f.owner)
			must(t, err)
			must(t, reader.Accept(ctx, raw))
			req.PolicySHA256 = storage.Hash(raw)

			use := func(live context.Context, trust generation.Trust, raw []byte, fetch func(context.Context, generation.Object) ([]byte, error)) error {
				if storage.Hash(raw) != req.Generation {
					return generation.ErrConflict
				}
				catalog, err := generation.VerifyCatalog(raw, trust)
				if err != nil {
					return err
				}
				ref := catalog.Kits[0].Root
				body, err := fetch(live, ref)
				if err == nil && (storage.Hash(body) != ref.ID || len(body) != ref.Bytes) {
					return generation.ErrConflict
				}
				return err
			}
			result, err := reader.ReadPeerRecovery(ctx, req, use)
			must(t, err)
			before := requests.Load()
			if result.CleanupPending || result.ObjectBytesReceived == 0 || before < 4 {
				t.Fatal("authorized recovery did not fetch and release over mTLS")
			}

			replacement := cfg
			replacement.Revision++
			replacement.Jobs = nil
			replacement.Domains = slices.Clone(cfg.Domains)
			replacement.Domains[0].Placement.Edges = nil
			withdrawal, err := control.Sign(replacement, f.owner)
			must(t, err)

			type outcome struct {
				read peer.RecoveryRead
				err  error
			}
			var used atomic.Bool
			done := make(chan outcome, 1)
			finished := make(chan struct{})
			armed.Store(true)
			go func() {
				defer close(finished)
				read, err := reader.ReadPeerRecovery(ctx, req, func(context.Context, generation.Trust, []byte, func(context.Context, generation.Object) ([]byte, error)) error {
					used.Store(true)
					return nil
				})
				done <- outcome{read, err}
			}()
			defer func() {
				cancel()
				<-finished
			}()
			select {
			case <-arrived:
			case out := <-done:
				t.Fatalf("recovery ended before its first lease reached the holder: %v", out.err)
			case <-ctx.Done():
				t.Fatal("lease never reached the holder")
			}

			must(t, second.Accept(ctx, withdrawal))
			installed, err := second.cache.Raw(ctx)
			must(t, err)
			if !bytes.Equal(installed, withdrawal) {
				t.Fatal("second handle did not install the signed route withdrawal")
			}
			close(resume)

			select {
			case out := <-done:
				if !errors.Is(out.err, ErrDenied) || used.Load() || !out.read.CleanupPending ||
					out.read.ObjectBytesReceived != 0 || requests.Load() != before+1 {
					t.Fatalf("revoked reader was not denied locally before subsequent data or cleanup requests: %v (requests in interrupted attempt: %d)", out.err, requests.Load()-before)
				}
			case <-ctx.Done():
				t.Fatal("revoked reader did not finish")
			}
		})
	}
}
