package management

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
)

func directMaintenanceFixture(t *testing.T, f *fixture) (command.Request, Principal, generation.Permit, ed25519.PrivateKey) {
	t.Helper()
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	t.Cleanup(func() { clear(signer) })
	cfg, req, node := commandFixtureWithMaintenanceKey(t, f, pub)
	trust := cfg.Domains[0].Trust
	req.Kind, req.Reason, req.Operation = "maintenance", "OWNER_MAINTENANCE", id("direct-maintenance")
	permit := generation.Permit{
		Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Revision: 2, Operation: req.Operation, Retire: []string{id("retire")},
		Window: &generation.PermitWindow{Node: cfg.Node, StartUnix: cfg.NotBefore, ExpiresUnix: time.Now().Unix() + 60},
	}
	req.MaintenancePermit, err = generation.SignPermit(permit, signer)
	must(t, err)
	return req, node, permit, signer
}

func TestManagementDirectMaintenanceAdmissionAndReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		req, node, permit, signer := directMaintenanceFixture(t, f)
		ctx := t.Context()
		reject := func(name string, raw []byte) {
			t.Helper()
			bad := req
			bad.MaintenancePermit = raw
			if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, bad); !errors.Is(err, ErrDenied) {
				t.Fatalf("%s permit: expected denial, got %v", name, err)
			}
			if _, err := f.r.Operation(ctx, f.p, f.e.Tenant, req.Operation); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s permit reserved the operation: %v", name, err)
			}
		}
		// Even a genuine owner signature cannot replace the maintenance key.
		wrongKey, err := generation.SignPermit(permit, f.owner)
		must(t, err)
		reject("wrong key", wrongKey)
		for _, tc := range []struct {
			name   string
			change func(*generation.Permit)
		}{
			{"domain", func(p *generation.Permit) { p.Domain = id("second-domain") }},
			{"repository", func(p *generation.Permit) { p.Repository = id("other-repository") }},
			{"epoch", func(p *generation.Permit) { p.Epoch++ }},
			{"operation", func(p *generation.Permit) { p.Operation = id("other-operation") }},
			{"node", func(p *generation.Permit) { p.Window.Node = id("other-node") }},
			{"expired", func(p *generation.Permit) { p.Window.ExpiresUnix = time.Now().Unix() }},
		} {
			other, window := permit, *permit.Window
			other.Window = &window
			tc.change(&other)
			raw, err := generation.SignPermit(other, signer)
			must(t, err)
			reject(tc.name, raw)
		}
		f.reopen(t)
		first, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
		must(t, err)
		if first.State != "ADMITTED" || first.Operation != req.Operation {
			t.Fatal("corrected permit did not reuse the free operation")
		}
		time.Sleep(time.Minute) // Virtual time. Only the permit has expired.
		f.reopen(t)
		again, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
		must(t, err)
		if again != first {
			t.Fatal("published command replay changed its receipt")
		}
		changed := req
		changed.MaintenancePermit = wrongKey
		if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, changed); !errors.Is(err, ErrConflict) {
			t.Fatal("changed replay did not preserve the operation conflict", err)
		}
		queue, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 8)
		must(t, err)
		if len(queue) != 1 {
			t.Fatal("expected one published envelope")
		}
		envelope, _, err := command.VerifyEnvelope(queue[0].Document, f.options.Owner)
		must(t, err)
		if envelope.Request.Digest() != req.Digest() {
			t.Fatal("published request differs from the accepted permit")
		}
	})
}

func TestManagementDirectMaintenanceWindowDuringPublication(t *testing.T) {
	t.Run("request-write", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixture(t)
			req, _, _, _ := directMaintenanceFixture(t, f)
			admit := f.r.blobs.Admit
			reached := false
			f.r.blobs.Admit = func(name string, size int) (func(bool) error, error) {
				if strings.HasPrefix(name, "command-request-") {
					reached = true
					time.Sleep(time.Minute) // Virtual time only.
				}
				return admit(name, size)
			}
			ctx := t.Context()
			_, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
			if !reached || req.ExpiresUnix <= time.Now().Unix() || !errors.Is(err, ErrDenied) {
				t.Fatal("admission ignored permit expiry while storing the request", err)
			}
			f.reopen(t)
			if _, err := f.r.Operation(ctx, f.p, f.e.Tenant, req.Operation); !errors.Is(err, ErrUnavailable) {
				t.Fatal("request write reserved an expired operation", err)
			}
		})
	})
	for _, point := range []string{"management-command-intent-durable", "management-command-envelope-durable"} {
		t.Run(point, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				req, node, _, _ := directMaintenanceFixture(t, f)
				reached := false
				f.r.Fault = func(p string) error {
					if p == point {
						reached = true
						time.Sleep(time.Minute) // Virtual time only.
					}
					return nil
				}
				ctx := t.Context()
				_, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
				if !reached || req.ExpiresUnix <= time.Now().Unix() || !errors.Is(err, ErrDenied) {
					t.Fatal("publication ignored the independent permit deadline", err)
				}
				f.reopen(t)
				intent, err := f.r.Operation(ctx, f.p, f.e.Tenant, req.Operation)
				must(t, err)
				if intent.State != "ADMITTED" {
					t.Fatal("lost the original intent")
				}
				if _, err = f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req); !errors.Is(err, ErrDenied) {
					t.Fatal("expired intent was published on retry", err)
				}
				queue, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 8)
				must(t, err)
				if len(queue) != 0 {
					t.Fatal("expired intent became a visible envelope")
				}
			})
		})
	}
}
