package management_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/worker"
)

func TestTenantWorkerBudgetsRemainIndependent(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		return pub, priv
	}
	publicKey := func() ed25519.PublicKey {
		pub, _ := key()
		return pub
	}
	id := func(s string) string { return storage.Hash([]byte(s)) }

	base := teststore.Root(t)
	now := time.Now()
	owner, signer := key()
	_, registrySigner := key()
	registryOptions := management.Options{
		Directory: filepath.Join(base, "registry"), Owner: owner, Signer: registrySigner, Initialize: true,
	}
	registry, err := management.Open(registryOptions)
	must(err)
	t.Cleanup(func() {
		if registry != nil {
			must(registry.Close())
		}
	})

	type tenant struct {
		enrollment management.Enrollment
		principal  management.Principal
		reader     management.Principal
		options    worker.Options
		config     control.Config
		signed     []byte
		limits     diskbudget.Limits
	}
	repository := id("shared-repository")
	makeTenant := func(label string, serial int64, limits diskbudget.Limits) tenant {
		t.Helper()
		pub, priv := key()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
		must(err)
		leaf, err := x509.ParseCertificate(der)
		must(err)
		roots := x509.NewCertPool()
		roots.AddCert(leaf)

		tenantID, domain, node := id(label+"-tenant"), id(label+"-domain"), peer.Identity(leaf)
		scope := []management.Scope{{Tenant: tenantID, Domain: domain}}
		return tenant{
			enrollment: management.Enrollment{
				Format: management.EnrollmentFormat, Tenant: tenantID, Node: node, PublicKey: pub,
				Class: "trusted", Revision: 1, NotBefore: now.Add(-time.Minute).Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
				Domains: []management.DomainAdmission{{Domain: domain, Repository: repository, Epoch: 1}},
			},
			principal: management.Principal{Actor: id(label + "-owner"), Roles: []string{"owner"}, Scopes: scope},
			reader:    management.Principal{Actor: node, Roles: []string{"node"}, Scopes: scope},
			options: worker.Options{
				Directory: filepath.Join(base, label), Node: node, Owner: owner, Roots: roots,
				Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf},
			},
			config: control.Config{
				Format: control.Format, Node: node, Revision: 1, NotBefore: now.Add(-time.Minute).Unix(), ExpiresUnix: now.Add(30 * time.Minute).Unix(),
				Limits: control.Limits{
					Parallel: 1, AttemptMillis: 1000, PollSeconds: 1,
					CapacityBytes: limits.Capacity, ReserveBytes: limits.Reserve, SpoolBytes: limits.Spool, TelemetryBytes: limits.Telemetry,
				},
				Nodes: []policy.Node{{ID: node, Class: "trusted", Endpoint: "https://" + label + ".invalid"}},
				Domains: []control.Domain{{
					Trust:     generation.Trust{Domain: domain, Repository: repository, Epoch: 1, Writer: publicKey(), Maintenance: publicKey()},
					Planner:   publicKey(),
					Placement: policy.Placement{Domain: domain, AllowedClasses: []string{"trusted"}, Holders: []string{node}},
				}},
			},
			limits: limits,
		}
	}
	tenants := []tenant{
		makeTenant("first", 1, diskbudget.Limits{Capacity: 32 << 20, Reserve: 2 << 20, Spool: 8 << 20, Telemetry: 1 << 20}),
		makeTenant("second", 2, diskbudget.Limits{Capacity: 48 << 20, Reserve: 3 << 20, Spool: 12 << 20, Telemetry: 2 << 20}),
	}
	for i := range tenants {
		x := &tenants[i]
		enrollment, err := management.SignEnrollment(x.enrollment, signer)
		must(err)
		_, err = registry.ApplyEnrollment(ctx, x.principal, id("enroll-"+x.enrollment.Node), "INITIAL_ENROLLMENT", enrollment, 0)
		must(err)

		x.signed, err = control.Sign(x.config, signer)
		must(err)
		input := management.SignedMutation{Operation: id("configure-" + x.enrollment.Node), Reason: "POLICY_CHANGE", Document: x.signed}
		preview, err := registry.PreviewConfiguration(ctx, x.principal, x.enrollment.Tenant, x.enrollment.Node, input)
		must(err)
		input.PreviewDigest = preview.CandidateDigest
		_, err = registry.ApplyConfiguration(ctx, x.principal, x.enrollment.Tenant, x.enrollment.Node, input)
		must(err)
	}

	first, second := tenants[0], tenants[1]
	// A principal in both scopes still cannot move an already enrolled identity.
	crossOwner := management.Principal{
		Actor: id("owner-of-both"), Roles: []string{"owner"},
		Scopes: []management.Scope{first.principal.Scopes[0], second.principal.Scopes[0]},
	}
	moved := first.enrollment
	moved.Tenant, moved.Domains, moved.Revision = second.enrollment.Tenant, second.enrollment.Domains, 2
	enrollment, err := management.SignEnrollment(moved, signer)
	must(err)
	if _, err := registry.ApplyEnrollment(ctx, crossOwner, id("move-node"), "POLICY_CHANGE", enrollment, 1); !errors.Is(err, management.ErrDenied) {
		t.Fatalf("re-enrolling the same node into a different tenant returned %v", err)
	}

	foreignNodes := first.config
	foreignNodes.Revision++
	foreignNodes.Nodes = []policy.Node{first.config.Nodes[0], second.config.Nodes[0]}
	raw, err := control.Sign(foreignNodes, signer)
	must(err)
	crossConfig := management.SignedMutation{
		Operation: id("cross-config"), Reason: "POLICY_CHANGE", Document: raw, Expected: 1, PreviewDigest: storage.Hash(raw),
	}
	if _, err := registry.PreviewConfiguration(ctx, first.principal, first.enrollment.Tenant, first.enrollment.Node, crossConfig); !errors.Is(err, management.ErrDenied) {
		t.Fatalf("preview with a foreign tenant's node returned %v", err)
	}
	if _, err := registry.ApplyConfiguration(ctx, first.principal, first.enrollment.Tenant, first.enrollment.Node, crossConfig); !errors.Is(err, management.ErrDenied) {
		t.Fatalf("apply with a foreign tenant's node returned %v", err)
	}

	readDelivered := func(x, foreign tenant) []byte {
		t.Helper()
		tenantID, node := x.enrollment.Tenant, x.enrollment.Node
		if _, err := registry.Configuration(ctx, x.principal, foreign.enrollment.Tenant, foreign.enrollment.Node); !errors.Is(err, management.ErrDenied) {
			t.Fatalf("cross-tenant configuration read returned %v", err)
		}
		if _, err := registry.Configuration(ctx, x.principal, tenantID, foreign.enrollment.Node); !errors.Is(err, management.ErrUnavailable) {
			t.Fatalf("foreign node under the caller's tenant returned %v", err)
		}
		if _, err := registry.Nodes(ctx, x.principal, foreign.enrollment.Tenant, 16, "", "foreign", time.Minute); !errors.Is(err, management.ErrDenied) {
			t.Fatalf("cross-tenant node list returned %v", err)
		}
		page, err := registry.Nodes(ctx, x.principal, tenantID, 16, "", "own", time.Minute)
		must(err)
		if len(page.Items) != 1 || page.Items[0].Node != node || page.Items[0].Tenant != tenantID || page.Items[0].EnrollmentRevision != 1 {
			t.Fatal("tenant node list changed or included a foreign node")
		}
		if domains := page.Items[0].Domains; len(domains) != 1 || domains[0] != x.config.Domains[0].Trust.Domain {
			t.Fatal("tenant node list has the wrong domain")
		}
		got, err := registry.Configuration(ctx, x.reader, tenantID, node)
		must(err)
		if got.Revision != 1 || !bytes.Equal(got.Document, x.signed) {
			t.Fatal("worker received changed signed configuration")
		}
		return got.Document
	}

	openWorkers := func(initialize bool) {
		t.Helper()
		for i, x := range tenants {
			delivered := readDelivered(x, tenants[1-i])
			options := x.options
			options.Initialize = initialize
			w, err := worker.Open(options)
			must(err)
			func() {
				defer func() { must(w.Close()) }()
				if initialize {
					must(w.Accept(ctx, delivered))
				}
			}()
			cache, err := control.OpenCache(filepath.Join(options.Directory, "control"), options.Node, owner, false)
			must(err)
			func() {
				defer func() { must(cache.Close()) }()
				cached, err := cache.Raw(ctx)
				must(err)
				if !bytes.Equal(cached, delivered) {
					t.Fatal("worker cache did not retain the delivered configuration")
				}
			}()
		}
	}

	payload := make([]byte, 600<<10)
	_, err = rand.Read(payload)
	must(err)
	checkPressure := func(t *testing.T, initialize bool) {
		t.Helper()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		openTelemetry := func(x tenant) (*diskbudget.Budget, *statefile.Store) {
			t.Helper()
			// The worker initialized this ledger. A reopen cannot seed the limits.
			budget, err := diskbudget.OpenAt(nil, ctx, x.options.Directory, x.limits, false)
			must(err)
			t.Cleanup(func() { must(budget.Close()) })
			state, err := budget.Status(ctx)
			must(err)
			if state.Limits != x.limits || len(state.Pending) != 0 {
				t.Fatalf("unexpected durable worker budget: limits=%+v pending=%d", state.Limits, len(state.Pending))
			}
			store, err := statefile.Open(filepath.Join(x.options.Directory, "telemetry"), 1<<20, initialize)
			must(err)
			t.Cleanup(func() { must(store.Close()) })
			must(store.SetAdmission(ctx, budget.Admission("telemetry")))
			return budget, store
		}

		a, firstStore := openTelemetry(first)
		b, secondStore := openTelemetry(second)
		// Both workers share the physical test volume. Their signed data
		// ceilings are 21 and 31 MiB after the reserved classes.
		dataPath := func(x tenant) string {
			trust := x.config.Domains[0].Trust
			return "domains/" + trust.Domain + "/" + trust.Repository + "/1/replica/objects/" + id("same-object")
		}
		const charge = 24 << 20
		if done, err := a.Reserve(ctx, dataPath(first), charge); done != nil || !errors.Is(err, diskbudget.ErrCapacity) {
			if done != nil {
				must(done(false))
			}
			t.Fatalf("first tenant borrowed data capacity: %v", err)
		}
		// An uncertain completion is charged in full, even after reopening.
		before, err := b.Status(ctx)
		must(err)
		finish, err := b.Reserve(ctx, dataPath(second), charge)
		if initialize {
			must(err)
			aStatus, errA := a.Status(ctx)
			bStatus, errB := b.Status(ctx)
			must(finish(false))
			must(errA)
			must(errB)
			if len(aStatus.Pending) != 0 || len(bStatus.Pending) != 1 {
				t.Fatal("pending data reservation crossed worker budgets")
			}
			for _, reservation := range bStatus.Pending {
				if reservation.Class != "data" || reservation.Path != dataPath(second) || reservation.Bytes != diskbudget.WriteCharge(charge) {
					t.Fatal("reservation did not charge the signed data scope")
				}
			}

		} else {
			if finish != nil {
				must(finish(false))
				t.Fatal("uncertain write was not charged after reopen")
			}
			if !errors.Is(err, diskbudget.ErrCapacity) || before.Used["data"] < diskbudget.WriteCharge(charge) {
				t.Fatal("reopen lost the conservative write charge")
			}
		}
		after, err := b.Status(ctx)
		must(err)
		want := before.Used["data"]
		if initialize {
			want += diskbudget.WriteCharge(charge)
		}
		if after.Used["data"] != want || len(after.Pending) != 0 {
			t.Fatal("unexpected charge after reservation completion or rejection")
		}
		if initialize {
			must(firstStore.Write("sample-one", payload))
		}
		if err := firstStore.Write("sample-two", payload); !errors.Is(err, diskbudget.ErrCapacity) {
			t.Fatalf("first tenant's excess write returned %v", err)
		}
		if _, err := firstStore.Read("sample-two"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected write was visible: %v", err)
		}
		if initialize {
			must(secondStore.Write("sample-one", payload))
			must(secondStore.Write("sample-two", payload))
		}
		checkSample := func(store *statefile.Store, name string) {
			t.Helper()
			got, err := store.Read(name)
			must(err)
			if !bytes.Equal(got, payload) {
				t.Fatal("admitted telemetry sample changed")
			}
		}
		checkSample(firstStore, "sample-one")
		checkSample(secondStore, "sample-one")
		checkSample(secondStore, "sample-two")
		firstState, err := a.Status(ctx)
		must(err)
		secondState, err := b.Status(ctx)
		must(err)
		if len(firstState.Pending) != 0 || len(secondState.Pending) != 0 || firstState.Used["telemetry"] == 0 || secondState.Used["telemetry"] <= firstState.Used["telemetry"] {
			t.Fatal("telemetry usage was not charged to independent worker budgets")
		}
	}

	openWorkers(true)
	t.Run("initial", func(t *testing.T) { checkPressure(t, true) })

	must(registry.Close())
	registry = nil
	registryOptions.Initialize = false
	registry, err = management.Open(registryOptions)
	must(err)
	openWorkers(false)
	t.Run("reopened", func(t *testing.T) { checkPressure(t, false) })
}
