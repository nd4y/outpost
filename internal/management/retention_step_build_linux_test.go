package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

type stepBuildFixture struct {
	input                RetentionStepInput
	signed, originalHold []byte
	trust                generation.Trust
	owner, maintenance   ed25519.PrivateKey
	now                  time.Time
}

func newStepBuildFixture(t *testing.T, action string) *stepBuildFixture {
	t.Helper()
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		return k
	}
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	f := &stepBuildFixture{owner: key(), maintenance: key(), now: time.Unix(1800000000, 0)}
	now := f.now.Unix()
	target, holder := key(), key()
	f.trust = generation.Trust{Domain: id("domain"), Repository: id("repo"), Epoch: 5, Writer: pub(key()), Maintenance: pub(f.maintenance)}
	p := generation.Permit{
		Format: generation.PermitWindowFormat, Domain: f.trust.Domain, Repository: f.trust.Repository, Epoch: f.trust.Epoch,
		Revision: 7, Operation: id("retire"), Retire: []string{id("generation")},
		Window: &generation.PermitWindow{Node: command.Identity(pub(target)), StartUnix: now + 30, ExpiresUnix: now + 120},
	}
	f.input = RetentionStepInput{
		Format: RetentionStepInputFormat, Action: action, Node: command.Identity(pub(holder)), OperationID: id(action),
		ExpiresUnix: now + 180, ExpectedConfigurationRevision: 12,
		Plan: RetentionPlan{
			Format: "outpost-retention-plan-1", Tenant: id("tenant"), Actor: id("owner"), RegisteredUnix: now - 120, RegistrationRevision: 19,
			Request: RetentionDraftRequest{Format: RetentionPlanRequestFormat, Preview: p, HoldCommands: []string{id("HOLD")}},
		},
	}
	hold := generation.RetentionProtection{
		Format: generation.RetentionProtectionFormat, Domain: p.Domain, Repository: p.Repository, Epoch: p.Epoch,
		Node: f.input.Node, Action: "HOLD", Operation: id("pin"), Generation: p.Retire[0],
		Retirement: &generation.RetirementBinding{Operation: p.Operation, Node: p.Window.Node}, NotBefore: now - 100, ExpiresUnix: now + 240,
	}
	closeGrant := generation.RetentionProtection{
		Format: generation.RetentionProtectionFormat, Domain: p.Domain, Repository: p.Repository, Epoch: p.Epoch,
		Node: p.Window.Node, Action: "CLOSE", Operation: p.Operation, NotBefore: now - 10, ExpiresUnix: now + 240,
	}
	sign := func(g generation.RetentionProtection) []byte {
		raw, err := generation.SignRetentionProtection(g, f.maintenance)
		must(t, err)
		return raw
	}
	proof := func(g generation.RetentionProtection, k ed25519.PrivateKey, state string, observed int64) generation.RetentionProtectionReceipt {
		r := generation.RetentionProtectionReceipt{
			Format: generation.RetentionProtectionReceiptFormat, Node: g.Node, NodeKey: pub(k),
			Domain: g.Domain, Repository: g.Repository, Epoch: g.Epoch, Operation: g.Operation,
			Generation: g.Generation, State: state, GrantDigest: storage.Hash(sign(g)), Retirement: g.Retirement,
			Revision: 8, ObservedUnix: observed,
		}
		if state == "HELD" {
			r.HoldDigest = r.GrantDigest
		}
		raw, err := json.Marshal(r)
		must(t, err)
		r.Signature = ed25519.Sign(k, append([]byte(r.Format+"\x00"), raw...))
		return r
	}
	var err error
	switch action {
	case "HOLD":
		f.signed = sign(hold)
	case "CLOSE":
		f.input.Node, f.signed = p.Window.Node, sign(closeGrant)
	case "RELEASE":
		hold.ExpiresUnix = now - 20
		f.originalHold = sign(hold)
		closure := proof(closeGrant, target, "CLOSED", now-5)
		raw, err := json.Marshal(closure)
		must(t, err)
		f.input.HoldDigest, f.input.ClosureDigest = storage.Hash(f.originalHold), storage.Hash(raw)
		release := hold
		release.Action, release.ExpiresUnix = "RELEASE", now+240
		release.Closure, release.HoldDigest = &closure, f.input.HoldDigest
		f.signed = sign(release)
	case "RETIRE":
		f.input.Node, f.input.OperationID = p.Window.Node, p.Operation
		p.Format = generation.RetentionPermitFormat
		p.Coverage = &generation.RetentionCoverage{MinimumCopies: 1, Witnesses: []generation.RetentionProtectionReceipt{proof(hold, holder, "HELD", now-30)}}
		f.signed, err = generation.SignPermit(p, f.maintenance)
		must(t, err)
	default:
		t.Fatal("unknown fixture action")
	}
	f.input.Authority, err = command.SignAuthority(command.Authority{
		Format: command.AuthorityFormat, Service: pub(key()), Node: f.input.Node, Tenant: f.input.Plan.Tenant,
		Domain: p.Domain, Repository: p.Repository, WriterEpoch: p.Epoch, AuthorityEpoch: 2,
		Kinds: []string{"maintenance", "retention"}, NotBefore: now - 300, ExpiresUnix: now + 172800,
	}, f.owner)
	must(t, err)
	return f
}

func (f *stepBuildFixture) build() (RetentionStepRequest, error) {
	return BuildRetentionStep(f.input, f.signed, f.originalHold, f.trust, f.owner.Public().(ed25519.PublicKey), f.now)
}

func (f *stepBuildFixture) changeGrant(t *testing.T, change func(*generation.RetentionProtection)) {
	t.Helper()
	g, err := generation.VerifyRetentionProtection(f.signed, f.trust, f.input.Node)
	must(t, err)
	change(&g)
	f.signed, err = generation.SignRetentionProtection(g, f.maintenance)
	must(t, err)
}

func (f *stepBuildFixture) reject(t *testing.T) {
	t.Helper()
	got, err := f.build()
	if err == nil || !reflect.DeepEqual(got, RetentionStepRequest{}) {
		t.Fatal("invalid selection returned a request or no error")
	}
}

func TestBuildRetentionStepExactRequests(t *testing.T) {
	for _, action := range []string{"HOLD", "CLOSE", "RELEASE", "RETIRE"} {
		t.Run(action, func(t *testing.T) {
			f := newStepBuildFixture(t, action)
			got, err := f.build()
			must(t, err)
			in := f.input
			want := command.Request{
				Operation: in.OperationID, Reason: "OWNER_MAINTENANCE", Tenant: in.Plan.Tenant, Domain: f.trust.Domain,
				ExpectedRevision: 12, Authority: bytes.Clone(in.Authority), ExpiresUnix: in.ExpiresUnix,
			}
			if action == "RETIRE" {
				want.Kind, want.MaintenancePermit = "maintenance", bytes.Clone(f.signed)
			} else {
				want.Kind, want.RetentionGrant = "retention", bytes.Clone(f.signed)
			}
			clear(f.signed)
			clear(in.Authority)
			if !reflect.DeepEqual(got, RetentionStepRequest{Format: RetentionStepRequestFormat, Node: in.Node, Command: want}) {
				t.Fatal("packaging changed the command or retained an alias")
			}
			_, err = retentionStepBinding(retentionPlanRecord{Plan: in.Plan, Trust: f.trust}, got)
			must(t, err)
		})
	}
}

func TestBuildRetentionStepScopeAndSignatures(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		change       func(*stepBuildFixture)
	}{
		{"input format", "HOLD", func(f *stepBuildFixture) { f.input.Format = "" }},
		{"wrong action", "HOLD", func(f *stepBuildFixture) { f.input.Action = "CLOSE" }},
		{"wrong signer", "HOLD", func(f *stepBuildFixture) { f.trust.Maintenance = f.owner.Public().(ed25519.PublicKey) }},
		{"wrong permit signer", "RETIRE", func(f *stepBuildFixture) { f.trust.Maintenance = f.owner.Public().(ed25519.PublicKey) }},
		{"wrong owner", "RETIRE", func(f *stepBuildFixture) { f.owner = f.maintenance }},
		{"grant trailing data", "HOLD", func(f *stepBuildFixture) { f.signed = append(f.signed, '\n') }},
		{"authority trailing data", "CLOSE", func(f *stepBuildFixture) { f.input.Authority = append(f.input.Authority, '\n') }},
		{"missing configuration revision", "HOLD", func(f *stepBuildFixture) { f.input.ExpectedConfigurationRevision = 0 }},
		{"future registration", "CLOSE", func(f *stepBuildFixture) { f.input.Plan.RegisteredUnix = f.now.Unix() + 1 }},
		{"future witness", "RETIRE", func(f *stepBuildFixture) { f.now = f.now.Add(-31 * time.Second) }},
		{"future closure", "RELEASE", func(f *stepBuildFixture) { f.now = f.now.Add(-6 * time.Second) }},
		{"tenant", "RETIRE", func(f *stepBuildFixture) { f.input.Plan.Tenant = id("foreign") }},
		{"node", "HOLD", func(f *stepBuildFixture) { f.input.Node = id("foreign") }},
		{"domain", "HOLD", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Domain = id("foreign") }},
		{"repository", "CLOSE", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Repository = id("foreign") }},
		{"epoch", "HOLD", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Epoch++ }},
		{"window", "RETIRE", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Window.StartUnix++ }},
		{"nil window", "RETIRE", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Window = nil }},
		{"revision", "RETIRE", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Revision++ }},
		{"generation", "HOLD", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Retire[0] = id("foreign") }},
		{"wrong plan", "CLOSE", func(f *stepBuildFixture) { f.input.Plan.Request.Preview.Operation = id("foreign") }},
		{"foreign hold command", "HOLD", func(f *stepBuildFixture) { f.input.OperationID = id("foreign") }},
		{"reserved command", "CLOSE", func(f *stepBuildFixture) { f.input.OperationID = id("HOLD") }},
		{"retire operation", "RETIRE", func(f *stepBuildFixture) { f.input.OperationID = id("foreign") }},
		{"pin operation", "RELEASE", func(f *stepBuildFixture) { f.input.OperationID = id("pin") }},
		{"expired command", "CLOSE", func(f *stepBuildFixture) { f.input.ExpiresUnix = f.now.Unix() }},
		{"command too long", "CLOSE", func(f *stepBuildFixture) { f.input.ExpiresUnix = f.now.Unix() + 86401 }},
		{"window unreachable", "RETIRE", func(f *stepBuildFixture) { f.input.ExpiresUnix = f.input.Plan.Request.Preview.Window.StartUnix }},
		{"unexpected evidence", "HOLD", func(f *stepBuildFixture) { f.input.ClosureDigest = id("extra") }},
		{"unexpected original", "RETIRE", func(f *stepBuildFixture) { f.originalHold = f.signed }},
		{"missing original", "RELEASE", func(f *stepBuildFixture) { f.originalHold = nil }},
		{"wrong hold", "RELEASE", func(f *stepBuildFixture) { f.input.HoldDigest = id("other hold") }},
		{"wrong closure", "RELEASE", func(f *stepBuildFixture) { f.input.ClosureDigest = id("other close") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStepBuildFixture(t, tc.action)
			tc.change(f)
			f.reject(t)
		})
	}
}

func TestBuildRetentionStepSignedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*command.Authority)
	}{
		{"other repository", func(a *command.Authority) { a.Repository = id("other repository") }},
		{"other epoch", func(a *command.Authority) { a.WriterEpoch++ }},
		{"other kind", func(a *command.Authority) { a.Kinds = []string{"maintenance"} }},
		{"not active", func(a *command.Authority) { a.NotBefore += 301 }},
		{"expires before command", func(a *command.Authority) { a.ExpiresUnix = a.NotBefore + 301 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStepBuildFixture(t, "HOLD")
			a, err := command.VerifyAuthority(f.input.Authority, f.owner.Public().(ed25519.PublicKey))
			must(t, err)
			tc.change(&a)
			f.input.Authority, err = command.SignAuthority(a, f.owner)
			must(t, err)
			f.reject(t)
		})
	}
}

func TestBuildRetentionStepWindows(t *testing.T) {
	for _, action := range []string{"HOLD", "RETIRE", "CLOSE", "RELEASE"} {
		t.Run(action, func(t *testing.T) {
			f := newStepBuildFixture(t, action)
			f.now = time.Unix(f.input.Plan.Request.Preview.Window.ExpiresUnix, 0)
			if action == "HOLD" || action == "RETIRE" {
				f.reject(t)
				return
			}
			_, err := f.build()
			must(t, err)
		})
	}
	f := newStepBuildFixture(t, "HOLD")
	f.changeGrant(t, func(g *generation.RetentionProtection) { g.NotBefore = f.now.Unix() + 10 })
	_, err := f.build()
	must(t, err)
	f.changeGrant(t, func(g *generation.RetentionProtection) { g.NotBefore = f.input.Plan.Request.Preview.Window.ExpiresUnix })
	f.reject(t)
	f = newStepBuildFixture(t, "CLOSE")
	f.changeGrant(t, func(g *generation.RetentionProtection) { g.ExpiresUnix = f.now.Unix() })
	f.reject(t)
}

func TestBuildRetentionStepReleaseEvidence(t *testing.T) {
	f := newStepBuildFixture(t, "RELEASE")
	f.changeGrant(t, func(g *generation.RetentionProtection) { g.PendingHold = f.originalHold })
	_, err := f.build()
	must(t, err)
	// A second validly signed hold on the same node and generation cannot
	// replace the original, even if its digest is signed in a new release.
	f = newStepBuildFixture(t, "RELEASE")
	other, err := generation.VerifyRetentionProtection(f.originalHold, f.trust, f.input.Node)
	must(t, err)
	other.Operation = id("second pin")
	f.originalHold, err = generation.SignRetentionProtection(other, f.maintenance)
	must(t, err)
	f.input.HoldDigest = storage.Hash(f.originalHold)
	f.changeGrant(t, func(g *generation.RetentionProtection) { g.HoldDigest = f.input.HoldDigest })
	f.reject(t)
}
