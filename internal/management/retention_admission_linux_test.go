package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManagementRetentionStepAdmissionRejectsKnownConflicts(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.enroll(t)
	pub, survivorKey, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	survivor := f.e
	survivor.Node, survivor.PublicKey = identity(pub), pub
	document, e := SignEnrollment(survivor, f.owner)
	must(t, e)
	_, e = f.r.ApplyEnrollment(ctx, f.p, id("survivor"), "INITIAL_ENROLLMENT", document, 0)
	must(t, e)

	maint, key, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	cfg := configFixture(t, f)
	cfg.Domains[0].Trust.Maintenance = maint
	cfg.Domains[0].RetirementMinimumCopies = 1
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: survivor.Node, Class: "trusted"})
	cfg.Domains[0].Placement.Holders = []string{f.e.Node, survivor.Node}
	trust := cfg.Domains[0].Trust
	tenant, domain, plan := f.e.Tenant, trust.Domain, id("retirement")
	authorities := map[string][]byte{}
	for _, node := range []string{f.e.Node, survivor.Node} {
		c := cfg
		c.Node = node
		authority, e := command.SignAuthority(command.Authority{
			Format: command.AuthorityFormat, Service: f.options.Signer.Public().(ed25519.PublicKey),
			Node: node, Tenant: tenant, Domain: domain, Repository: trust.Repository, WriterEpoch: trust.Epoch,
			AuthorityEpoch: 1, Kinds: []string{"retention"}, NotBefore: c.NotBefore, ExpiresUnix: c.ExpiresUnix,
		}, f.owner)
		must(t, e)
		authorities[node] = authority
		c.Commands = []json.RawMessage{authority}
		input := configurationMutation(t, f, c, "retention-"+node, 0)
		preview, e := f.r.PreviewConfiguration(ctx, f.p, tenant, node, input)
		must(t, e)
		input.PreviewDigest = preview.CandidateDigest
		_, e = f.r.ApplyConfiguration(ctx, f.p, tenant, node, input)
		must(t, e)
	}
	now := time.Now().Unix()
	gens := []string{id("generation-a"), id("generation-b")}
	holds := []string{id("hold-a"), id("hold-b"), id("hold-c")}
	slices.Sort(gens)
	slices.Sort(holds)
	_, e = f.r.RegisterRetentionPlan(ctx, f.p, tenant, domain, RetentionDraftRequest{
		Format: RetentionPlanRequestFormat, HoldCommands: holds,
		Preview: generation.Permit{
			Format: generation.PermitWindowFormat, Domain: domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: 1, Operation: plan, Retire: gens,
			Window: &generation.PermitWindow{Node: f.e.Node, StartUnix: now, ExpiresUnix: now + 600},
		},
	})
	must(t, e)
	step := func(operation string, g generation.RetentionProtection) RetentionStepRequest {
		t.Helper()
		raw, e := generation.SignRetentionProtection(g, key)
		must(t, e)
		return RetentionStepRequest{Format: RetentionStepRequestFormat, Node: g.Node, Command: command.Request{
			Operation: operation, Reason: "OWNER_MAINTENANCE", Tenant: tenant, Domain: domain, Kind: "retention",
			ExpectedRevision: 1, Authority: authorities[g.Node], ExpiresUnix: now + 600, RetentionGrant: raw,
		}}
	}
	stage := func(in RetentionStepRequest) RetentionStepReceipt {
		t.Helper()
		receipt, e := f.r.StageRetentionStep(ctx, f.p, tenant, domain, plan, in)
		must(t, e)
		return receipt
	}
	reject := func(in RetentionStepRequest) {
		t.Helper()
		before, e := f.r.store.Read("registry.json")
		must(t, e)
		index, e := f.r.ListRetentionPlanSteps(ctx, f.p, tenant, domain, plan)
		must(t, e)
		if receipt, e := f.r.StageRetentionStep(ctx, f.p, tenant, domain, plan, in); !errors.Is(e, ErrConflict) || receipt != (RetentionStepReceipt{}) {
			t.Fatal("incompatible step was not refused", e)
		}
		after, e := f.r.store.Read("registry.json")
		must(t, e)
		current, e := f.r.ListRetentionPlanSteps(ctx, f.p, tenant, domain, plan)
		must(t, e)
		if !bytes.Equal(before, after) || !reflect.DeepEqual(index, current) {
			t.Fatal("a rejected step changed the registry or staging index")
		}
	}
	apply := func(in RetentionStepRequest, nodeKey ed25519.PrivateKey) generation.RetentionProtectionReceipt {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "replica")
		must(t, os.Mkdir(dir, 0700))
		replica, e := generation.OpenWorkerAt(nil, dir, trust, true, nodeKey)
		must(t, e)
		defer replica.Close()
		receipt, e := replica.ApplyRetentionProtection(ctx, in.Command.RetentionGrant, nil)
		must(t, e)
		return receipt
	}
	complete := func(in RetentionStepRequest, nodeKey ed25519.PrivateKey, result generation.RetentionProtectionReceipt) {
		t.Helper()
		_, e := f.r.AdmitCommand(ctx, f.p, tenant, in.Node, in.Command)
		must(t, e)
		s, e := f.r.retentionState(ctx)
		must(t, e)
		raw, env, e := f.r.readCommand(s.CommandOperations[in.Command.Operation])
		must(t, e)
		proof, e := json.Marshal(result)
		must(t, e)
		ack, e := command.SignAck(command.Ack{
			Format: command.AckFormat, Node: in.Node, Operation: in.Command.Operation,
			EnvelopeDigest: storage.Hash(raw), State: "COMPLETE", StartedUnix: env.AdmittedUnix,
			ObservedUnix: time.Now().Unix(), ResultDigest: storage.Hash(proof),
		}, raw, f.options.Owner, nodeKey, time.Now())
		must(t, e)
		node := Principal{Actor: in.Node, Roles: []string{"node"}, Scopes: []Scope{{tenant, domain}}}
		_, e = f.r.AcknowledgeCommand(ctx, node, tenant, in.Node, in.Command.Operation, ack)
		must(t, e)
	}

	closeGrant := generation.RetentionProtection{
		Format: generation.RetentionProtectionFormat, Node: f.e.Node, Domain: domain,
		Repository: trust.Repository, Epoch: trust.Epoch, Operation: plan, Action: "CLOSE",
		NotBefore: now - 60, ExpiresUnix: now + 600,
	}
	reject(step(holds[0], closeGrant))
	stage(step(id("early-close"), closeGrant))
	// The retiring holder can close locally before the service receives its ACK.
	closeReadback := step(id("read-close"), closeGrant)
	closed := apply(closeReadback, f.node)
	hold := closeGrant
	hold.Node, hold.Operation, hold.Generation, hold.Action = survivor.Node, id("pin-a"), gens[0], "HOLD"
	hold.Retirement = &generation.RetirementBinding{Node: f.e.Node, Operation: plan}
	a := step(holds[0], hold)
	release := hold
	release.Action, release.HoldDigest, release.Closure = "RELEASE", storage.Hash(a.Command.RetentionGrant), &closed
	reject(step(holds[1], release))
	stage(a)
	other := hold
	other.Operation = id("pin-b")
	b := step(holds[1], other)
	future := release
	future.Operation, future.HoldDigest = other.Operation, storage.Hash(b.Command.RetentionGrant)
	early := step(id("release-before-hold"), future)
	original := stage(early)
	stage(b)

	// Two pins on the same node and generation have distinct signed grants.
	bad := release
	bad.HoldDigest = future.HoldDigest
	reject(step(id("cross-pin"), bad))
	bad.HoldDigest = id("unknown")
	reject(step(id("wrong-hash"), bad))
	bad = release
	bad.Generation = gens[1]
	reject(step(id("wrong-generation"), bad))
	_, e = f.r.AdmitCommand(ctx, f.p, tenant, survivor.Node, a.Command)
	must(t, e)
	reject(step(id("wrong-delivered-generation"), bad))
	complete(closeReadback, f.node, closed)
	f.reopen(t)
	if stage(early) != original {
		t.Fatal("a newly fenced prerequisite broke original readback")
	}
	reject(step(id("untracked-after-close"), future))
	alternate := closeGrant
	alternate.NotBefore--
	otherClosure := apply(step(id("alternate-close"), alternate), f.node)
	bad = release
	bad.Closure = &otherClosure
	reject(step(id("wrong-close"), bad))

	// A tracked but never delivered HOLD can be fenced without a HELD report.
	release.PendingHold = a.Command.RetentionGrant
	valid := step(id("release-pending"), release)
	first := stage(valid)
	complete(valid, survivorKey, apply(valid, survivorKey))
	f.reopen(t)
	if stage(valid) != first {
		t.Fatal("executed step did not replay its original receipt")
	}
	stage(step(id("release-readback"), release))
	release.NotBefore--
	reject(step(id("changed-after-release"), release))

	// Older readers allowed a CLOSE to occupy a future HOLD command ID.
	// Reopen that history and return the original receipt without admitting
	// the same conflict as a new step.
	legacy := step(holds[2], closeGrant)
	var old RetentionStepReceipt
	must(t, f.r.store.WithLock(ctx, func() error {
		s, e := f.r.load()
		if e != nil {
			return e
		}
		old = RetentionStepReceipt{
			Format: "outpost-retention-step-1", Plan: plan, Operation: holds[2], Actor: f.p.Actor,
			RequestDigest: commandRequestDigest(f.p, legacy.Node, legacy.Command),
			StagedUnix:    time.Now().Unix(), StagingRevision: s.Revision + 1,
		}
		s.RetentionSteps[old.Operation] = retentionStepRecord{Receipt: old, Input: legacy}
		return f.r.save(s)
	}))
	f.reopen(t)
	if stage(legacy) != old {
		t.Fatal("original receipt from older registry was lost")
	}
	reject(step(holds[2], alternate))
}
