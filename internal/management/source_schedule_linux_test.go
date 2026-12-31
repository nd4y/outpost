package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

type sourceScheduleFixture struct {
	*fixture
	key         ed25519.PrivateKey
	source      Enrollment
	cfg         control.Config
	input       SourceScheduleControl
	read, fetch sourceScheduleAccess
}

func installSourceSchedule(t *testing.T, f *fixture, key ed25519.PrivateKey) *sourceScheduleFixture {
	t.Helper()
	var err error
	if key == nil {
		_, key, err = ed25519.GenerateKey(rand.Reader)
		must(t, err)
	}
	f.enroll(t)
	source := f.e
	source.PublicKey = key.Public().(ed25519.PublicKey)
	source.Node = identity(source.PublicKey)
	source.ExpiresUnix = time.Now().Unix() + 1200
	raw, err := SignEnrollment(source, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("enroll-source"), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)
	cfg := configFixture(t, f)
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: source.Node, Class: "trusted", Endpoint: "https://private-source.invalid"})
	d := &cfg.Domains[0]
	d.Placement.Transit = []string{source.Node}
	d.Placement.Edges = []policy.Edge{{From: source.Node, To: cfg.Node, Mode: "push"}}
	grant := ingress.Authority{Format: ingress.AuthorityFormat, Tenant: source.Tenant, Profile: id("profile"), Source: source.Node,
		Ingress: cfg.Node, Revision: cfg.Revision, NotBefore: cfg.NotBefore, ExpiresUnix: cfg.ExpiresUnix, Trust: d.Trust,
		MaxObjects: 128, MaxBytes: 64 << 20}
	raw, err = ingress.SignAuthority(grant, f.owner)
	must(t, err)
	cfg.Ingress = []json.RawMessage{raw}
	mutation := configurationMutation(t, f, cfg, "source-policy", 0)
	mutation.PreviewDigest = storage.Hash(mutation.Document)
	_, err = f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, mutation)
	must(t, err)
	read := sourceScheduleAccess{tenant: f.e.Tenant, node: f.e.Node, domain: d.Trust.Domain, principal: f.p,
		permitsSource: func(actor string) bool { return actor == source.Node }}
	fetch := read
	fetch.fromSource = true
	fetch.principal = Principal{Actor: source.Node, Roles: []string{"node"}, Scopes: f.p.Scopes}
	// A source operation can safely share a wire ID with an enrollment.
	input := SourceScheduleControl{Format: "outpost-source-schedule-control-1", OperationID: id("enroll"), Source: source.Node,
		Profile: grant.Profile, ConfigurationDigest: mutation.PreviewDigest, Enabled: true, IntervalMinutes: 15}
	return &sourceScheduleFixture{f, key, source, cfg, input, read, fetch}
}

func (f *sourceScheduleFixture) sign(t *testing.T, v SourceScheduleStatus, local uint64, at int64) []byte {
	t.Helper()
	raw, err := sourceorder.SignReceipt(sourceorder.Receipt{Tenant: v.Tenant, Node: v.Node, Domain: v.Domain, Source: v.Source,
		Profile: v.Profile, OperationID: v.OperationID, Revision: v.Revision, OrderDigest: v.OrderDigest, LocalRevision: local, AppliedUnix: at}, f.key)
	must(t, err)
	return raw
}

func TestSourceScheduleDurableReplayAuditAndSnapshot(t *testing.T) {
	f := installSourceSchedule(t, newJournalFixture(t, true), nil)
	ctx := t.Context()
	legacy, err := f.r.store.Read("registry.json")
	must(t, err)
	if bytes.Contains(legacy, []byte("sourceAssignments")) {
		t.Fatal("empty history changed the old registry")
	}
	before, raw, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
	must(t, err)
	if before.Phase != "NONE" || before.Revision != 0 || len(raw) != 0 || before.ExpiresUnix != f.source.ExpiresUnix {
		t.Fatal("unexpected initial schedule")
	}
	pending, order, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
	must(t, err)
	if pending.Phase != "PENDING" || pending.Revision != 1 || pending.OrderDigest != storage.Hash(order) || pending.ExpiresUnix != before.ExpiresUnix {
		t.Fatal("missing order")
	}
	verified, err := sourceorder.VerifyOrder(order, identity(f.options.Signer.Public().(ed25519.PublicKey)))
	must(t, err)
	if verified.Source != f.source.Node || verified.Actor != f.p.Actor || verified.ConfigurationDigest != f.input.ConfigurationDigest {
		t.Fatal("order not bound to approved scope")
	}
	f.reopen(t)
	_, again, err := f.r.sourceSchedule(ctx, f.fetch, nil, nil)
	must(t, err)
	if !bytes.Equal(again, order) {
		t.Fatal("restart changed delivery")
	}
	ack := f.sign(t, pending, 7, pending.IssuedUnix)
	applied, _, err := f.r.sourceSchedule(ctx, f.fetch, nil, ack)
	must(t, err)
	if applied.Phase != "APPLIED" || applied.AppliedUnix != pending.IssuedUnix || applied.LocalRevision != 7 {
		t.Fatal("wrong installation state")
	}
	f.reopen(t)
	f.r.store.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
	for _, op := range []struct {
		access sourceScheduleAccess
		input  *SourceScheduleControl
		ack    []byte
	}{
		{f.read, &f.input, nil}, {f.fetch, nil, ack}, {f.read, nil, nil},
	} {
		got, doc, err := f.r.sourceSchedule(ctx, op.access, op.input, op.ack)
		must(t, err)
		if got != applied || !bytes.Equal(doc, order) {
			t.Fatal("replay changed evidence")
		}
	}
	next := f.input
	next.ExpectedRevision = 1
	next.OperationID = id("new")
	if _, _, err = f.r.sourceSchedule(ctx, f.read, &next, nil); !errors.Is(err, statefile.ErrCapacity) {
		t.Fatal("assignment bypassed registry quota", err)
	}
	f.r.store.Admit = nil
	audit, _, err := f.r.Audit(ctx, f.p, f.e.Tenant, 0, 50)
	must(t, err)
	if len(audit) != 5 || audit[3].Action != "SOURCE_SCHEDULE" || audit[3].Operation == f.input.OperationID ||
		audit[3].ResultDigest != pending.OrderDigest || audit[4].Action != "SOURCE_SCHEDULE_RECEIPT" ||
		audit[4].Actor != f.source.Node || audit[4].ResultDigest != storage.Hash(ack) {
		t.Fatal("missing scoped audit")
	}
	limited := f.p
	limited.Scopes = f.p.Scopes[1:]
	rows, _, err := f.r.Audit(ctx, limited, f.e.Tenant, 0, 50)
	must(t, err)
	if len(rows) != 0 {
		t.Fatal("cross-domain audit")
	}
	data, trust, _ := snapshotBytes(t, f.fixture)
	inspection, err := InspectSnapshot(ctx, bytes.NewReader(data), trust, 8<<20)
	must(t, err)
	if len(inspection.Audit) != len(audit) || len(inspection.Receipts) != 5 || inspection.Audit[4] != audit[4] {
		t.Fatal("snapshot omitted schedule history")
	}
}

func TestSourceScheduleConflictingRevisionAndDelayedReceipt(t *testing.T) {
	f := installSourceSchedule(t, newFixture(t), nil)
	ctx := t.Context()
	first, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
	must(t, err)
	for _, edit := range []func(*SourceScheduleControl){
		func(c *SourceScheduleControl) { c.Enabled = false },
		func(c *SourceScheduleControl) { c.OperationID = id("stale") },
		func(c *SourceScheduleControl) { c.OperationID = id("future"); c.ExpectedRevision = 2 },
		func(c *SourceScheduleControl) {
			c.OperationID = id("wrong")
			c.ExpectedRevision = 1
			c.ConfigurationDigest = id("other")
		},
	} {
		input := f.input
		edit(&input)
		if _, _, err = f.r.sourceSchedule(ctx, f.read, &input, nil); !errors.Is(err, ErrConflict) {
			t.Fatal("conflicting assignment accepted", err)
		}
	}
	ack := f.sign(t, first, 1, first.IssuedUnix)
	if _, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, f.sign(t, first, 1, first.IssuedUnix+90)); !errors.Is(err, ErrDenied) {
		t.Fatal("future receipt accepted", err)
	}
	_, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, ack)
	must(t, err)
	if _, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, f.sign(t, first, 2, first.IssuedUnix)); !errors.Is(err, ErrConflict) {
		t.Fatal("receipt replaced", err)
	}
	next := f.input
	next.Enabled = false
	next.ExpectedRevision = 1
	next.OperationID = id("pause")
	paused, _, err := f.r.sourceSchedule(ctx, f.read, &next, nil)
	must(t, err)
	if paused.Phase != "PENDING" || paused.Enabled || paused.Revision != 2 || paused.AppliedUnix != 0 {
		t.Fatal("stale receipt transferred")
	}
	if _, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, ack); !errors.Is(err, ErrConflict) {
		t.Fatal("late ack applied to successor", err)
	}
	if _, _, err = f.r.sourceSchedule(ctx, f.read, &f.input, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("obsolete order replayed", err)
	}
}

func TestSourceScheduleReissuedEnrollmentAndPolicyInvalidateOrder(t *testing.T) {
	f := installSourceSchedule(t, newFixture(t), nil)
	ctx := t.Context()
	for i, actor := range []*Enrollment{&f.source, &f.e, nil} {
		pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
		must(t, err)
		ack := f.sign(t, pending, 7+uint64(i), pending.IssuedUnix)
		_, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, ack)
		must(t, err)
		if actor != nil {
			actor.Revision++
			raw, err := SignEnrollment(*actor, f.owner)
			must(t, err)
			_, err = f.r.ApplyEnrollment(ctx, f.p, id("renew"+actor.Node), "POLICY_CHANGE", raw, actor.Revision-1)
			must(t, err)
		} else {
			applyDomainDeadline(t, f.fixture, &f.cfg, time.Now().Unix()+300, "shorter-window")
		}
		f.reopen(t)
		v, raw, err := f.r.sourceSchedule(ctx, f.fetch, nil, nil)
		must(t, err)
		if v.Phase != "NONE" || len(raw) != 0 || v.LocalRevision != 0 || v.Revision != pending.Revision || v.OperationID != "" {
			t.Fatal("assignment survived changed authority")
		}
		if actor == nil && v.ExpiresUnix != f.cfg.Domains[0].OfflineUntilUnix {
			t.Fatal("domain deadline ignored")
		}
		if _, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, ack); !errors.Is(err, ErrConflict) {
			t.Fatal("old receipt revived", err)
		}
		if _, _, err = f.r.sourceSchedule(ctx, f.read, &f.input, nil); !errors.Is(err, ErrConflict) {
			t.Fatal("old operation revived", err)
		}
		f.input.OperationID = id("next" + pending.OperationID)
		f.input.ConfigurationDigest = v.ConfigurationDigest
		f.input.ExpectedRevision = v.Revision
	}
}

func TestSourceScheduleDeadlineRejectsLateDeliveryAndAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := installSourceSchedule(t, newFixture(t), nil)
		ctx := t.Context()
		until := time.Now().Unix() + 60
		applyDomainDeadline(t, f.fixture, &f.cfg, until, "domain-window")
		before, _, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
		must(t, err)
		f.input.ConfigurationDigest = before.ConfigurationDigest
		v, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
		must(t, err)
		if v.ExpiresUnix != until {
			t.Fatal("order extends past the domain window")
		}
		receipt := f.sign(t, v, 1, v.IssuedUnix)
		other := f.fetch
		other.principal.Actor = f.e.Node
		if _, _, err = f.r.sourceSchedule(ctx, other, nil, nil); !errors.Is(err, ErrDenied) {
			t.Fatal("different actor received the order", err)
		}
		time.Sleep(time.Minute)
		f.reopen(t)
		for _, raw := range [][]byte{nil, receipt} {
			if _, doc, err := f.r.sourceSchedule(ctx, f.fetch, nil, raw); !errors.Is(err, ErrDenied) || len(doc) != 0 {
				t.Fatal("expired order or receipt accepted", err)
			}
		}
	})
}

func TestSourceScheduleHistoryChecksSignaturesAndBound(t *testing.T) {
	f := installSourceSchedule(t, newFixture(t), nil)
	ctx := t.Context()
	pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
	must(t, err)
	_, _, err = f.r.sourceSchedule(ctx, f.fetch, nil, f.sign(t, pending, 3, pending.IssuedUnix))
	must(t, err)
	s, err := f.r.load()
	must(t, err)
	a := s.SourceAssignments[pending.OperationID]
	a.Receipt.Signature[0] ^= 1
	if validateSourceAssignments(s) == nil {
		t.Fatal("tampered source signature accepted")
	}
	a.Receipt.Signature[0] ^= 1
	a.Order.Signature[0] ^= 1
	if validateSourceAssignments(s) == nil {
		t.Fatal("tampered service signature accepted")
	}
	a.Order.Signature[0] ^= 1
	for i := range maxSourceAssignments {
		s.SourceAssignments[id(string(rune(i)))] = a
	}
	if validateSourceAssignments(s) == nil {
		t.Fatal("oversized history accepted")
	}
}

func TestSourceSchedulePendingEnrollmentAndWriterFenceBlockAccess(t *testing.T) {
	for _, pending := range []bool{false, true} {
		f := installSourceSchedule(t, newFixture(t), nil)
		ctx := t.Context()
		_, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
		must(t, err)
		f.source.Revision++
		if pending {
			f.r.Fault = interruptAt("management-enrollment-intent-durable")
		} else {
			f.source.Domains = []DomainAdmission{{id("domain"), id("repository"), 2}}
		}
		raw, err := SignEnrollment(f.source, f.owner)
		must(t, err)
		_, err = f.r.ApplyEnrollment(ctx, f.p, id("renew-source"), "POLICY_CHANGE", raw, 1)
		if pending != (err != nil) {
			t.Fatal("invalid transition fixture", err)
		}
		f.reopen(t)
		for _, access := range []sourceScheduleAccess{f.read, f.fetch} {
			if _, _, err = f.r.sourceSchedule(ctx, access, nil, nil); !errors.Is(err, ErrDenied) {
				t.Fatal("uncertain or fenced authority accepted", err)
			}
		}
	}
}
