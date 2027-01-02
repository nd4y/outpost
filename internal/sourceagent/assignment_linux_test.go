package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

type assignmentFixture struct {
	*fixture
	service ed25519.PrivateKey
	policy  control.Config
	order   sourceorder.Order
	input   AssignmentInput
}

func signedAssignmentPolicy(t *testing.T, f *fixture) (control.Config, []byte, string) {
	t.Helper()
	planner, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	cfg := control.Config{
		Format: control.Format, Node: f.grant.Ingress, Revision: 1,
		NotBefore: f.grant.NotBefore, ExpiresUnix: f.grant.ExpiresUnix,
		Limits: control.Limits{Parallel: 2, AttemptMillis: 30000, PollSeconds: 1, CapacityBytes: 256 << 20, ReserveBytes: 16 << 20, SpoolBytes: 64 << 20, TelemetryBytes: 1 << 20},
		Nodes:  []policy.Node{{ID: f.grant.Source, Class: "trusted"}, {ID: f.grant.Ingress, Class: "trusted", Endpoint: f.b.Endpoint}},
		Domains: []control.Domain{{Trust: f.grant.Trust, Planner: planner, Placement: policy.Placement{
			Domain: f.grant.Trust.Domain, AllowedClasses: []string{"trusted"}, Holders: []string{f.grant.Ingress},
			Transit: []string{f.grant.Source}, Edges: []policy.Edge{{From: f.grant.Source, To: f.grant.Ingress, Mode: "push"}},
		}}},
		Ingress: []json.RawMessage{f.authority},
	}
	raw, err := control.Sign(cfg, f.ownerSigner)
	must(t, err)
	path := filepath.Join(f.base, "receiver-policy.json")
	must(t, os.WriteFile(path, raw, 0600))
	return cfg, raw, path
}

func newAssignmentFixture(t *testing.T) *assignmentFixture {
	t.Helper()
	f := newFixture(t)
	cfg, raw, path := signedAssignmentPolicy(t, f)
	_, service, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	order := sourceorder.Order{
		Tenant: f.grant.Tenant, Node: f.grant.Ingress, Domain: f.grant.Trust.Domain, Source: f.grant.Source,
		Profile: f.grant.Profile, ConfigurationDigest: storage.Hash(raw), OperationID: storage.Hash([]byte("owner operation")),
		Actor: storage.Hash([]byte("owner actor")), Revision: 3, Enabled: true, IntervalMinutes: 15,
		IssuedUnix: time.Now().Unix(), ExpiresUnix: f.grant.ExpiresUnix,
	}
	document, err := sourceorder.SignOrder(order, service)
	must(t, err)
	must(t, json.Unmarshal(document, &order))
	schedule := testSchedule()
	schedule.Enabled = false
	schedule.IntervalSeconds, schedule.AttemptSeconds, schedule.RetrySeconds = 900, 600, 60
	input := AssignmentInput{
		Format: AssignmentInputFormat, Service: order.Service, ConfigurationFile: path, MinimumMinutes: 15,
		Document: document, Expected: schedule,
	}
	return &assignmentFixture{f, service, cfg, order, input}
}

func (f *assignmentFixture) openControl(t *testing.T) *ScheduleControl {
	t.Helper()
	c, err := OpenScheduleControl(t.Context(), f.b)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

func (f *assignmentFixture) rejectAssignment(t *testing.T, c *ScheduleControl, input AssignmentInput) {
	t.Helper()
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	if got, err := c.ApplyAssignment(t.Context(), input); err == nil || len(got.Receipt) != 0 {
		t.Fatal("invalid assignment acknowledged", err)
	}
	after, err := f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("rejection changed the signed schedule")
	}
}

func TestSourceAssignmentDurableReceiptReplayWhileCaptureLeaseHeld(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	lost := errors.New("lost installation response")
	must(t, f.a.lease.WithLock(ctx, func() error {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		c, err := OpenScheduleControl(bounded, f.b)
		must(t, err)
		defer c.Close()
		c.agent.Fault = func(point string) error {
			if point == "source-assignment-durable" {
				return lost
			}
			return nil
		}
		if result, err := c.ApplyAssignment(bounded, f.input); !errors.Is(err, lost) || len(result.Receipt) != 0 {
			t.Fatal("missing installation interruption", err)
		}
		return nil
	}))
	f.reopen(t)
	c := f.openControl(t)
	status, err := c.Status(ctx)
	must(t, err)
	cfg := status.Config
	if cfg.Revision != 2 || cfg.AssignmentRevision != f.order.Revision || cfg.AssignmentDigest != storage.Hash(f.input.Document) ||
		cfg.AssignmentPolicy != f.order.ConfigurationDigest || cfg.AssignmentService != f.order.Service || !cfg.Enabled ||
		cfg.AssignmentUntilUnix != f.order.ExpiresUnix || cfg.IntervalSeconds != 900 || cfg.RetrySeconds != 60 ||
		cfg.AttemptSeconds != 600 || cfg.StartUnix != cfg.AssignmentAppliedUnix+900 || status.NextUnix != cfg.StartUnix || status.Attempts != 0 {
		t.Fatal("wrong schedule after lost response", status)
	}
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	first, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if first.Format != AssignmentResultFormat || first.Status != status {
		t.Fatal("replay changed the installed schedule", first.Status)
	}
	receipt, err := sourceorder.VerifyReceipt(first.Receipt, f.a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey), f.order)
	must(t, err)
	if receipt.LocalRevision != cfg.Revision || receipt.AppliedUnix != cfg.AssignmentAppliedUnix {
		t.Fatal("receipt did not use original local revision and time")
	}
	again, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	after, err := f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(before, after) || again.Status != first.Status || !bytes.Equal(again.Receipt, first.Receipt) {
		t.Fatal("duplicate response changed state or signed receipt")
	}
	bad := f.input
	bad.Expected.IntervalSeconds++
	f.rejectAssignment(t, c, bad)
}

func TestSourceAssignmentRequiresPauseAndPreservesLocalStop(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	c := f.openControl(t)
	if _, err := c.ApplyAssignment(ctx, f.input); err == nil {
		t.Fatal("created a missing schedule")
	}
	active := f.input.Expected
	active.Enabled = true
	must(t, c.Configure(ctx, active))
	f.input.Expected = active
	f.rejectAssignment(t, c, f.input)
	f.input.Expected.Enabled = false
	f.input.Expected.Revision++
	must(t, c.Configure(ctx, f.input.Expected))
	initial, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	installed := initial.Status.Config
	must(t, c.Configure(ctx, installed))
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err = f.a.RunSchedule(bounded); !errors.Is(err, ingress.ErrDenied) {
		t.Fatal("continuous loop admitted a managed schedule", err)
	}
	pass := SchedulePass{Format: SchedulePassFormat, Profile: f.grant.Profile, PassID: storage.Hash([]byte("not due")), Config: installed, Sequence: new(uint64)}
	waiting, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if waiting != initial.Status {
		t.Fatal("new assignment ran before one full interval")
	}
	modified := installed
	modified.Revision++
	modified.Enabled = false
	modified.AssignmentDigest = storage.Hash([]byte("changed digest"))
	if err = c.Configure(ctx, modified); err == nil {
		t.Fatal("accepted a modified assignment through local configuration")
	}
	paused := installed
	paused.Revision++
	paused.Enabled = false
	must(t, c.Configure(ctx, paused))
	must(t, c.Configure(ctx, paused))
	f.rejectAssignment(t, c, f.input)
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	restore := installed
	restore.Revision = paused.Revision + 1
	if err = c.Configure(ctx, restore); err == nil {
		t.Fatal("local update resumed the managed schedule")
	}
	local := f.input.Expected
	local.Revision = restore.Revision
	if err = c.Configure(ctx, local); err == nil {
		t.Fatal("local update stripped assignment metadata")
	}
	next := f.order
	next.Revision++
	next.IntervalMinutes = 30
	f.input.Expected = paused
	f.input.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	f.rejectAssignment(t, c, f.input)
	next.OperationID = storage.Hash([]byte("new order"))
	f.input.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	applied, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if !applied.Status.Config.Enabled || applied.Status.Config.IntervalSeconds != 1800 || applied.Status.Config.Revision != paused.Revision+1 {
		t.Fatal("higher authority did not install the new revision", applied.Status)
	}
}

func TestSourceAssignmentRejectsChangedAuthorityScopeAndDeadline(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	c := f.openControl(t)
	other := storage.Hash([]byte("other scope"))
	for _, mutate := range []func(*AssignmentInput){
		func(in *AssignmentInput) { in.MinimumMinutes = 0 },
		func(in *AssignmentInput) { in.MinimumMinutes = 525601 },
		func(in *AssignmentInput) { in.MinimumMinutes = 16 },
		func(in *AssignmentInput) { in.Service = other },
		func(in *AssignmentInput) { in.Expected.Revision++ },
		func(in *AssignmentInput) { in.Document = append(bytes.Clone(in.Document), '\n') },
	} {
		in := f.input
		mutate(&in)
		f.rejectAssignment(t, c, in)
	}
	for _, mutate := range []func(*sourceorder.Order){
		func(o *sourceorder.Order) { o.Tenant = other },
		func(o *sourceorder.Order) { o.Profile = other },
		func(o *sourceorder.Order) { o.Source = other },
		func(o *sourceorder.Order) { o.Domain = other },
		func(o *sourceorder.Order) { o.Node = other },
		func(o *sourceorder.Order) { o.ConfigurationDigest = other },
		func(o *sourceorder.Order) { o.IssuedUnix += 300 },
		func(o *sourceorder.Order) { o.ExpiresUnix++ },
		func(o *sourceorder.Order) { o.IssuedUnix, o.ExpiresUnix = f.grant.NotBefore, f.grant.NotBefore+1 },
	} {
		order, in := f.order, f.input
		mutate(&order)
		var err error
		in.Document, err = sourceorder.SignOrder(order, f.service)
		must(t, err)
		f.rejectAssignment(t, c, in)
	}
	// The order and policy signatures both verify, but the domain ends sooner.
	cfg := f.policy
	cfg.Domains = append([]control.Domain(nil), f.policy.Domains...)
	cfg.Domains[0].OfflineUntilUnix = f.grant.ExpiresUnix - 1
	rejectPolicy := func(cfg control.Config) {
		t.Helper()
		raw, err := control.Sign(cfg, f.ownerSigner)
		must(t, err)
		must(t, os.WriteFile(f.input.ConfigurationFile, raw, 0600))
		order, in := f.order, f.input
		order.ConfigurationDigest = storage.Hash(raw)
		in.Document, err = sourceorder.SignOrder(order, f.service)
		must(t, err)
		f.rejectAssignment(t, c, in)
	}
	rejectPolicy(cfg)
	// A different valid grant for this receiver cannot replace the local pin.
	cfg = f.policy
	grant := f.grant
	grant.Profile = other
	raw, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	cfg.Ingress = []json.RawMessage{raw}
	rejectPolicy(cfg)
}

func TestSourceAssignmentExpiredPassAndLoopLeaveScheduleUntouched(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	// Model a restart with a valid signed installation whose authority has
	// since expired. Do not rely on clock sleeps or race a short live grant.
	order := f.order
	order.IssuedUnix = f.grant.NotBefore
	order.ExpiresUnix = time.Now().Unix() - 1
	document, err := sourceorder.SignOrder(order, f.service)
	must(t, err)
	previous, err := json.Marshal(f.input.Expected)
	must(t, err)
	cfg := assignmentSchedule(order, storage.Hash(document), 2, order.IssuedUnix+1)
	must(t, f.a.store.WithLock(ctx, func() error {
		s, err := f.a.loadSchedule()
		if err != nil {
			return err
		}
		s.AssignmentPrevious = storage.Hash(previous)
		s.AssignmentOperation = order.OperationID
		s.configure(cfg, cfg.AssignmentAppliedUnix)
		return f.a.saveSchedule(s)
	}))
	f.reopen(t)
	before, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if before.Config != cfg || !cfg.Enabled || before.Phase != "READY" {
		t.Fatal("expected expired enabled assignment after restart")
	}
	pass := SchedulePass{Format: SchedulePassFormat, Profile: order.Profile, PassID: storage.Hash([]byte("expired pass")), Config: cfg, Sequence: new(uint64)}
	rejectSchedulePass(t, f.a, pass, ingress.ErrDenied)
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := f.a.RunSchedule(bounded); !errors.Is(err, ingress.ErrDenied) {
		t.Fatal("loop admitted an expired assignment", err)
	}
	after, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if before != after || after.Attempts != 0 {
		t.Fatal("expired assignment recorded an attempt or retry")
	}
	// Expiry must not prevent a local emergency stop.
	cfg.Revision++
	cfg.Enabled = false
	must(t, f.a.ConfigureSchedule(ctx, cfg))
}

func TestSourceAssignmentReconcileKeepsReplacementStart(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	pass := initialSchedulePass(t, f.fixture)
	f.a.Fault = func(point string) error {
		if point == "source-schedule-head-observed" {
			return errors.New("interrupted before schedule completion")
		}
		return nil
	}
	interrupted, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	f.a.Fault = nil
	head, err := f.a.load()
	must(t, err)
	if head.Phase != "COMPLETE" || head.Sequence != 1 || interrupted.LastSequence != 0 || interrupted.PassID != pass.PassID {
		t.Fatal("expected an accepted head awaiting reconciliation", interrupted)
	}
	paused := pass.Config
	paused.Enabled = false
	paused.Revision++
	must(t, f.a.ConfigureSchedule(ctx, paused))
	// The replacement must start at least one full interval after installation.
	time.Sleep(time.Until(time.Unix(head.ObservedUnix+1, 0)))
	f.input.Expected = paused
	installed, err := f.openControl(t).ApplyAssignment(ctx, f.input)
	must(t, err)
	pass.Config = installed.Status.Config
	pass.Sequence, pass.Generation, pass.ReconcileOnly = &head.Sequence, head.Generation, true
	reconciled, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if reconciled.LastCompletedUnix != head.ObservedUnix || reconciled.LastSequence != head.Sequence ||
		reconciled.NextUnix != pass.Config.StartUnix || reconciled.NextUnix <= head.ObservedUnix+pass.Config.IntervalSeconds ||
		reconciled.Attempts != 1 || reconciled.PassID != pass.PassID {
		t.Fatal("reconciliation advanced the replacement start or repeated the capture", reconciled)
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceAssignmentClockRollbackPreservesSignedSchedule(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	for _, field := range []string{"applied", "completed", "updated"} {
		t.Run(field, func(t *testing.T) {
			err := f.a.store.WithLock(ctx, func() error {
				s, err := f.a.loadSchedule()
				if err != nil {
					return err
				}
				future := time.Now().Unix() + 300
				switch field {
				case "applied":
					cfg := assignmentSchedule(f.order, storage.Hash(f.input.Document), 2, future)
					s.AssignmentPrevious = storage.Hash([]byte("previous"))
					s.AssignmentOperation = f.order.OperationID
					s.configure(cfg, future)
				case "completed":
					s.LastSequence, s.LastGeneration, s.LastCompletedUnix = 1, storage.Hash([]byte("generation")), future
				case "updated":
					s.UpdatedUnix = future
				}
				return f.a.saveSchedule(s)
			})
			if !errors.Is(err, ErrInvalid) {
				t.Fatal("future observation was not rejected before signing", err)
			}
			after, err := f.a.store.Read("schedule.json")
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("clock rollback damaged the previous signed schedule")
			}
		})
	}
}

func TestSourceAssignmentReviewPausedOrderAndSuccessorWithoutMutation(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	c := f.openControl(t)
	must(t, c.Configure(ctx, f.input.Expected))
	review := func(in AssignmentInput, revision uint64) {
		t.Helper()
		before, err := f.a.store.Read("schedule.json")
		must(t, err)
		got, err := c.ReviewAssignment(ctx, in)
		if revision == 0 {
			if err == nil || got != (AssignmentReview{}) {
				t.Fatal("unauthorized assignment reviewed", err)
			}
		} else {
			must(t, err)
			if got.Format != AssignmentReviewFormat || got.Revision != revision ||
				got.OrderDigest != storage.Hash(in.Document) || got.ConfigurationDigest != f.order.ConfigurationDigest {
				t.Fatal("incorrect review scope")
			}
		}
		after, err := f.a.store.Read("schedule.json")
		must(t, err)
		if !bytes.Equal(before, after) {
			t.Fatal("review changed the signed schedule")
		}
	}
	review(f.input, f.order.Revision)
	first, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	in := f.input
	in.Expected = first.Status.Config
	review(in, 0)
	in.Expected.Enabled = false
	in.Expected.Revision++
	must(t, c.Configure(ctx, in.Expected))
	review(f.input, 0) // An apply replay may use the previous CAS, a review may not.
	review(in, f.order.Revision)
	f.rejectAssignment(t, c, in)
	next := f.order
	next.Revision += 2
	next.OperationID = storage.Hash([]byte("held successor"))
	in.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	review(in, next.Revision)
	bad := in
	bad.Expected.Revision--
	review(bad, 0)
	bad = in
	bad.Document = bytes.Clone(in.Document)
	bad.Document[len(bad.Document)-4] ^= 1
	review(bad, 0)
	for _, mutate := range []func(*sourceorder.Order){
		func(o *sourceorder.Order) { o.OperationID = f.order.OperationID },
		func(o *sourceorder.Order) { o.Revision = f.order.Revision },
		func(o *sourceorder.Order) { o.Revision = f.order.Revision - 1 },
		func(o *sourceorder.Order) { o.IssuedUnix = time.Now().Unix() + 120 },
		func(o *sourceorder.Order) { o.IssuedUnix, o.ExpiresUnix = f.grant.NotBefore, f.grant.NotBefore+1 },
		func(o *sourceorder.Order) { o.Profile = storage.Hash([]byte("other profile")) },
	} {
		candidate := next
		mutate(&candidate)
		bad = in
		bad.Document, err = sourceorder.SignOrder(candidate, f.service)
		must(t, err)
		review(bad, 0)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	bad = in
	bad.Document, err = sourceorder.SignOrder(next, other)
	must(t, err)
	var swapped sourceorder.Order
	must(t, json.Unmarshal(bad.Document, &swapped))
	bad.Service = swapped.Service
	review(bad, 0)
	// A replacement policy can verify independently but still conflicts
	// with the digest pinned by the currently paused installation.
	changed := f.policy
	changed.Revision++
	policy, err := control.Sign(changed, f.ownerSigner)
	must(t, err)
	bad = in
	bad.ConfigurationFile = filepath.Join(f.base, "changed-policy.json")
	must(t, os.WriteFile(bad.ConfigurationFile, policy, 0600))
	next.ConfigurationDigest = storage.Hash(policy)
	bad.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	review(bad, 0)
	review(in, f.order.Revision+2)
}

func TestSourceAssignmentMetadataIsAllOrNothing(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	s := assignmentSchedule(f.order, storage.Hash(f.input.Document), 2, time.Now().Unix())
	if !s.valid() {
		t.Fatal("invalid fixture")
	}
	if err := f.a.ConfigureSchedule(ctx, s); err == nil {
		t.Fatal("local creation accepted assignment metadata")
	}
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	if err := f.a.ConfigureSchedule(ctx, s); err == nil {
		t.Fatal("local update accepted assignment metadata")
	}
	for _, mutate := range []func(*Schedule){
		func(c *Schedule) { c.AssignmentService = "" },
		func(c *Schedule) { c.AssignmentPolicy = "" },
		func(c *Schedule) { c.AssignmentDigest = "" },
		func(c *Schedule) { c.AssignmentRevision = 0 },
		func(c *Schedule) { c.AssignmentAppliedUnix = 0 },
		func(c *Schedule) { c.AssignmentUntilUnix = 0 },
		func(c *Schedule) { c.StartUnix++ },
		func(c *Schedule) { c.RetrySeconds++ },
		func(c *Schedule) { c.AttemptSeconds++ },
		func(c *Schedule) { c.AssignmentRevision = maxAssignmentRevision + 1 },
	} {
		invalid := s
		mutate(&invalid)
		if invalid.valid() {
			t.Fatal("partial or invalid assignment metadata accepted", invalid)
		}
	}
}
