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
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

type policyReviewCase struct {
	*assignmentFixture
	c         *ScheduleControl
	in        PolicyReviewInput
	candidate control.Config
	next      sourceorder.Order
}

func newPolicyReviewCase(t *testing.T, history bool) *policyReviewCase {
	t.Helper()
	ctx := t.Context()
	f := newAssignmentFixture(t)
	if history {
		pass := initialSchedulePass(t, f.fixture)
		status, err := f.a.RunSchedulePass(ctx, pass)
		must(t, err)
		if status.LastSequence != 1 || status.LastGeneration == "" || status.LastCompletedUnix == 0 ||
			status.PassID != pass.PassID || status.Attempts != 1 || status.Operation != "" {
			t.Fatal("expected a reconciled scheduled capture")
		}
		f.input.Expected = status.Config
		f.input.Expected.Enabled = false
		f.input.Expected.Revision++
	}
	// Leave room for changes in both directions inside the same grant.
	f.policy.Revision = 2
	f.policy.NotBefore += 3
	f.policy.ExpiresUnix -= 120
	raw, err := control.Sign(f.policy, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(f.input.ConfigurationFile, raw, 0600))
	f.order.ConfigurationDigest = storage.Hash(raw)
	f.order.ExpiresUnix = f.policy.ExpiresUnix
	f.input.Document, err = sourceorder.SignOrder(f.order, f.service)
	must(t, err)
	c := f.openControl(t)
	must(t, c.Configure(ctx, f.input.Expected))
	installed, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	paused := installed.Status.Config
	paused.Enabled = false
	paused.Revision++
	must(t, c.Configure(ctx, paused))

	cfg := f.policy
	cfg.Revision += 2
	cfg.NotBefore++
	cfg.ExpiresUnix += 60
	next := f.order
	next.Revision += 2
	next.Enabled = false
	next.OperationID = storage.Hash([]byte("paused renewal"))
	next.IssuedUnix = time.Now().Unix()
	next.ExpiresUnix = cfg.ExpiresUnix - 30
	p := &policyReviewCase{assignmentFixture: f, c: c, candidate: cfg, next: next}
	p.in = PolicyReviewInput{
		Format: PolicyReviewInputFormat, Service: f.input.Service, PreviousFile: f.input.ConfigurationFile,
		ConfigurationFile: filepath.Join(f.base, "candidate.json"), MinimumMinutes: f.input.MinimumMinutes, Expected: paused,
	}
	p.in = p.withPolicy(t, cfg)
	p.next, err = sourceorder.VerifyOrder(p.in.Document, p.in.Service)
	must(t, err)
	return p
}

// Produce a matching signed order even for policies which are valid in
// isolation but outside the narrow change the operator may approve.
func (p *policyReviewCase) withPolicy(t *testing.T, cfg control.Config) PolicyReviewInput {
	t.Helper()
	raw, err := control.Sign(cfg, p.ownerSigner)
	must(t, err)
	in, order := p.in, p.next
	must(t, os.WriteFile(in.ConfigurationFile, raw, 0600))
	order.ConfigurationDigest = storage.Hash(raw)
	in.Document, err = sourceorder.SignOrder(order, p.service)
	must(t, err)
	return in
}

func (p *policyReviewCase) read(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := p.a.store.Read(name)
	must(t, err)
	return raw
}

func (p *policyReviewCase) unchanged(t *testing.T) func() {
	t.Helper()
	head, schedule := p.read(t, sourceStateFile), p.read(t, "schedule.json")
	return func() {
		t.Helper()
		if !bytes.Equal(head, p.read(t, sourceStateFile)) || !bytes.Equal(schedule, p.read(t, "schedule.json")) {
			t.Fatal("source head or signed schedule changed")
		}
	}
}

func (p *policyReviewCase) approved(t *testing.T) PolicyReviewInput {
	t.Helper()
	check := p.unchanged(t)
	r, err := p.c.ReviewPolicy(t.Context(), p.in)
	must(t, err)
	check()
	if r.Format != PolicyReviewFormat || r.PreviousDigest != p.in.Expected.AssignmentPolicy ||
		r.PreviousRevision != p.policy.Revision || r.ConfigurationDigest != p.next.ConfigurationDigest ||
		r.ConfigurationRevision != p.candidate.Revision || r.OrderDigest != storage.Hash(p.in.Document) ||
		r.OperationID != p.next.OperationID || r.Revision != p.next.Revision || r.ExpiresUnix != p.next.ExpiresUnix ||
		!storage.ID(r.Approval) {
		t.Fatal("review did not identify the exact transition")
	}
	in := p.in
	in.Approval = r.Approval
	return in
}

func (p *policyReviewCase) rejectApply(t *testing.T, in PolicyReviewInput) {
	t.Helper()
	check := p.unchanged(t)
	if got, err := p.c.ApplyPolicy(t.Context(), in); err == nil || len(got.Receipt) != 0 {
		t.Fatal("unexpected policy installation or receipt", err)
	}
	check()
}

func (p *policyReviewCase) rejectBoth(t *testing.T, in PolicyReviewInput, approval string) {
	t.Helper()
	check := p.unchanged(t)
	in.Approval = ""
	if got, err := p.c.ReviewPolicy(t.Context(), in); err == nil || got.Approval != "" {
		t.Fatal("unexpected policy approval", err)
	}
	check()
	in.Approval = approval
	p.rejectApply(t, in)
}

func TestSourcePolicyReviewPreservesHistoryAndReplaysDurableReceipt(t *testing.T) {
	p := newPolicyReviewCase(t, true)
	ctx := t.Context()
	previous, err := p.c.Status(ctx)
	must(t, err)
	head := p.read(t, sourceStateFile)
	in := p.approved(t)
	ordinary := p.input
	ordinary.Document, ordinary.ConfigurationFile, ordinary.Expected = in.Document, in.ConfigurationFile, in.Expected
	p.rejectAssignment(t, p.c, ordinary)
	lost := errors.New("lost policy installation response")
	p.c.agent.Fault = func(point string) error {
		if point == "source-assignment-durable" {
			return lost
		}
		return nil
	}
	if got, err := p.c.ApplyPolicy(ctx, in); !errors.Is(err, lost) || len(got.Receipt) != 0 {
		t.Fatal("expected interruption after durable policy installation", err)
	}
	p.reopen(t)
	p.c = p.openControl(t)
	installed, err := p.c.Status(ctx)
	must(t, err)
	cfg := installed.Config
	if cfg.Enabled || installed.Phase != "PAUSED" || cfg.Revision != previous.Config.Revision+1 ||
		cfg.AssignmentService != in.Service || cfg.AssignmentPolicy != p.next.ConfigurationDigest ||
		cfg.AssignmentDigest != storage.Hash(in.Document) || cfg.AssignmentRevision != p.next.Revision ||
		cfg.AssignmentUntilUnix != p.next.ExpiresUnix || cfg.IntervalSeconds != p.next.IntervalMinutes*60 ||
		installed.LastSequence != previous.LastSequence || installed.LastGeneration != previous.LastGeneration ||
		installed.LastCompletedUnix != previous.LastCompletedUnix || installed.Attempts != previous.Attempts ||
		installed.PassID != previous.PassID || installed.Operation != "" || !bytes.Equal(head, p.read(t, sourceStateFile)) {
		t.Fatal("policy change resumed capture, lost history or installed a different assignment")
	}
	check := p.unchanged(t)
	first, err := p.c.ApplyPolicy(ctx, in)
	must(t, err)
	public := p.a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	receipt, err := sourceorder.VerifyReceipt(first.Receipt, public, p.next)
	must(t, err)
	if first.Format != AssignmentResultFormat || first.Status != installed ||
		receipt.LocalRevision != cfg.Revision || receipt.AppliedUnix != cfg.AssignmentAppliedUnix {
		t.Fatal("replay did not acknowledge the original local installation")
	}
	again, err := p.c.ApplyPolicy(ctx, in)
	must(t, err)
	if again.Status != first.Status || !bytes.Equal(again.Receipt, first.Receipt) {
		t.Fatal("repeated policy approval produced a different result")
	}
	check()
	bad := in
	bad.Expected.Revision--
	p.rejectApply(t, bad)
	bad = in
	bad.Approval = storage.Hash([]byte("different approval"))
	p.rejectApply(t, bad)
}

func TestSourcePolicyReviewRejectsChangedPolicyAndScope(t *testing.T) {
	p := newPolicyReviewCase(t, false)
	approved := p.approved(t)
	other := storage.Hash([]byte("different scope"))
	g := p.grant
	g.Profile = other
	grant, err := ingress.SignAuthority(g, p.ownerSigner)
	must(t, err)
	for name, mutate := range map[string]func(*control.Config){
		"rollback": func(c *control.Config) { c.Revision = p.policy.Revision - 1 },
		"equal":    func(c *control.Config) { c.Revision = p.policy.Revision },
		"earlier":  func(c *control.Config) { c.NotBefore = p.policy.NotBefore - 1 },
		"limits":   func(c *control.Config) { c.Limits.Parallel++ },
		"domain": func(c *control.Config) {
			c.Domains = append([]control.Domain(nil), c.Domains...)
			c.Domains[0].OfflineUntilUnix = c.ExpiresUnix - 1
		},
		"grant": func(c *control.Config) {
			c.Ingress = []json.RawMessage{grant}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := p.candidate
			mutate(&cfg)
			p.rejectBoth(t, p.withPolicy(t, cfg), approved.Approval)
		})
	}
	p.withPolicy(t, p.candidate)
	for name, mutate := range map[string]func(*sourceorder.Order){
		"enabled":   func(o *sourceorder.Order) { o.Enabled = true },
		"duplicate": func(o *sourceorder.Order) { o.Revision = p.order.Revision },
		"older":     func(o *sourceorder.Order) { o.Revision = p.order.Revision - 1 },
		"operation": func(o *sourceorder.Order) { o.OperationID = p.order.OperationID },
		"tenant":    func(o *sourceorder.Order) { o.Tenant = other },
		"profile":   func(o *sourceorder.Order) { o.Profile = other },
		"source":    func(o *sourceorder.Order) { o.Source = other },
		"receiver":  func(o *sourceorder.Order) { o.Node = other },
		"scope":     func(o *sourceorder.Order) { o.Domain = other },
		"digest":    func(o *sourceorder.Order) { o.ConfigurationDigest = p.order.ConfigurationDigest },
		"future":    func(o *sourceorder.Order) { o.IssuedUnix = time.Now().Unix() + 300 },
		"expired": func(o *sourceorder.Order) {
			o.IssuedUnix, o.ExpiresUnix = p.candidate.NotBefore, p.candidate.NotBefore+1
		},
		"overrun": func(o *sourceorder.Order) { o.ExpiresUnix = p.candidate.ExpiresUnix + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			o, in := p.next, p.in
			mutate(&o)
			var err error
			in.Document, err = sourceorder.SignOrder(o, p.service)
			must(t, err)
			p.rejectBoth(t, in, approved.Approval)
		})
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	in := p.in
	in.Document, err = sourceorder.SignOrder(p.next, key)
	must(t, err)
	var swapped sourceorder.Order
	must(t, json.Unmarshal(in.Document, &swapped))
	in.Service = swapped.Service
	p.rejectBoth(t, in, approved.Approval)
	in = p.in
	in.MinimumMinutes++
	p.rejectBoth(t, in, approved.Approval)
	p.approved(t)
}

func TestSourcePolicyReviewRechecksFilesOrderAndApproval(t *testing.T) {
	p := newPolicyReviewCase(t, false)
	ctx := t.Context()
	in := p.approved(t)
	p.rejectApply(t, p.in)
	check := p.unchanged(t)
	if got, err := p.c.ReviewPolicy(ctx, in); err == nil || got.Approval != "" {
		t.Fatal("review accepted an apply request")
	}
	check()
	wrong := in
	wrong.Approval = storage.Hash([]byte("unrelated approval"))
	p.rejectApply(t, wrong)
	wrong = in
	wrong.Expected.Revision++
	p.rejectBoth(t, wrong, in.Approval)
	wrong = in
	wrong.Document = bytes.Clone(in.Document)
	wrong.Document[len(wrong.Document)-6] ^= 1
	p.rejectBoth(t, wrong, in.Approval)

	// A second valid signed order for the same policy needs a new review.
	other := p.next
	other.OperationID = storage.Hash([]byte("another pause"))
	wrong = in
	var err error
	wrong.Document, err = sourceorder.SignOrder(other, p.service)
	must(t, err)
	p.rejectApply(t, wrong)
	// Replace the candidate with another legitimate renewal at the same path.
	cfg := p.candidate
	cfg.Revision++
	changed := p.withPolicy(t, cfg)
	p.rejectBoth(t, in, in.Approval)
	fresh, err := p.c.ReviewPolicy(ctx, changed)
	must(t, err)
	if fresh.Approval == in.Approval {
		t.Fatal("replacement inherited previous approval")
	}
	changed.Approval = in.Approval
	p.rejectApply(t, changed)

	// A service signature over the exact bytes cannot replace the owner's
	// signature on the configuration itself.
	raw, err := os.ReadFile(in.ConfigurationFile)
	must(t, err)
	var invalid control.Config
	must(t, json.Unmarshal(raw, &invalid))
	invalid.Signature[0] ^= 1
	raw, err = json.Marshal(invalid)
	must(t, err)
	must(t, os.WriteFile(in.ConfigurationFile, raw, 0600))
	other = p.next
	other.ConfigurationDigest = storage.Hash(raw)
	wrong.Document, err = sourceorder.SignOrder(other, p.service)
	must(t, err)
	p.rejectBoth(t, wrong, in.Approval)
	p.withPolicy(t, p.candidate)

	previous, err := os.ReadFile(in.PreviousFile)
	must(t, err)
	earlier := p.policy
	earlier.Revision--
	swapped, err := control.Sign(earlier, p.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(in.PreviousFile, swapped, 0600))
	p.rejectBoth(t, in, in.Approval)
	must(t, os.WriteFile(in.PreviousFile, previous, 0600))
	grant := p.grant
	grant.Profile = storage.Hash([]byte("replacement grant"))
	swapped, err = ingress.SignAuthority(grant, p.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(p.b.AuthorityFile, swapped, 0600))
	p.rejectBoth(t, in, in.Approval)
	must(t, os.WriteFile(p.b.AuthorityFile, p.authority, 0600))
	check()
	result, err := p.c.ApplyPolicy(ctx, in)
	must(t, err)
	if result.Status.Phase != "PAUSED" || result.Status.Config.Enabled || result.Status.Attempts != 0 ||
		result.Status.LastSequence != 0 || len(result.Receipt) == 0 {
		t.Fatal("idle renewal started work or lost its receipt")
	}
}

func TestSourcePolicyReviewRequiresPausedCurrentSchedule(t *testing.T) {
	p := newPolicyReviewCase(t, false)
	in := p.approved(t)
	// The old policy remains in effect until the approved transition commits.
	old := p.input
	old.Expected = in.Expected
	order := p.order
	order.OperationID = storage.Hash([]byte("intervening enable"))
	order.Revision++
	var err error
	old.Document, err = sourceorder.SignOrder(order, p.service)
	must(t, err)
	active, err := p.c.ApplyAssignment(t.Context(), old)
	must(t, err)
	if !active.Status.Config.Enabled {
		t.Fatal("expected an enabled intervening assignment")
	}
	p.rejectBoth(t, in, in.Approval)
	current := p.in
	current.Expected = active.Status.Config
	p.rejectBoth(t, current, in.Approval)
	current.Expected.Enabled = false
	current.Expected.Revision++
	must(t, p.c.Configure(t.Context(), current.Expected))
	p.rejectBoth(t, in, in.Approval)
	review, err := p.c.ReviewPolicy(t.Context(), current)
	must(t, err)
	if review.Approval == in.Approval {
		t.Fatal("re-pausing another assignment reused a prior approval")
	}
	current.Approval = in.Approval
	p.rejectApply(t, current)
}

func TestSourcePolicyReviewBlocksBusyAndUnreconciledCapture(t *testing.T) {
	p := newPolicyReviewCase(t, false)
	ctx := t.Context()
	in := p.approved(t)
	scheduler, err := statefile.OpenAt(p.a.root, "scheduler", 4096, false)
	must(t, err)
	defer scheduler.Close()
	for _, lease := range []*statefile.Store{scheduler, p.a.lease} {
		check := p.unchanged(t)
		must(t, lease.WithLock(ctx, func() error {
			bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer cancel()
			if got, err := p.c.ReviewPolicy(bounded, p.in); err == nil || got.Approval != "" {
				t.Fatal("review ignored a held execution lease")
			}
			apply, stop := context.WithTimeout(ctx, 100*time.Millisecond)
			defer stop()
			if got, err := p.c.ApplyPolicy(apply, in); err == nil || len(got.Receipt) != 0 {
				t.Fatal("installation ignored a held execution lease")
			}
			return nil
		}))
		check()
		p.approved(t)
	}
	// The execution lease is free after each call, but the signed head is
	// still pending, or ahead of the scheduler's last recorded generation.
	rejectHead := func(phase string) {
		t.Helper()
		head, err := p.a.load()
		must(t, err)
		if head.Phase != phase || phase == "COMPLETE" && head.Sequence != 1 {
			t.Fatal("unexpected capture head", head.Phase)
		}
		p.rejectBoth(t, in, in.Approval)
	}
	must(t, p.a.Next(ctx))
	rejectHead("PREPARING")
	stop := errors.New("stop with active capture")
	p.a.Fault = func(point string) error {
		if point == "source-agent-active-durable" {
			return stop
		}
		return nil
	}
	if err := p.a.Run(ctx); !errors.Is(err, stop) {
		t.Fatal("expected interrupted capture", err)
	}
	p.a.Fault = nil
	rejectHead("ACTIVE")
	must(t, p.a.Run(ctx))
	rejectHead("COMPLETE")
}

func TestSourcePolicyReviewInputStrictFields(t *testing.T) {
	p := newPolicyReviewCase(t, false)
	for _, in := range []PolicyReviewInput{p.in, p.approved(t)} {
		raw, err := json.Marshal(in)
		must(t, err)
		got, err := DecodePolicyReviewInput(raw)
		must(t, err)
		roundtrip, err := json.Marshal(got)
		must(t, err)
		if !bytes.Equal(raw, roundtrip) {
			t.Fatal("policy input changed during decoding")
		}
		for _, change := range [][2]string{
			{`,"enabled":false`, ``},
			{`"enabled":false`, `"enabled":false,"enabled":false`},
			{`"enabled":false`, `"enabled":true`},
			{`"previousFile"`, `"PreviousFile"`},
			{`"document":"`, `"document":"\n`},
			{`"minimumMinutes":15`, `"minimumMinutes":15,"minimumMinutes":15`},
			{`"minimumMinutes":15`, `"minimumMinutes":null`},
			{`"minimumMinutes":15`, `"minimumMinutes":15,"extra":false`},
			{`"format":`, `"approval":null,"format":`},
		} {
			bad := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
			if _, err := DecodePolicyReviewInput(bad); err == nil || bytes.Equal(bad, raw) {
				t.Fatal("invalid review envelope", change[0])
			}
		}
	}
	for _, mutate := range []func(*PolicyReviewInput){
		func(in *PolicyReviewInput) { in.PreviousFile = "relative.json" },
		func(in *PolicyReviewInput) { in.PreviousFile = in.ConfigurationFile },
		func(in *PolicyReviewInput) { in.ConfigurationFile = "relative.json" },
		func(in *PolicyReviewInput) { in.Expected = p.input.Expected },
		func(in *PolicyReviewInput) { in.Approval = "yes" },
	} {
		in := p.in
		mutate(&in)
		raw, err := json.Marshal(in)
		must(t, err)
		if _, err = DecodePolicyReviewInput(raw); err == nil {
			t.Fatal("invalid local review parameters")
		}
	}
}
