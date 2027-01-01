package sourceagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// Choose the profile before initialization so both signed journals bind its
// actual limit. No large input is needed to exercise assignment admission.
func newWindowAssignment(t *testing.T, size, seconds int64) *assignmentFixture {
	t.Helper()
	f := newFixtureWithOptions(t, 1800, nil, nil, fixtureOptions{
		MaxSourceBytes: size, MaxBytes: 256 << 20,
	})
	cfg, raw, path := signedAssignmentPolicy(t, f)
	pub, service, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	document, err := sourceorder.SignOrder(sourceorder.Order{
		Tenant: f.grant.Tenant, Node: f.grant.Ingress, Domain: f.grant.Trust.Domain,
		Source: f.grant.Source, Profile: f.grant.Profile, ConfigurationDigest: storage.Hash(raw),
		OperationID: storage.Hash([]byte("window assignment")), Actor: storage.Hash([]byte("owner")),
		Revision: 1, Enabled: true, IntervalMinutes: 15, IssuedUnix: time.Now().Unix(),
		ExpiresUnix: f.grant.ExpiresUnix - 60,
	}, service)
	must(t, err)
	order, err := sourceorder.VerifyOrder(document, command.Identity(pub))
	must(t, err)
	local := testSchedule()
	local.Enabled, local.IntervalSeconds, local.RetrySeconds, local.AttemptSeconds = false, 900, 60, seconds
	must(t, f.a.ConfigureSchedule(t.Context(), local))
	in := AssignmentInput{Format: AssignmentInputFormat, Service: order.Service, ConfigurationFile: path,
		MinimumMinutes: 15, Document: document, Expected: local}
	return &assignmentFixture{f, service, cfg, order, in}
}

func TestSourceAssignmentAttemptWindowBoundaries(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name                           string
		size, rejected, accepted, want int64
	}{
		{"small", 64 << 20, 660, 150, 600},
		{"large", (64 << 20) + 1, 601, 660, 660},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWindowAssignment(t, tc.size, tc.rejected)
			c := f.openControl(t)
			if _, err := c.ReviewAssignment(ctx, f.input); !errors.Is(err, ingress.ErrDenied) {
				t.Fatal("review accepted an ineligible local window", err)
			}
			f.rejectAssignment(t, c, f.input)
			changed := f.b
			changed.Profile.MaxSourceBytes++
			if other, err := OpenScheduleControl(ctx, changed); err == nil {
				other.Close()
				t.Fatal("changed profile reopened the signed source")
			}
			f.input.Expected.Revision++
			f.input.Expected.AttemptSeconds = tc.accepted
			must(t, c.Configure(ctx, f.input.Expected))
			inflated := f.input
			inflated.Expected.AttemptSeconds = 86400
			f.rejectAssignment(t, c, inflated)
			got, err := c.ApplyAssignment(ctx, f.input)
			must(t, err)
			cfg := got.Status.Config
			if cfg.AttemptSeconds != tc.want {
				t.Fatal("wrong delegated window", cfg.AttemptSeconds)
			}
			for _, seconds := range []int64{0, 540, 599, 601, 86399, 86401, 86460} {
				bad := cfg
				bad.AttemptSeconds = seconds
				if bad.valid() {
					t.Fatal("accepted invalid managed window", seconds)
				}
			}
		})
	}
}

func TestSourceAssignmentPreservesLocalAttemptWindow(t *testing.T) {
	ctx := t.Context()
	f := newWindowAssignment(t, (64<<20)+1, 86400)
	c := f.openControl(t)
	wrong := f.input
	wrong.Expected.AttemptSeconds = 600
	f.rejectAssignment(t, c, wrong)
	first, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	cfg := first.Status.Config
	if cfg.AttemptSeconds != 86400 || !cfg.Enabled || cfg.AssignmentUntilUnix != f.order.ExpiresUnix ||
		cfg.AssignmentUntilUnix >= cfg.AssignmentAppliedUnix+cfg.AttemptSeconds {
		t.Fatal("local window lost or assignment deadline extended")
	}
	f.reopen(t)
	c = f.openControl(t)
	again, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if again.Status != first.Status || !bytes.Equal(again.Receipt, first.Receipt) {
		t.Fatal("replay changed the local window or installation receipt")
	}
	f.rejectAssignment(t, c, wrong)

	paused := cfg
	paused.Enabled = false
	paused.Revision++
	altered := paused
	altered.AttemptSeconds = 660
	if err := c.Configure(ctx, altered); !errors.Is(err, ingress.ErrDenied) {
		t.Fatal("local pause changed the delegated window", err)
	}
	must(t, c.Configure(ctx, paused))
	next := f.order
	next.Revision++
	next.OperationID = storage.Hash([]byte("window policy renewal"))
	next.Enabled = false
	next.IntervalMinutes = 30
	next.IssuedUnix = time.Now().Unix()
	next.ExpiresUnix -= 60
	p := &policyReviewCase{
		assignmentFixture: f, c: c, candidate: f.policy, next: next,
		in: PolicyReviewInput{Format: PolicyReviewInputFormat, Service: next.Service, Expected: paused,
			MinimumMinutes: 15, PreviousFile: f.input.ConfigurationFile,
			ConfigurationFile: filepath.Join(f.base, "window-policy.json")},
	}
	p.candidate.Revision++
	p.in = p.withPolicy(t, p.candidate)
	p.next, err = sourceorder.VerifyOrder(p.in.Document, p.in.Service)
	must(t, err)
	approved := p.approved(t)
	tampered := approved
	tampered.Expected.AttemptSeconds = 600
	p.rejectBoth(t, tampered, approved.Approval)
	applied, err := c.ApplyPolicy(ctx, approved)
	must(t, err)
	if applied.Status.Phase != "PAUSED" || applied.Status.Config.AttemptSeconds != 86400 ||
		applied.Status.Config.IntervalSeconds != 1800 || applied.Status.Config.AssignmentUntilUnix != next.ExpiresUnix {
		t.Fatal("reviewed transition changed local limits or the approved pause")
	}
	replay, err := c.ApplyPolicy(ctx, approved)
	must(t, err)
	if replay.Status != applied.Status || !bytes.Equal(replay.Receipt, applied.Receipt) {
		t.Fatal("policy replay changed the schedule or receipt")
	}
	p.rejectApply(t, tampered)

	in := approved.assignment()
	in.Expected = applied.Status.Config
	resume := p.next
	resume.Enabled = true
	resume.Revision++
	resume.OperationID = storage.Hash([]byte("resume after window renewal"))
	resume.IssuedUnix = time.Now().Unix()
	in.Document, err = sourceorder.SignOrder(resume, f.service)
	must(t, err)
	active, err := c.ApplyAssignment(ctx, in)
	must(t, err)
	if !active.Status.Config.Enabled || active.Status.Config.AttemptSeconds != 86400 ||
		active.Status.Config.AssignmentUntilUnix != resume.ExpiresUnix {
		t.Fatal("resume lost the attempt window or changed the deadline")
	}
	in.Expected = active.Status.Config
	resume.Revision++
	resume.OperationID = storage.Hash([]byte("expired successor"))
	resume.IssuedUnix, resume.ExpiresUnix = f.grant.NotBefore, time.Now().Unix()-1
	in.Document, err = sourceorder.SignOrder(resume, f.service)
	must(t, err)
	f.rejectAssignment(t, c, in)
}
