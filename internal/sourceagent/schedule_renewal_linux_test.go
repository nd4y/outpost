package sourceagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func scheduleRenewalFiles(t *testing.T, f *assignmentFixture, previous control.Config, grant ingress.Authority) (ScheduleRenewalInput, control.Config) {
	t.Helper()
	in := ScheduleRenewalInput{
		Format: ScheduleRenewalInputFormat, AuthorityFile: filepath.Join(f.base, "candidate.json"),
		PreviousPolicyFile: f.input.ConfigurationFile, PolicyFile: filepath.Join(f.base, "next-policy.json"),
	}
	authority, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(in.AuthorityFile, authority, 0600))
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, previous)
	next := previous
	next.Revision, next.NotBefore, next.ExpiresUnix = grant.Revision, grant.NotBefore, grant.ExpiresUnix
	next.Ingress = []json.RawMessage{authority}
	saveRenewalPolicy(t, f, in.PolicyFile, next)
	return in, next
}

func saveRenewalPolicy(t *testing.T, f *assignmentFixture, path string, cfg control.Config) []byte {
	t.Helper()
	raw, err := control.Sign(cfg, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(path, raw, 0600))
	return raw
}

func TestSourceScheduleRenewalPreservesCheckpointAndReopens(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	head, err := f.a.load()
	must(t, err)
	cp, err := capture.VerifyCheckpoint(head.Checkpoint, f.grant.Trust)
	must(t, err)
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	saved, err := f.a.store.Read("schedule.json")
	must(t, err)
	grant := f.grant
	grant.Revision, grant.ExpiresUnix = 2, grant.ExpiresUnix+600
	// The receipt belongs to the original intent only. Its verification
	// time is deliberately outside the candidate's validity window.
	grant.NotBefore = cp.Receipt.VerifiedAt + 1
	time.Sleep(time.Until(time.Unix(grant.NotBefore, 0)))
	in, next := scheduleRenewalFiles(t, f, f.policy, grant)
	before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	review, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	nextRaw, err := os.ReadFile(in.PolicyFile)
	must(t, err)
	if review.Format != "outpost-source-schedule-renewal-review-1" || review.Schedule != f.input.Expected ||
		review.PreviousPolicy != f.order.ConfigurationDigest || review.Policy != storage.Hash(nextRaw) ||
		review.PolicyRevision != next.Revision || review.PolicyExpiresUnix != next.ExpiresUnix ||
		review.CurrentDigest != storage.Hash(f.authority) || review.AnchorDigest != review.CurrentDigest ||
		review.CandidateDigest != storage.Hash(next.Ingress[0]) || review.CandidateNotBefore <= cp.Receipt.VerifiedAt ||
		review.Phase != "COMPLETE" || review.Sequence != 1 || review.Generation != head.Generation ||
		review.Applied || !storage.ID(review.Approval) {
		t.Fatal("incorrect scheduled renewal review")
	}
	after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("preview modified the source runtime")
	}
	installed, err := ApplyScheduleRenewal(ctx, f.b, in, review.Approval)
	must(t, err)
	f.reopen(t)
	before, _ = unavailableCacheSnapshot(t, f.b.Local.Directory)
	recovered, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if !installed.Applied || installed.Approval != "" || installed.CurrentDigest != review.CandidateDigest ||
		installed.CurrentRevision != 2 || recovered != installed {
		t.Fatal("could not recover an applied renewal after restart")
	}
	if _, err := ApplyScheduleRenewal(ctx, f.b, in, review.Approval); !errors.Is(err, ingress.ErrConflict) {
		t.Fatal("replayed consumed approval")
	}
	after, _ = unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("readback or replay changed local state")
	}
	paused, err := f.a.loadSchedule()
	must(t, err)
	stale := paused
	stale.LastSequence, stale.LastGeneration, stale.LastCompletedUnix = 0, "", 0
	stale.Operation = cp.Operation
	must(t, f.a.saveSchedule(stale))
	if _, err := PreviewScheduleRenewal(ctx, f.b, in); !errors.Is(err, ErrScheduleChanged) {
		t.Fatal("accepted the original receipt as a new scheduled capture")
	}
	must(t, f.a.store.Write("schedule.json", saved))

	grant.Revision++
	grant.ExpiresUnix += 600
	in, later := scheduleRenewalFiles(t, f, next, grant)
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, f.policy)
	if _, err := PreviewScheduleRenewal(ctx, f.b, in); err == nil {
		t.Fatal("used the bootstrap policy instead of the current installed grant")
	}
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, next)
	second, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if second.CurrentDigest != installed.CurrentDigest || second.PreviousPolicy != installed.Policy || second.AnchorDigest != review.AnchorDigest {
		t.Fatal("second renewal lost the current policy or anchor")
	}
	_, err = ApplyScheduleRenewal(ctx, f.b, in, second.Approval)
	must(t, err)
	f.reopen(t)
	got, err := f.a.load()
	must(t, err)
	kept, err := f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(saved, kept) || !bytes.Equal(got.Checkpoint, head.Checkpoint) || !bytes.Equal(got.Intent, head.Intent) ||
		!bytes.Equal(got.IntentAuthority, f.authority) || !bytes.Equal(got.Authority, later.Ingress[0]) ||
		!maps.Equal(got.Previous, head.Previous) {
		t.Fatal("renewal changed the schedule or the original signed evidence")
	}
	cfg := f.input.Expected
	cfg.Revision++
	cfg.Enabled = true
	must(t, f.a.ConfigureSchedule(ctx, cfg))
	check := func(phase string) {
		t.Helper()
		r, err := PreviewScheduleRenewal(ctx, f.b, in)
		must(t, err)
		if !r.Applied || r.Approval != "" || r.Schedule != cfg || r.Phase != phase || r.CurrentRevision != 3 {
			t.Fatal("lost installed grant after explicit resume")
		}
	}
	check("COMPLETE")
	must(t, f.a.Next(ctx))
	check("PREPARING")
	stop := errors.New("stop before transfer")
	f.a.Fault = func(p string) error {
		if p == "source-agent-active-durable" {
			return stop
		}
		return nil
	}
	if err := f.a.Run(ctx); !errors.Is(err, stop) {
		t.Fatal("missing active capture fence", err)
	}
	check("ACTIVE")
	grant.Revision++
	grant.ExpiresUnix += 600
	in, _ = scheduleRenewalFiles(t, f, later, grant)
	cfg.Revision++
	cfg.Enabled = false
	must(t, f.a.ConfigureSchedule(ctx, cfg))
	if _, err := PreviewScheduleRenewal(ctx, f.b, in); err == nil {
		t.Fatal("accepted a new renewal during an unfinished capture")
	}
}

func TestSourceScheduleRenewalReadbackAfterInterruptedPass(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	g := f.grant
	g.Revision++
	g.ExpiresUnix += 600
	in, next := scheduleRenewalFiles(t, f, f.policy, g)
	review, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	_, err = ApplyScheduleRenewal(ctx, f.b, in, review.Approval)
	must(t, err)
	f.reopen(t)
	registry, err := ingress.OpenRegistry(ctx, ingress.RegistryOptions{
		Directory: filepath.Join(f.base, "renewed-registry"), Authority: next.Ingress[0], Owner: f.b.Local.Owner,
		Replica: f.replica, Certificate: f.destination, Roots: f.roots, Limits: sourceFixtureLimits, Initialize: true,
	})
	must(t, err)
	defer registry.Close()
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, req *http.Request) bool { registry.ServeHTTP(w, req); return true }
	f.registryMu.Unlock()
	cfg := review.Schedule
	cfg.Revision++
	cfg.Enabled = true
	must(t, f.a.ConfigureSchedule(ctx, cfg))
	pass := SchedulePass{Format: SchedulePassFormat, Profile: g.Profile, Config: cfg, PassID: storage.Hash([]byte("pass")), Sequence: new(uint64)}
	f.a.Fault = func(p string) error {
		if p == "source-schedule-head-observed" {
			return errors.New("stop before schedule update")
		}
		return nil
	}
	status, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if status.LastSequence != 0 || status.Operation == "" || status.Phase != "RETRY_WAIT" {
		t.Fatal("did not interrupt schedule update")
	}
	f.reopen(t)
	r, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if !r.Applied || r.Approval != "" || r.Phase != "COMPLETE" || r.Sequence != 1 {
		t.Fatal("could not reopen an installation after losing its schedule update")
	}
	pass.ReconcileOnly, pass.Sequence, pass.Generation = true, &r.Sequence, r.Generation
	status, err = f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if status.Attempts != 1 || status.LastGeneration != r.Generation || status.Operation != "" {
		t.Fatal("expected local reconciliation of exactly one capture")
	}
}

func TestSourceScheduleRenewalExpiredAnchor(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	b := f.b
	b.Local.Directory = filepath.Join(b.Local.Volume.Root, "scheduled")
	b.AuthorityFile = filepath.Join(f.base, "expired.json")
	g := f.grant
	g.ExpiresUnix = time.Now().Unix() - 1
	g.NotBefore = g.ExpiresUnix - 600
	anchor, err := ingress.SignAuthority(g, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(b.AuthorityFile, anchor, 0600))
	old := f.policy
	old.NotBefore, old.ExpiresUnix = g.NotBefore, g.ExpiresUnix
	old.Ingress = []json.RawMessage{anchor}
	a, err := Open(ctx, b, true)
	must(t, err)
	defer a.Close()
	must(t, a.ConfigureSchedule(ctx, f.input.Expected))
	g = f.grant
	g.Revision++
	in, _ := scheduleRenewalFiles(t, f, old, g)
	r, err := PreviewScheduleRenewal(ctx, b, in)
	must(t, err)
	if r.Phase != "IDLE" || r.CurrentDigest != storage.Hash(anchor) || r.CurrentExpiresUnix != old.ExpiresUnix || r.Applied {
		t.Fatal("did not review the expired local anchor")
	}
	installed, err := ApplyScheduleRenewal(ctx, b, in, r.Approval)
	must(t, err)
	current, err := os.ReadFile(b.AuthorityFile)
	must(t, err)
	if !bytes.Equal(current, anchor) || !installed.Applied || installed.Schedule.Enabled || installed.Sequence != 0 {
		t.Fatal("renewal modified the bootstrap or started a capture")
	}
}

func TestSourceScheduleRenewalRejectsPolicyChanges(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	g := f.grant
	g.Revision++
	g.ExpiresUnix += 600
	in, next := scheduleRenewalFiles(t, f, f.policy, g)
	r, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	noApply := func(input ScheduleRenewalInput, approval string) {
		t.Helper()
		if got, err := ApplyScheduleRenewal(ctx, f.b, input, approval); err == nil || got != (ScheduleRenewal{}) {
			t.Fatal("accepted altered renewal")
		}
	}
	reject := func(input ScheduleRenewalInput) {
		t.Helper()
		if got, err := PreviewScheduleRenewal(ctx, f.b, input); err == nil || got != (ScheduleRenewal{}) {
			t.Fatal("accepted invalid preview")
		}
		noApply(input, r.Approval)
	}
	before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	noApply(in, "")
	noApply(in, storage.Hash([]byte("another proposal")))
	bad := in
	bad.Format = ManualRenewalFormat
	reject(bad)
	bad = in
	bad.PreviousPolicyFile = filepath.Base(bad.PreviousPolicyFile)
	reject(bad)
	for _, path := range []string{in.PolicyFile, in.PreviousPolicyFile, in.AuthorityFile} {
		must(t, os.Chmod(path, 0644))
		reject(in)
		must(t, os.Chmod(path, 0600))
	}
	must(t, os.WriteFile(in.PreviousPolicyFile, []byte("{}"), 0600))
	reject(in)
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, f.policy)
	changed := next
	changed.Limits.Parallel++
	saveRenewalPolicy(t, f, in.PolicyFile, changed)
	reject(in)
	changed = next
	changed.Domains = append([]control.Domain(nil), next.Domains...)
	changed.Domains[0].OfflineUntilUnix = f.policy.ExpiresUnix
	saveRenewalPolicy(t, f, in.PolicyFile, changed)
	reject(in)
	changed = next
	changed.NotBefore = time.Now().Unix() + 60
	saveRenewalPolicy(t, f, in.PolicyFile, changed)
	reject(in)
	changed = next
	changed.ExpiresUnix = f.policy.ExpiresUnix
	saveRenewalPolicy(t, f, in.PolicyFile, changed)
	reject(in)
	changed = next
	changed.Revision++
	saveRenewalPolicy(t, f, in.PolicyFile, changed)
	other, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if other.Approval == r.Approval {
		t.Fatal("candidate policy was not pinned")
	}
	noApply(in, r.Approval)
	raw := saveRenewalPolicy(t, f, in.PolicyFile, next)
	var forged control.Config
	must(t, json.Unmarshal(raw, &forged))
	forged.Signature[0] ^= 1
	raw, err = json.Marshal(forged)
	must(t, err)
	must(t, os.WriteFile(in.PolicyFile, raw, 0600))
	reject(in)
	saveRenewalPolicy(t, f, in.PolicyFile, next)
	changed = f.policy
	changed.ExpiresUnix--
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, changed)
	other, err = PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if other.Approval == r.Approval {
		t.Fatal("previous policy was not pinned")
	}
	noApply(in, r.Approval)
	changed = f.policy
	changed.Revision = next.Revision
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, changed)
	reject(in)
	saveRenewalPolicy(t, f, in.PreviousPolicyFile, f.policy)
	must(t, os.WriteFile(in.AuthorityFile, renewedAuthority(t, f.fixture, 3), 0600))
	reject(in)
	g.MaxBytes--
	in, _ = scheduleRenewalFiles(t, f, f.policy, g)
	reject(in)
	g.MaxBytes++
	g.NotBefore--
	in, _ = scheduleRenewalFiles(t, f, f.policy, g)
	reject(in)
	after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("rejected proposals changed the runtime")
	}
}

func TestSourceScheduleRenewalRequiresQuietLocalSchedule(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	g := f.grant
	g.Revision++
	g.ExpiresUnix += 600
	in, _ := scheduleRenewalFiles(t, f, f.policy, g)
	if _, err := PreviewScheduleRenewal(ctx, f.b, in); err == nil {
		t.Fatal("missing local schedule accepted")
	}
	must(t, f.a.ConfigureSchedule(ctx, f.input.Expected))
	r, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	reject := func() error {
		t.Helper()
		if _, err := PreviewScheduleRenewal(ctx, f.b, in); err == nil {
			t.Fatal("busy or nonlocal schedule accepted")
		}
		if _, err := ApplyScheduleRenewal(ctx, f.b, in, r.Approval); err == nil {
			t.Fatal("replaced a grant under a busy or nonlocal schedule")
		}
		return nil
	}
	scheduler, err := statefile.OpenAt(f.a.root, "scheduler", 4096, false)
	must(t, err)
	defer scheduler.Close()
	for _, store := range []*statefile.Store{scheduler, f.a.lease, f.a.store} {
		must(t, store.WithLock(ctx, reject))
	}
	paused, err := f.a.loadSchedule()
	must(t, err)
	for _, change := range []func(*scheduleState){
		func(s *scheduleState) { s.Phase = "READY"; s.Config.Enabled = true },
		func(s *scheduleState) { s.Phase = "RUNNING" },
		func(s *scheduleState) { s.ErrorCode = "TIMEOUT" },
		func(s *scheduleState) { s.RetryUnix = s.NextUnix },
		func(s *scheduleState) { s.Operation = storage.Hash([]byte("pending")) },
		func(s *scheduleState) {
			s.LastSequence = 1
			s.LastGeneration = storage.Hash([]byte("other"))
			s.LastCompletedUnix = s.UpdatedUnix
		},
		func(s *scheduleState) {
			s.Config.RelayAuthorityFile = in.AuthorityFile
			s.Config.RelayAuthoritySHA256 = r.CandidateDigest
		},
	} {
		bad := paused
		change(&bad)
		must(t, f.a.saveSchedule(bad))
		must(t, reject())
	}
	// The same visible configuration with a different signed attempt count
	// cannot reuse the original approval.
	changed := paused
	changed.Attempts++
	must(t, f.a.saveSchedule(changed))
	again, err := PreviewScheduleRenewal(ctx, f.b, in)
	must(t, err)
	if again.Schedule != r.Schedule || again.Approval == r.Approval {
		t.Fatal("approval did not bind signed schedule history")
	}
	if _, err := ApplyScheduleRenewal(ctx, f.b, in, r.Approval); !errors.Is(err, ingress.ErrConflict) {
		t.Fatal("approved a different signed history")
	}
	c := f.openControl(t)
	assignment, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	if len(assignment.Receipt) == 0 {
		t.Fatal("missing central assignment")
	}
	status, err := c.Status(ctx)
	must(t, err)
	pause := status.Config
	pause.Enabled = false
	pause.Revision++
	must(t, c.Configure(ctx, pause))
	must(t, reject())
}
