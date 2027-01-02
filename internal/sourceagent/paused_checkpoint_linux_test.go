package sourceagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/recoverybundle"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// Interrupt only the schedule update. The receiver has already accepted the
// generation, and both the checkpoint and the new source head are durable.
func pausedCheckpointFixture(t *testing.T, withParent bool) (*assignmentFixture, SchedulePass) {
	t.Helper()
	ctx := t.Context()
	f := newAssignmentFixture(t)
	if withParent {
		must(t, f.a.Next(ctx))
		must(t, f.a.Run(ctx))
		must(t, os.WriteFile(filepath.Join(f.tree, "private.bin"), []byte("second generation"), 0600))
	}
	parent, err := f.a.load()
	must(t, err)
	pass := initialSchedulePass(t, f.fixture)
	pass.Sequence, pass.Generation = &parent.Sequence, parent.Generation
	f.a.Fault = func(point string) error {
		if point == "source-schedule-head-observed" {
			return errors.New("interrupted schedule update")
		}
		return nil
	}
	interrupted, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	f.a.Fault = nil
	head, err := f.a.load()
	must(t, err)
	checkpoint, err := capture.VerifyCheckpoint(head.Checkpoint, f.grant.Trust)
	must(t, err)
	if head.Phase != "COMPLETE" || head.Sequence != parent.Sequence+1 || head.Generation == parent.Generation ||
		interrupted.Phase != "RETRY_WAIT" || interrupted.LastSequence != parent.Sequence ||
		interrupted.LastGeneration != parent.Generation || interrupted.Operation != checkpoint.Operation ||
		interrupted.PassID != pass.PassID || interrupted.Attempts != 1 {
		t.Fatal("expected an accepted successor awaiting its schedule update")
	}
	paused := pass.Config
	paused.Enabled = false
	paused.Revision++
	must(t, f.a.ConfigureSchedule(ctx, paused))
	pass.Sequence, pass.Generation = &head.Sequence, head.Generation
	pass.Config, pass.ReconcileOnly = paused, true
	rejectSchedulePass(t, f.a, pass, ErrInvalid)

	// A replacement assignment can be installed before the interrupted
	// pass is reconciled. The owner then stops that assignment locally.
	f.input.Expected = paused
	c := f.openControl(t)
	installed, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	pass.Config = installed.Status.Config
	pass.Config.Enabled = false
	pass.Config.Revision++
	must(t, c.Configure(ctx, pass.Config))
	f.reopen(t)
	s, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if s.Config != pass.Config || s.Phase != "PAUSED" || s.Operation != checkpoint.Operation ||
		s.LastSequence != parent.Sequence || s.LastGeneration != parent.Generation ||
		s.PassID != pass.PassID || s.Attempts != interrupted.Attempts {
		t.Fatal("local pause lost the pending schedule update")
	}
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		t.Error("paused checkpoint reconciliation contacted the receiver")
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	f.registryMu.Unlock()
	return f, pass
}

func TestSourceSchedulePausedReconcilesCommittedHeadBeforePolicyReview(t *testing.T) {
	f, pass := pausedCheckpointFixture(t, true)
	ctx := t.Context()
	before, err := f.a.loadSchedule()
	must(t, err)
	raw, err := f.a.store.Read(sourceStateFile)
	must(t, err)
	head, err := f.a.load()
	must(t, err)
	ordinary := pass
	ordinary.ReconcileOnly = false
	rejectSchedulePass(t, f.a, ordinary, ErrInvalid)

	// Discard the response and restart. Readback, not a second run, must
	// establish that the exact held schedule has caught up.
	_, err = f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	f.reopen(t)
	after, err := f.a.loadSchedule()
	must(t, err)
	if after.Phase != "PAUSED" || after.Config != before.Config || after.Config.Enabled ||
		after.AssignmentOperation != before.AssignmentOperation || after.AssignmentPrevious != before.AssignmentPrevious ||
		after.LastSequence != head.Sequence || after.LastGeneration != head.Generation ||
		after.LastCompletedUnix != head.ObservedUnix || after.Operation != "" || after.PassID != pass.PassID ||
		after.Attempts != before.Attempts || after.NextUnix != max(pass.Config.StartUnix, head.ObservedUnix+pass.Config.IntervalSeconds) ||
		after.RetryUnix != 0 || after.ErrorCode != "" {
		t.Fatal("reconciliation changed the pause, assignment, history or attempt identity")
	}
	unchanged, err := f.a.store.Read(sourceStateFile)
	must(t, err)
	if !bytes.Equal(unchanged, raw) {
		t.Fatal("local reconciliation changed the signed source head")
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	ordinary.PassID = storage.Hash([]byte("fresh ordinary pass"))
	rejectSchedulePass(t, f.a, ordinary, ErrInvalid)
	f.reopen(t)
	status, err := f.a.ScheduleStatus(ctx)
	must(t, err)
	if status != after.ScheduleStatus {
		t.Fatal("reopening changed the reconciled schedule")
	}
	f.server.Close()
	must(t, os.Remove(filepath.Join(f.tree, "private.bin")))
	out := filepath.Join(f.base, "reconciled-restore")
	_, err = generation.RecoverMaterialized(ctx, f.replicaPath, status.LastGeneration, f.grant.Trust,
		f.owner, generation.RecoverySelection{}, out)
	must(t, err)
	got, err := os.ReadFile(filepath.Join(out, "private.bin"))
	must(t, err)
	if string(got) != "second generation" {
		t.Fatal("reconciled generation did not restore the accepted bytes")
	}
}

func TestSourceSchedulePausedRejectsUnrelatedCheckpoint(t *testing.T) {
	f, pass := pausedCheckpointFixture(t, true)
	ctx := t.Context()
	s, err := f.a.loadSchedule()
	must(t, err)
	head, err := f.a.load()
	must(t, err)
	other := storage.Hash([]byte("unrelated identity"))
	for name, change := range map[string]func(*SchedulePass){
		"profile":    func(p *SchedulePass) { p.Profile = other },
		"pass":       func(p *SchedulePass) { p.PassID = other },
		"revision":   func(p *SchedulePass) { p.Config.Revision++ },
		"assignment": func(p *SchedulePass) { p.Config.AssignmentDigest = other },
		"sequence":   func(p *SchedulePass) { p.Sequence = &s.LastSequence },
		"generation": func(p *SchedulePass) { p.Generation = other },
		"operation":  func(p *SchedulePass) { p.Operation = s.Operation },
	} {
		t.Run(name, func(t *testing.T) {
			bad := pass
			change(&bad)
			rejectSchedulePass(t, f.a, bad, ErrScheduleChanged)
		})
	}
	save := func(t *testing.T, record scheduleState) {
		t.Helper()
		must(t, f.a.store.WithLock(ctx, func() error { return f.a.saveSchedule(record) }))
	}
	for name, change := range map[string]func(*scheduleState){
		"missing operation": func(v *scheduleState) { v.Operation = "" },
		"wrong operation":   func(v *scheduleState) { v.Operation = other },
		"wrong parent":      func(v *scheduleState) { v.LastGeneration = other },
		"gap": func(v *scheduleState) {
			v.LastSequence, v.LastGeneration, v.LastCompletedUnix = 0, "", 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := s
			change(&bad)
			save(t, bad)
			defer save(t, s)
			rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
		})
	}
	// The writer signed both records, but this intent and its matching
	// schedule operation do not own the original checkpoint.
	intent, err := f.a.stateIntent(head)
	must(t, err)
	intent.Operation = other
	mixed := head
	mixed.Intent, err = ingress.SignIntent(intent, f.authority, f.b.Local.Owner, f.writer, time.Now())
	must(t, err)
	bad := s
	bad.Operation = other
	save(t, bad)
	must(t, f.a.save(mixed))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	save(t, s)
	must(t, f.a.save(head))

	cp, err := capture.VerifyCheckpoint(head.Checkpoint, f.grant.Trust)
	must(t, err)
	cp.Copies[0].Target = other
	mixed = head
	mixed.Checkpoint, err = json.Marshal(cp)
	must(t, err)
	must(t, f.a.save(mixed))
	rejectSchedulePass(t, f.a, pass, ErrInvalid)
	// Even a correctly signed checkpoint cannot attest a different copy.
	cp.Signature = nil
	unsigned, err := json.Marshal(cp)
	must(t, err)
	cp.Signature = ed25519.Sign(f.writer, unsigned)
	mixed.Checkpoint, err = json.Marshal(cp)
	must(t, err)
	must(t, f.a.save(mixed))
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
	must(t, f.a.save(head))
	// A later in-progress capture is never a completed successor.
	must(t, f.a.Next(ctx))
	pending, err := f.a.Status(ctx)
	must(t, err)
	if pending.Phase != "PREPARING" {
		t.Fatal("expected pending capture")
	}
	pass.Operation = pending.Operation
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePausedReconcilesExpiredAssignmentLocally(t *testing.T) {
	f, pass := pausedCheckpointFixture(t, false)
	ctx := t.Context()
	// Model an already expired installation without sleeping or changing
	// the system clock. Preserve the actual pass ID, operation and head.
	order := f.order
	order.IssuedUnix = f.grant.NotBefore
	order.ExpiresUnix = time.Now().Unix() - 1
	raw, err := sourceorder.SignOrder(order, f.service)
	must(t, err)
	enabled := assignmentSchedule(order, storage.Hash(raw), pass.Config.Revision-1, order.IssuedUnix+1)
	must(t, f.a.store.WithLock(ctx, func() error {
		s, err := f.a.loadSchedule()
		if err != nil {
			return err
		}
		s.configure(enabled, enabled.AssignmentAppliedUnix)
		return f.a.saveSchedule(s)
	}))
	pass.Config = enabled
	rejectSchedulePass(t, f.a, pass, ingress.ErrDenied)
	pass.Config.Enabled = false
	pass.Config.Revision++
	must(t, f.a.ConfigureSchedule(ctx, pass.Config))
	f.reopen(t)
	ordinary := pass
	ordinary.ReconcileOnly = false
	rejectSchedulePass(t, f.a, ordinary, ErrInvalid)
	status, err := f.a.RunSchedulePass(ctx, pass)
	must(t, err)
	if status.Config != pass.Config || status.Phase != "PAUSED" || status.LastSequence != 1 ||
		status.LastGeneration != pass.Generation || status.Operation != "" || status.PassID != pass.PassID ||
		status.Attempts != 1 || status.Config.AssignmentUntilUnix != order.ExpiresUnix {
		t.Fatal("accounting for a completed capture renewed or resumed an expired assignment")
	}
	rejectSchedulePass(t, f.a, pass, ErrScheduleChanged)
}

func TestSourceSchedulePausedRejectsFencedWriter(t *testing.T) {
	f, pass := pausedCheckpointFixture(t, false)
	ctx := t.Context()
	prior, err := f.a.load()
	must(t, err)
	owner, err := filekit.NewOwner()
	must(t, err)
	writer, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	maintenance, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("next repository")),
		Epoch: f.grant.Trust.Epoch + 1, Writer: writer, Maintenance: maintenance}
	preparation := recoverybundle.EpochPreparation{
		Format: recoverybundle.EpochPreparationFormat, State: "PREPARED", Actor: storage.Hash(f.b.Local.Owner),
		Operation: storage.Hash([]byte("next epoch")), Reason: "scheduled-rotation", CreatedUnix: time.Now().Unix(), Trust: trust,
		Prior: &recoverybundle.PriorEpoch{Domain: f.grant.Trust.Domain, Repository: f.grant.Trust.Repository,
			Epoch: f.grant.Trust.Epoch, Generation: prior.Generation, VerifiedUnix: prior.ObservedUnix,
			PackageSHA256: storage.Hash([]byte("prior synthetic package"))},
	}
	unsigned, err := json.Marshal(preparation)
	must(t, err)
	preparation.Signature = ed25519.Sign(f.ownerSigner, append([]byte(recoverybundle.EpochPreparationFormat+"\x00"), unsigned...))
	prepared, err := json.Marshal(preparation)
	must(t, err)
	next := newFixtureWithKeys(t, 1800, nil, &fixtureEpoch{owner: owner, trust: trust, writer: key})
	must(t, next.a.Next(ctx))
	must(t, next.a.Run(ctx))
	successor, err := next.a.Checkpoint(ctx)
	must(t, err)
	now := time.Now()
	fence, err := SignWriterFence(WriterFence{
		Format: WriterFenceFormat, Operation: storage.Hash([]byte("stop previous writer")),
		Source: f.grant.Source, Profile: f.grant.Profile, PreviousCheckpoint: storage.Hash(prior.Checkpoint),
		Preparation: prepared, SuccessorCheckpoint: successor, RestoreEvidence: storage.Hash([]byte("synthetic restore evidence")),
		NotBefore: now.Unix() - 1, ExpiresUnix: now.Add(time.Hour).Unix(),
	}, f.ownerSigner, now)
	must(t, err)
	_, err = f.a.FenceWriter(ctx, fence)
	must(t, err)
	f.reopen(t)
	rejectSchedulePass(t, f.a, pass, ErrWriterFenced)
}

func TestSourceSchedulePausedReviewWaitsForLocalCheckpoint(t *testing.T) {
	f, pass := pausedCheckpointFixture(t, false)
	cfg := f.policy
	cfg.Revision++
	cfg.ExpiresUnix -= 10
	order := f.order
	order.Revision++
	order.Enabled = false
	order.OperationID = storage.Hash([]byte("paused after accepted checkpoint"))
	order.IssuedUnix = time.Now().Unix()
	order.ExpiresUnix = cfg.ExpiresUnix
	p := &policyReviewCase{assignmentFixture: f, c: f.openControl(t), candidate: cfg, next: order}
	p.in = PolicyReviewInput{
		Format: PolicyReviewInputFormat, Service: f.input.Service, PreviousFile: f.input.ConfigurationFile,
		ConfigurationFile: filepath.Join(f.base, "candidate-held.json"), MinimumMinutes: f.input.MinimumMinutes, Expected: pass.Config,
	}
	p.in = p.withPolicy(t, cfg)
	var err error
	p.next, err = sourceorder.VerifyOrder(p.in.Document, p.in.Service)
	must(t, err)
	check := p.unchanged(t)
	// An unsettled operation is an admission denial. This check comes
	// before the separate stale-generation comparison.
	if preview, err := p.c.ReviewPolicy(t.Context(), p.in); !errors.Is(err, ingress.ErrDenied) || preview != (PolicyReview{}) {
		t.Fatal("expected an empty review and a denial for pending work", err)
	}
	check()
	status, err := f.a.RunSchedulePass(t.Context(), pass)
	must(t, err)
	result, err := p.c.ApplyPolicy(t.Context(), p.approved(t))
	must(t, err)
	if result.Status.Phase != "PAUSED" || result.Status.Config.Enabled || result.Status.Config.AssignmentPolicy != p.next.ConfigurationDigest ||
		result.Status.LastSequence != 1 || result.Status.LastGeneration != pass.Generation || result.Status.PassID != pass.PassID ||
		result.Status.LastCompletedUnix != status.LastCompletedUnix || result.Status.Attempts != status.Attempts || result.Status.Operation != "" {
		t.Fatal("review after local reconciliation lost the accepted generation")
	}
}
