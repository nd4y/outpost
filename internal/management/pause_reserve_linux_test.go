package management

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

// Batch the historical renewals into one signed write. Each has a distinct
// owner-signed document, operation, request digest and audit position.
func fillPauseHistory(t *testing.T, f *fixture) uint64 {
	t.Helper()
	var revision uint64
	must(t, f.r.store.WithLock(context.Background(), func() error {
		s, err := f.r.load()
		if err != nil {
			return err
		}
		for registryIntentCount(s) < maxOperations {
			expected := f.e.Revision
			f.e.Revision++
			raw, err := SignEnrollment(f.e, f.owner)
			if err != nil {
				return err
			}
			operation := id("renew-" + strconv.FormatUint(f.e.Revision, 10))
			digest := configDigest(struct {
				Actor, Operation, Reason string
				Document                 []byte
				Expected                 uint64
			}{f.p.Actor, operation, "POLICY_CHANGE", raw, expected})
			result := storage.Hash(raw)
			s.Operations[operation] = enrollmentOperation{
				Receipt: Receipt{Format: "outpost-management-receipt-1", Operation: operation, State: "COMPLETE",
					RequestDigest: digest, ResultDigest: result, ObservedUnix: s.ObservedUnix},
				Audit: Audit{Sequence: s.Revision + 1, Actor: f.p.Actor, Tenant: f.e.Tenant, Operation: operation,
					Action: "ENROLL", Reason: "POLICY_CHANGE", State: "COMPLETE", RequestDigest: digest,
					ResultDigest: result, ObservedUnix: s.ObservedUnix},
				Document: raw, Expected: expected,
			}
			s.Enrollments[f.e.Node] = raw
			s.Revision += 2
		}
		revision = s.Revision
		s.Revision-- // save advances the final revision.
		return f.r.save(s)
	}))
	return revision
}

func TestManagementPauseReserveJournalRecoveryAndAudit(t *testing.T) {
	ctx := context.Background()
	f := newJournalFixture(t, true)
	_, pause, node := commandFixture(t, f)
	before := fillPauseHistory(t, f)
	f.reopen(t)
	admit := func(p Principal, req command.Request) (Receipt, error) {
		return f.r.AdmitCommand(ctx, p, f.e.Tenant, f.e.Node, req)
	}
	resume := pause
	resume.Kind = "resume"
	if _, err := admit(f.p, resume); !errors.Is(err, ErrCapacity) {
		t.Fatal("resume consumed emergency capacity", err)
	}
	other := f.p
	other.Scopes = []Scope{{f.e.Tenant, id("second-domain")}}
	if _, err := admit(other, pause); !errors.Is(err, ErrDenied) {
		t.Fatal("out-of-scope pause", err)
	}
	stale := pause
	stale.ExpectedRevision++
	if _, err := admit(f.p, stale); !errors.Is(err, ErrConflict) {
		t.Fatal("stale policy admitted", err)
	}
	// Interrupt the first excess intent after its journal copy, before
	// updating the anchor and primary. Repair must accept both revisions.
	f.r.Fault = interruptAt("management-registry-copy-durable")
	if _, err := admit(f.p, pause); err == nil {
		t.Fatal("missing journal interruption")
	}
	must(t, f.r.Close())
	var err error
	f.r, err = RecoverRegistry(ctx, f.options)
	must(t, err)
	if _, err = admit(f.p, resume); !errors.Is(err, ErrConflict) {
		t.Fatal("recovered pause rebound to resume", err)
	}
	receipt, err := admit(f.p, pause)
	must(t, err)
	queued, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 32)
	must(t, err)
	if receipt.State != "ADMITTED" || len(queued) != 1 || queued[0].Sequence != before+1 {
		t.Fatal("lost, duplicated or renumbered intent")
	}
	ack := commandAck(t, f, queued[0].Document)
	confirm := func() (Receipt, error) {
		return f.r.AcknowledgeCommand(ctx, node, f.e.Tenant, f.e.Node, pause.Operation, ack)
	}
	done, err := confirm()
	must(t, err)
	f.reopen(t)
	again, err := confirm()
	must(t, err)
	if done.State != "COMPLETE" || done.ResultDigest != storage.Hash(ack) || again != done {
		t.Fatal("acknowledgement lost or changed")
	}
	audit, revision, err := f.r.Audit(ctx, f.p, f.e.Tenant, before, 2)
	must(t, err)
	if revision != before+3 || len(audit) != 1 || audit[0].Action != "COMMAND_PAUSE" ||
		audit[0].Operation != pause.Operation || audit[0].State != "COMPLETE" || audit[0].ResultDigest != done.ResultDigest {
		t.Fatal("unexpected writes or incomplete pause audit")
	}
	raw, trust, _ := snapshotBytes(t, f)
	view, err := InspectSnapshot(ctx, bytes.NewReader(raw), trust, 8<<20)
	must(t, err)
	if len(view.Audit) != maxOperations+1 || view.Audit[maxOperations] != audit[0] || !slices.Contains(view.Receipts, done) {
		t.Fatal("snapshot omitted the acknowledged pause")
	}
}

func TestManagementPauseReserveHistoryBounds(t *testing.T) {
	f := newFixture(t)
	_, resume, _ := commandFixture(t, f)
	resume.Kind = "resume"
	ctx := context.Background()
	f.r.Fault = interruptAt("management-command-intent-durable")
	if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, resume); err == nil {
		t.Fatal("missing interruption")
	}
	f.r.Fault = nil
	input := resolutionInput(t, f, resume.Operation)
	_, err := f.r.ResolveUnpublished(ctx, f.p, f.e.Tenant, resume.Operation, input)
	must(t, err)
	s, err := f.r.load()
	must(t, err)
	// Exercise the two linked history validators in memory without a
	// separate request file and registry write for each abandoned intent.
	addAbandoned := func(kind string) string {
		request := resume
		request.Operation = id("intent-" + strconv.FormatUint(s.Revision, 10))
		request.Kind = kind
		op := s.CommandOperations[resume.Operation]
		op.Request = request.Digest()
		if kind == "pause" {
			op.Audit.Action = "COMMAND_PAUSE"
		}
		digest := commandRequestDigest(f.p, f.e.Node, request)
		op.Receipt.RequestDigest, op.Audit.RequestDigest = digest, digest
		op.Receipt.Operation, op.Audit.Operation = request.Operation, request.Operation
		op.Audit.Sequence = s.Revision + 1
		s.CommandOperations[request.Operation] = op

		closeRequest := ResolveRequest{id("close-" + request.Operation), digest, input.Reason}
		v := s.Resolutions[resume.Operation]
		v.Target, v.TargetDigest = request.Operation, digest
		v.Receipt.Operation, v.Audit.Operation = closeRequest.Operation, closeRequest.Operation
		v.Receipt.RequestDigest = resolveDigest(f.p.Actor, f.e.Tenant, request.Operation, closeRequest)
		v.Receipt.ResultDigest = resolutionResult(request.Operation, digest, v.Domains)
		v.Audit.RequestDigest, v.Audit.ResultDigest = v.Receipt.RequestDigest, v.Receipt.ResultDigest
		v.Audit.Sequence = s.Revision + 2
		s.Resolutions[request.Operation] = v
		s.Revision += 2
		return request.Operation
	}
	for registryIntentCount(s) < maxOperations {
		addAbandoned("resume")
	}
	must(t, f.r.validateCommandState(s))
	first := addAbandoned("pause")
	pause := s.CommandOperations[first]
	must(t, f.r.validateCommandState(s))
	for _, action := range []string{"COMMAND_RESUME", "COMMAND_pause"} {
		changed := pause
		changed.Audit.Action = action
		s.CommandOperations[first] = changed
		if !errors.Is(f.r.validateCommandState(s), ErrInvalid) {
			t.Fatal("non-pause counted toward reserve", action)
		}
	}
	s.CommandOperations[first] = pause
	for registryIntentCount(s) < maxOperations+command.EmergencyPauseSlots {
		addAbandoned("pause")
	}
	must(t, f.r.validateCommandState(s))
	must(t, f.r.validateResolutions(s))
	addAbandoned("pause")
	if !errors.Is(f.r.validateCommandState(s), ErrInvalid) {
		t.Fatal("accepted more than the emergency history limit")
	}
}

func TestManagementPauseReserveSnapshotRejectsRelabeledResume(t *testing.T) {
	f := newJournalFixture(t, true)
	_, req, _ := commandFixture(t, f)
	req.Kind = "resume"
	ctx := context.Background()
	_, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, req)
	must(t, err)
	s, err := f.r.load()
	must(t, err)
	op := s.CommandOperations[req.Operation]
	op.Audit.Action = "COMMAND_PAUSE"
	s.CommandOperations[req.Operation] = op
	for _, ref := range snapshotRefs(s) {
		if ref.kind == "request" || ref.kind == "envelope" {
			raw, err := snapshotRead(f.r.root, ref)
			must(t, err)
			if !errors.Is(checkSnapshotDependency(s, ref, raw), ErrInvalid) {
				t.Fatal("accepted relabeled command", ref.kind)
			}
		}
	}
	if !errors.Is(f.r.verifyRegistryDependencies(ctx, s), ErrRegistryJournal) {
		t.Fatal("journal repair accepted the relabeled request")
	}
}
