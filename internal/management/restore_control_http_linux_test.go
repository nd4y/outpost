package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func TestRestoreControlHTTPNeverWidensSelectors(t *testing.T) {
	h := newHTTPFixture(t)
	// Positive controls commit signed state to disk before replying. Use a
	// bounded durable-write window so those controls test actual delivery.
	h.handler.(*httpService).timeout = 10 * time.Second
	h.owner.Timeout = 12 * time.Second
	_, input, node := commandFixture(t, h.f)
	path := h.base() + "/commands"
	payload, err := json.Marshal(input)
	must(t, err)
	add := func(s string) json.RawMessage {
		return json.RawMessage(string(payload[:len(payload)-1]) + "," + s + "}")
	}
	target := `"restoreOperationId":"` + id("original") + `"`
	digest := `"restoreEnvelopeDigest":"` + id("envelope") + `"`
	both := target + "," + digest
	for _, extra := range []string{
		`"job":null`, `"job":""`, `"Job":""`, `"Job":"` + id("a") + `"`,
		`"restoreOperationId":null`, `"restoreEnvelopeDigest":null`,
		`"restoreOperationId":"","restoreEnvelopeDigest":""`,
		`"restoreOperationId":null,"restoreEnvelopeDigest":null`,
		target, digest, target + `,"restoreEnvelopeDigest":null`, digest + `,"restoreOperationId":null`,
		both + "," + target, both + "," + digest, both + `,"RestoreOperationId":null`,
		`"RestoreOperationId":"` + id("original") + `",` + digest,
		`"RestoreEnvelopeDigest":"` + id("envelope") + `",` + target,
		both + `,"job":""`, both + `,"generation":null`, both + `,"preset":""`,
		both + `,"versions":[]`, both + `,"maintenancePermit":""`, both + `,"retentionGrant":null`,
		both + `,"Kind":"resume"`, both + `,"kind":"resume"`,
	} {
		if status, _ := h.request(t, h.owner, "POST", path, add(extra)); status != http.StatusBadRequest {
			t.Fatalf("malformed selector %s returned %d", extra, status)
		}
	}
	queued, _, err := h.f.r.Commands(context.Background(), node, h.f.e.Tenant, h.f.e.Node, 0, 16)
	must(t, err)
	if len(queued) != 0 {
		t.Fatal("a malformed selector created a domain command")
	}
	if status, _ := h.request(t, h.owner, "POST", path, input); status != http.StatusAccepted {
		t.Fatal("domain pause no longer works", status)
	}
	domainOperation := input.Operation
	input.Operation, input.Job = id("transfer-control"), id("transfer")
	if status, _ := h.request(t, h.owner, "POST", path, input); status != http.StatusAccepted {
		t.Fatal("job pause no longer works", status)
	}
	queued, _, err = h.f.r.Commands(context.Background(), node, h.f.e.Tenant, h.f.e.Node, 0, 16)
	must(t, err)
	want := map[string]string{domainOperation: "", input.Operation: input.Job}
	for _, queuedControl := range queued {
		env, _, err := command.VerifyEnvelope(queuedControl.Document, h.f.options.Owner)
		must(t, err)
		req := env.Request
		job, ok := want[req.Operation]
		if !ok || req.Kind != "pause" || req.Job != job || req.RestoreOperation != "" || req.RestoreEnvelopeDigest != "" {
			t.Fatal("positive control changed scope at delivery")
		}
		delete(want, req.Operation)
	}
	if len(want) != 0 {
		t.Fatal("accepted control missing from queue")
	}
}

func restoreControlSetup(t *testing.T, f *fixture) (command.Request, Principal, []byte, Report) {
	t.Helper()
	ctx := context.Background()
	_, input, node := commandFixture(t, f)
	original := input
	original.Kind, original.Operation = "restore", id("original")
	original.Generation, original.Preset = id("generation"), id("preset")
	_, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, original)
	must(t, err)
	queued, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 16)
	must(t, err)
	if len(queued) != 1 {
		t.Fatal("expected the original restore")
	}
	raw := queued[0].Document
	input.RestoreOperation, input.RestoreEnvelopeDigest = original.Operation, storage.Hash(raw)
	now := time.Now().Unix()
	report := completeObservationReport(f, 1, input.ExpectedRevision, now)
	report.Format, report.ExternalState = RestoreControlReportFormat, "OBSERVED"
	report.Commands = []CommandObservation{{
		Operation: original.Operation, EnvelopeDigest: storage.Hash(raw), Kind: "restore",
		Generation: original.Generation, Phase: "RUNNING", StartedUnix: now, Attempts: 1, CleanupPending: true, RestoreControl: "AVAILABLE",
	}}
	return input, node, raw, report
}

func TestRestoreControlHTTPSRequiresCurrentMatchingEvidence(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	f := h.f
	ctx := context.Background()
	input, node, raw, report := restoreControlSetup(t, f)
	post := func(client *http.Client, value command.Request, want int) []byte {
		t.Helper()
		status, body := h.request(t, client, "POST", h.base()+"/commands", value)
		if status != want {
			t.Fatalf("control returned %d, want %d: %s", status, want, body)
		}
		return body
	}
	post(h.owner, input, 404)
	for _, client := range []*http.Client{h.viewer, h.recovery} {
		post(client, input, 403)
	}
	// Prior report formats and stale or mismatched samples cannot supply
	// positive evidence for a new control.
	publish := func(edit func(*Report)) {
		t.Helper()
		r := report
		r.Generations = append([]Generation(nil), report.Generations...)
		r.Commands = append([]CommandObservation(nil), report.Commands...)
		edit(&r)
		acceptCompleteObservationReport(t, f, r)
		report.Sequence++
	}
	publish(func(r *Report) {
		r.ObservedUnix -= 90
		r.Commands[0].StartedUnix, r.Generations[0].CreatedUnix = r.ObservedUnix, r.ObservedUnix-1
	})
	post(h.operator, input, 409)
	for _, change := range []func(*Report){
		func(r *Report) {
			r.Format, r.Commands[0].RestoreControl = ExternalAuditReportFormat, ""
			r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 1)
		},
		func(r *Report) { r.Commands[0].StartedUnix -= 90 },
		func(r *Report) { r.ConfigurationRevision++ },
		func(r *Report) { r.Commands[0].Generation = id("other generation") },
		func(r *Report) { r.Commands[0].Operation = id("other command") },
		func(r *Report) { r.Commands[0].EnvelopeDigest = id("other envelope") },
		func(r *Report) { r.Commands[0].RestoreControl = "LOCKED" },
		func(r *Report) { r.Commands[0].RestoreControl = "PAUSING" },
		func(r *Report) { r.Commands[0].RestoreControl, r.Commands[0].Phase = "PAUSED", "QUEUED" },
	} {
		publish(change)
		post(h.operator, input, 409)
	}
	publish(func(*Report) {})
	resume := input
	resume.Operation, resume.Kind = id("resume"), "resume"
	post(h.owner, resume, 409)
	wrong := input
	wrong.RestoreEnvelopeDigest = id("unrelated")
	post(h.owner, wrong, 409)
	wrong = input
	wrong.RestoreOperation = id("absent")
	post(h.owner, wrong, 409)
	wrong = input
	wrong.ExpectedRevision++
	post(h.owner, wrong, 409)
	wrong = input
	wrong.Domain = id("second-domain")
	post(h.operator, wrong, 403)
	if _, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, input); !errors.Is(err, ErrDenied) {
		t.Fatal("admitted without report age policy", err)
	}
	queued, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 16)
	must(t, err)
	if len(queued) != 1 || !bytes.Equal(queued[0].Document, raw) {
		t.Fatal("rejected controls changed the original queue")
	}
	first := post(h.operator, input, 202)
	post(h.owner, input, 409) // same ID, different actor
	publish(func(r *Report) { r.Commands[0].RestoreControl, r.Commands[0].Phase = "PAUSED", "QUEUED" })
	if !bytes.Equal(post(h.operator, input, 202), first) {
		t.Fatal("lost response replay changed the original admission")
	}
	post(h.owner, resume, 202)
	_, err = f.r.AcknowledgeCommand(ctx, node, f.e.Tenant, f.e.Node, input.RestoreOperation, commandAck(t, f, raw))
	must(t, err)
	resume.Operation = id("after-ack")
	post(h.owner, resume, 409)
	queued, _, err = f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 16)
	must(t, err)
	if len(queued) != 2 {
		t.Fatal("unexpected control count after replay", len(queued))
	}
	for _, queuedControl := range queued {
		env, _, err := command.VerifyEnvelope(queuedControl.Document, f.options.Owner)
		must(t, err)
		if env.Request.RestoreOperation != input.RestoreOperation || env.Request.RestoreEnvelopeDigest != input.RestoreEnvelopeDigest || env.Request.Job != "" {
			t.Fatal("scope lost between admission and delivery")
		}
	}
}

func TestRestoreControlReconcilesDurableIntentOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	input, node, _, report := restoreControlSetup(t, f)
	acceptCompleteObservationReport(t, f, report)
	f.r.Fault = func(p string) error {
		if p == "management-command-intent-durable" {
			return errors.New("lost response")
		}
		return nil
	}
	if _, err := f.r.admitCommandAt(ctx, f.p, f.e.Tenant, f.e.Node, input, time.Minute); err == nil {
		t.Fatal("missing fault")
	}
	f.reopen(t)
	report.Sequence++
	report.Commands[0].RestoreControl = "PAUSING"
	acceptCompleteObservationReport(t, f, report)
	_, err := f.r.Reconcile(ctx, []Principal{f.p}, 0, 32)
	must(t, err)
	pending, _, err := f.r.Commands(ctx, node, f.e.Tenant, f.e.Node, 0, 16)
	must(t, err)
	if len(pending) != 2 {
		t.Fatalf("lost or duplicated an intent: %d", len(pending))
	}
	replay, err := f.r.AdmitCommand(ctx, f.p, f.e.Tenant, f.e.Node, input)
	must(t, err)
	if replay.Operation != input.Operation || replay.State != "ADMITTED" {
		t.Fatal("invented a result while reconciling")
	}
}
