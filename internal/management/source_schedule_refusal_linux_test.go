package management

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func (f *sourceScheduleFixture) signRefusal(t *testing.T, s SourceScheduleStatus, minimum int64) []byte {
	t.Helper()
	raw, err := sourceorder.SignRefusal(sourceorder.Refusal{
		Tenant: s.Tenant, Node: s.Node, Domain: s.Domain, Source: s.Source, Profile: s.Profile,
		OperationID: s.OperationID, Revision: s.Revision, OrderDigest: s.OrderDigest,
		Reason: sourceorder.IntervalBelowLocalMinimum, MinimumMinutes: minimum,
	}, f.key)
	must(t, err)
	return raw
}

func refusalUpload(raw []byte) map[string]any {
	return map[string]any{"format": "outpost-source-assignment-refusal-upload-1", "document": raw}
}

func TestSourceScheduleHTTPRefusalAndCorrectedAssignment(t *testing.T) {
	h, f, path := sourceScheduleHTTPFixture(t, true)
	send := func(client *http.Client, method, suffix string, input any, want int) []byte {
		t.Helper()
		return observationRequest(t, h, client, method, path+suffix, input, want)
	}
	status := func(raw []byte, phase string) SourceScheduleStatus {
		t.Helper()
		var s SourceScheduleStatus
		must(t, json.Unmarshal(raw, &s))
		canonical, err := json.Marshal(s)
		must(t, err)
		if s.Phase != phase || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
			t.Fatal("unexpected schedule status", phase)
		}
		if phase != "REFUSED" && (s.RefusalReason != "" || s.MinimumMinutes != 0) {
			t.Fatal("refusal leaked into another phase")
		}
		return s
	}
	status(send(h.owner, "GET", "", nil, 200), "NONE")
	first := status(send(h.owner, "POST", "", f.input, 200), "PENDING")
	var delivery struct{ Document []byte }
	must(t, json.Unmarshal(send(h.unknown, "GET", "/assignment", nil, 200), &delivery))
	if storage.Hash(delivery.Document) != first.OrderDigest {
		t.Fatal("first delivery mismatch")
	}
	refusal := refusalUpload(f.signRefusal(t, first, 60))
	reply := send(h.unknown, "PUT", "/refusal", refusal, 200)
	want := `{"format":"outpost-source-assignment-refused-1","orderDigest":"` + first.OrderDigest + `","revision":1,"minimumMinutes":60}`
	if string(bytes.TrimSpace(reply)) != want || !bytes.Equal(reply, send(h.unknown, "PUT", "/refusal", refusal, 200)) {
		t.Fatal("unexpected refusal confirmation or replay")
	}
	send(h.unknown, "GET", "/assignment", nil, 409)
	send(h.unknown, "PUT", "/refusal", refusalUpload(f.signRefusal(t, first, 61)), 409)
	receipt := func(s SourceScheduleStatus) any {
		return map[string]any{"format": "outpost-source-assignment-ack-1", "document": f.sign(t, s, 9, s.IssuedUnix)}
	}
	send(h.unknown, "PUT", "/receipt", receipt(first), 409)
	refused := status(send(h.owner, "GET", "", nil, 200), "REFUSED")
	expected := first
	expected.Phase, expected.RefusalReason, expected.MinimumMinutes = "REFUSED", sourceorder.IntervalBelowLocalMinimum, 60
	if refused != expected || status(send(h.owner, "POST", "", f.input, 200), "REFUSED") != expected {
		t.Fatal("refusal changed the original order or implied an installation")
	}
	var observation SourceObservationView
	must(t, json.Unmarshal(send(h.owner, "GET", "/observation", nil, 200), &observation))
	if observation.State != "NONE" || observation.Observation != nil || observation.OrderDigest != first.OrderDigest {
		t.Fatal("refusal reported a local observation")
	}

	next := f.input
	next.OperationID, next.IntervalMinutes = id("corrected-interval"), 60
	send(h.owner, "POST", "", next, 409)
	next.ExpectedRevision = first.Revision
	second := status(send(h.owner, "POST", "", next, 200), "PENDING")
	send(h.unknown, "PUT", "/refusal", refusal, 409)
	must(t, json.Unmarshal(send(h.unknown, "GET", "/assignment", nil, 200), &delivery))
	order, err := sourceorder.VerifyOrder(delivery.Document, first.Service)
	must(t, err)
	if order.Revision != 2 || order.IntervalMinutes != 60 || order.OperationID != next.OperationID ||
		second.OrderDigest != storage.Hash(delivery.Document) || second.Revision != order.Revision {
		t.Fatal("corrected assignment was not delivered")
	}
	send(h.unknown, "PUT", "/refusal", refusalUpload(f.signRefusal(t, second, 60)), 403)
	send(h.unknown, "PUT", "/receipt", receipt(second), 200)
	send(h.unknown, "PUT", "/refusal", refusalUpload(f.signRefusal(t, second, 90)), 409)
	applied := status(send(h.owner, "GET", "", nil, 200), "APPLIED")
	if applied.LocalRevision != 9 || applied.Revision != second.Revision || applied.AppliedUnix != second.IssuedUnix {
		t.Fatal("refusal displaced installation")
	}
}

func TestSourceScheduleHTTPRefusalRequiresRelayAndBoundDocument(t *testing.T) {
	other, _, otherPath := sourceScheduleHTTPFixture(t, false)
	observationRequest(t, other, other.unknown, "PUT", otherPath+"/refusal", map[string]string{}, 403)
	h, f, path := sourceScheduleHTTPFixture(t, true)
	var pending SourceScheduleStatus
	must(t, json.Unmarshal(observationRequest(t, h, h.owner, "POST", path, f.input, 200), &pending))
	raw := f.signRefusal(t, pending, 60)
	upload := refusalUpload(raw)
	url := path + "/refusal"
	put := func(body any, want int) {
		t.Helper()
		observationRequest(t, h, h.unknown, "PUT", url, body, want)
	}
	for _, client := range []*http.Client{h.owner, h.operator, h.viewer, h.node, h.recovery} {
		observationRequest(t, h, client, "PUT", url, upload, 403)
	}
	observationRequest(t, h, h.unknown, "GET", url, nil, 400)
	observationRequest(t, h, h.unknown, "POST", url, upload, 400)
	observationRequest(t, h, h.unknown, "PUT", url+"?retry=1", upload, 400)
	observationRequest(t, h, h.unknown, "PUT", path+"/receipt", upload, 400)
	put(map[string]any{"format": "outpost-source-assignment-ack-1", "document": raw}, 400)
	put(map[string]any{"format": upload["format"], "Document": raw}, 400)
	put(map[string]any{"format": upload["format"], "document": raw, "minimumMinutes": 60}, 400)
	put(map[string]any{"format": upload["format"], "document": base64.StdEncoding.EncodeToString(raw) + "\n"}, 400)
	put(refusalUpload(append(bytes.Clone(raw), '\n')), 400)
	put(refusalUpload(bytes.Repeat([]byte{'a'}, sourceorder.MaxDocument+1)), 400)
	put(refusalUpload(f.sign(t, pending, 1, pending.IssuedUnix)), 400)
	var tampered sourceorder.Refusal
	must(t, json.Unmarshal(raw, &tampered))
	tampered.Signature[0] ^= 1
	invalid, err := json.Marshal(tampered)
	must(t, err)
	put(refusalUpload(invalid), 403)
	for _, change := range []func(*SourceScheduleStatus){
		func(s *SourceScheduleStatus) { s.Node = id("foreign receiver") },
		func(s *SourceScheduleStatus) { s.Tenant = id("foreign tenant") },
		func(s *SourceScheduleStatus) { s.Domain = id("foreign domain") },
		func(s *SourceScheduleStatus) { s.Profile = id("foreign profile") },
		func(s *SourceScheduleStatus) { s.OrderDigest = id("foreign digest") },
	} {
		wrong := pending
		change(&wrong)
		put(refusalUpload(f.signRefusal(t, wrong, 60)), 403)
	}
	var unchanged SourceScheduleStatus
	must(t, json.Unmarshal(observationRequest(t, h, h.owner, "GET", path, nil, 200), &unchanged))
	if pending != unchanged {
		t.Fatal("invalid refusal altered assignment")
	}
	put(upload, 200)
}

func TestSourceScheduleRefusalDurableReplayAuditAndSnapshot(t *testing.T) {
	f := installSourceSchedule(t, newJournalFixture(t, true), nil)
	ctx := t.Context()
	pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
	must(t, err)
	raw := f.signRefusal(t, pending, 60)
	access := f.fetch
	access.refusal = true
	f.r.store.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
	if _, _, err = f.r.sourceSchedule(ctx, access, nil, raw); !errors.Is(err, statefile.ErrCapacity) {
		t.Fatal("refusal bypassed registry quota", err)
	}
	f.r.store.Admit = nil
	f.reopen(t)
	before, _, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
	must(t, err)
	if before != pending {
		t.Fatal("failed commit changed the order")
	}
	refused, document, err := f.r.sourceSchedule(ctx, access, nil, raw)
	must(t, err)
	if refused.Phase != "REFUSED" || len(document) != 0 {
		t.Fatal("refusal did not close delivery")
	}
	f.reopen(t)
	f.r.store.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
	again, _, err := f.r.sourceSchedule(ctx, access, nil, raw)
	must(t, err)
	owner, _, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
	must(t, err)
	if owner != refused || again != refused {
		t.Fatal("restart or replay changed refusal")
	}
	if _, doc, err := f.r.sourceSchedule(ctx, f.fetch, nil, nil); !errors.Is(err, ErrConflict) || len(doc) != 0 {
		t.Fatal("restart reopened a refused order", err)
	}
	f.r.store.Admit = nil
	rows, revision, err := f.r.Audit(ctx, f.p, f.e.Tenant, 0, 50)
	must(t, err)
	if len(rows) != 5 {
		t.Fatal("missing or duplicate refusal event")
	}
	event := rows[4]
	if event.Action != "SOURCE_SCHEDULE_REFUSAL" || event.Reason != "POLICY_CHANGE" || event.State != "COMPLETE" ||
		event.Actor != f.source.Node || event.Sequence != revision || event.Domain != pending.Domain || event.Tenant != pending.Tenant ||
		event.Operation != sourceEventID(event.Action, pending.OperationID) || event.RequestDigest != pending.OrderDigest ||
		event.ResultDigest != storage.Hash(raw) || event.ObservedUnix < pending.IssuedUnix || event.ObservedUnix >= pending.ExpiresUnix {
		t.Fatal("wrong audit binding")
	}
	data, trust, _ := snapshotBytes(t, f.fixture)
	inspection, err := InspectSnapshot(ctx, bytes.NewReader(data), trust, 8<<20)
	must(t, err)
	if len(inspection.Audit) != len(rows) || inspection.Audit[4] != event || len(inspection.Receipts) != 5 {
		t.Fatal("snapshot omitted refusal")
	}
}

func TestSourceScheduleRefusalHistoryRejectsDamageAndConflictingResults(t *testing.T) {
	f := installSourceSchedule(t, newFixture(t), nil)
	ctx := t.Context()
	pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
	must(t, err)
	access := f.fetch
	access.refusal = true
	_, _, err = f.r.sourceSchedule(ctx, access, nil, f.signRefusal(t, pending, 60))
	must(t, err)
	next := f.input
	next.ExpectedRevision, next.OperationID, next.IntervalMinutes = 1, id("next order"), 60
	_, _, err = f.r.sourceSchedule(ctx, f.read, &next, nil)
	must(t, err)
	var receipt sourceorder.Receipt
	must(t, json.Unmarshal(f.sign(t, pending, 2, pending.IssuedUnix), &receipt))
	for description, damage := range map[string]func(*sourceAssignment){
		"signature":                 func(a *sourceAssignment) { a.Refusal.Signature[0] ^= 1 },
		"minimum":                   func(a *sourceAssignment) { a.Refusal.MinimumMinutes++ },
		"orphaned sequence":         func(a *sourceAssignment) { a.Refusal = nil },
		"missing sequence":          func(a *sourceAssignment) { a.RefusalSequence = 0 },
		"early":                     func(a *sourceAssignment) { a.ReceivedUnix = a.Order.IssuedUnix - 1 },
		"late":                      func(a *sourceAssignment) { a.ReceivedUnix = a.Order.ExpiresUnix },
		"before issue":              func(a *sourceAssignment) { a.RefusalSequence = a.Sequence },
		"overlapping revision":      func(a *sourceAssignment) { a.RefusalSequence++ },
		"orphaned receipt sequence": func(a *sourceAssignment) { a.ReceiptSequence = a.RefusalSequence },
		"both signed results":       func(a *sourceAssignment) { a.Receipt, a.ReceiptSequence = &receipt, a.RefusalSequence },
	} {
		t.Run(description, func(t *testing.T) {
			state, err := f.r.load()
			must(t, err)
			a := state.SourceAssignments[pending.OperationID]
			damage(&a)
			state.SourceAssignments[pending.OperationID] = a
			if !errors.Is(validateSourceAssignments(state), ErrInvalid) {
				t.Fatal("damaged assignment history accepted")
			}
		})
	}
}

func TestSourceScheduleRefusalRequiresCurrentAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := installSourceSchedule(t, newFixture(t), nil)
		ctx := t.Context()
		pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
		must(t, err)
		raw := f.signRefusal(t, pending, 60)
		access := f.fetch
		access.refusal = true
		other := access
		other.principal.Actor = f.e.Node
		if _, _, err = f.r.sourceSchedule(ctx, other, nil, raw); !errors.Is(err, ErrDenied) {
			t.Fatal("receiver submitted a source refusal", err)
		}
		until := time.Now().Unix() + 60
		applyDomainDeadline(t, f.fixture, &f.cfg, until, "new deadline")
		if _, _, err = f.r.sourceSchedule(ctx, access, nil, raw); !errors.Is(err, ErrConflict) {
			t.Fatal("old policy refusal accepted", err)
		}
		current, _, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
		must(t, err)
		if current.Phase != "NONE" || current.Revision != pending.Revision {
			t.Fatal("changed policy lost its revision fence")
		}
		next := f.input
		next.OperationID, next.ExpectedRevision, next.ConfigurationDigest = id("fresh"), current.Revision, current.ConfigurationDigest
		current, _, err = f.r.sourceSchedule(ctx, f.read, &next, nil)
		must(t, err)
		raw = f.signRefusal(t, current, 60)
		_, _, err = f.r.sourceSchedule(ctx, access, nil, raw)
		must(t, err)
		time.Sleep(time.Minute)
		f.reopen(t)
		if _, _, err = f.r.sourceSchedule(ctx, access, nil, raw); !errors.Is(err, ErrDenied) {
			t.Fatal("expired refusal replay bypassed the authorization window", err)
		}
	})
}
