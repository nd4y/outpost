package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func reviewCandidate(t *testing.T, f *fixture, next Enrollment, operation string) SignedMutation {
	t.Helper()
	raw, err := SignEnrollment(next, f.owner)
	must(t, err)
	reason := "POLICY_CHANGE"
	if next.Revoked {
		reason = "REVOKE"
	}
	return SignedMutation{Operation: id(operation), Reason: reason, Document: raw, Expected: next.Revision - 1}
}

// This is the existing enrollment request binding, not a hash of the HTTP body.
func reviewRequestDigest(p Principal, input SignedMutation) string {
	return configDigest(struct {
		Actor, Operation, Reason string
		Document                 []byte
		Expected                 uint64
	}{p.Actor, input.Operation, input.Reason, input.Document, input.Expected})
}

func reviewState(t *testing.T, f *fixture) []byte {
	t.Helper()
	raw, err := f.r.store.Read("registry.json")
	must(t, err)
	return raw
}

func TestManagementEnrollmentReviewHTTPSRenewAndRevoke(t *testing.T) {
	h := newHTTPFixtureWithBrowserRoles(t, false, time.Minute, true)
	f := h.f
	ctx := t.Context()
	base := h.base() + "/enrollment"
	call := func(client *http.Client, method, path string, body any, want int) []byte {
		t.Helper()
		code, raw := h.request(t, client, method, path, body)
		if code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, code, want)
		}
		return raw
	}
	initial := reviewCandidate(t, f, f.e, "initial")
	initial.Reason = "INITIAL_ENROLLMENT"
	call(h.owner, "PUT", base, initial, 200)
	call(h.node, "GET", "/api/v1/session", nil, 200)

	renew := f.e
	renew.Revision++
	renew.ExpiresUnix += 3600
	input := reviewCandidate(t, f, renew, "renew")
	before := reviewState(t, f)
	out := call(h.owner, "POST", base+"/preview", input, 200)
	var preview EnrollmentReview
	must(t, json.Unmarshal(out, &preview))
	want := EnrollmentReview{
		Format: "outpost-enrollment-review-1", Tenant: renew.Tenant, Node: renew.Node,
		Operation: input.Operation, Reason: input.Reason, RequestDigest: reviewRequestDigest(f.p, input),
		DocumentDigest: storage.Hash(input.Document), ExpectedRevision: f.e.Revision, Revision: renew.Revision,
		PreviousNotBefore: f.e.NotBefore, PreviousExpiresUnix: f.e.ExpiresUnix,
		NotBefore: renew.NotBefore, ExpiresUnix: renew.ExpiresUnix, Class: renew.Class, Domains: renew.Domains,
	}
	var fields map[string]json.RawMessage
	must(t, json.Unmarshal(out, &fields))
	if !reflect.DeepEqual(preview, want) || len(fields) != 16 || string(fields["revoked"]) != "false" ||
		fields["publicKey"] != nil || fields["signature"] != nil || fields["document"] != nil {
		t.Fatal("incorrect or overbroad enrollment comparison")
	}
	if again := call(h.owner, "POST", base+"/preview", input, 200); !bytes.Equal(again, out) {
		t.Fatal("read-only preview reserved the operation or changed the comparison")
	}
	confirmed := input
	confirmed.PreviewDigest = preview.RequestDigest
	for _, client := range []*http.Client{h.viewer, h.operator, h.recovery, h.node} {
		call(client, "POST", base+"/preview", input, 403)
		call(client, "PUT", base+"/reviewed", confirmed, 403)
	}
	forged := confirmed
	forged.PreviewDigest = id("another request")
	call(h.owner, "PUT", base+"/reviewed", forged, 409)
	altered := renew
	altered.ExpiresUnix++
	forged = reviewCandidate(t, f, altered, "renew")
	forged.PreviewDigest = preview.RequestDigest
	call(h.owner, "PUT", base+"/reviewed", forged, 409)
	if !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("preview or rejected confirmation changed the registry")
	}
	raw := call(h.owner, "PUT", base+"/reviewed", confirmed, 200)
	var result Receipt
	must(t, json.Unmarshal(raw, &result))
	if result.State != "COMPLETE" || result.Operation != input.Operation || result.RequestDigest != preview.RequestDigest ||
		result.ResultDigest != preview.DocumentDigest {
		t.Fatal("receipt did not identify the reviewed renewal")
	}
	renewed := reviewState(t, f)
	call(h.owner, "POST", base+"/preview", input, 409)
	if !bytes.Equal(raw, call(h.owner, "PUT", base+"/reviewed", confirmed, 200)) ||
		!bytes.Equal(raw, call(h.owner, "PUT", base, input, 200)) || !bytes.Equal(renewed, reviewState(t, f)) {
		t.Fatal("lost response replay changed the renewal or created a second operation")
	}
	revoked := renew
	revoked.Revision++
	revoked.Revoked = true
	revoke := reviewCandidate(t, f, revoked, "revoke")
	var comparison EnrollmentReview
	must(t, json.Unmarshal(call(h.owner, "POST", base+"/preview", revoke, 200), &comparison))
	if !comparison.Revoked || comparison.Reason != "REVOKE" || comparison.PreviousExpiresUnix != renew.ExpiresUnix ||
		comparison.RequestDigest != reviewRequestDigest(f.p, revoke) {
		t.Fatal("revocation not distinguished from renewal")
	}
	call(h.node, "GET", "/api/v1/session", nil, 200)
	revoke.PreviewDigest = comparison.RequestDigest
	final := call(h.owner, "PUT", base+"/reviewed", revoke, 200)
	call(h.node, "GET", "/api/v1/session", nil, 403)
	if !bytes.Equal(final, call(h.owner, "PUT", base+"/reviewed", revoke, 200)) ||
		!bytes.Equal(raw, call(h.owner, "PUT", base+"/reviewed", confirmed, 200)) {
		t.Fatal("revocation replay changed receipt")
	}
	renew.Revision = revoked.Revision + 1
	renew.ExpiresUnix++
	restore := reviewCandidate(t, f, renew, "restore")
	call(h.owner, "POST", base+"/preview", restore, 409)
	restore.PreviewDigest = reviewRequestDigest(f.p, restore)
	call(h.owner, "PUT", base+"/reviewed", restore, 409)
	current, err := f.r.Enrollment(ctx, f.p, renew.Tenant, renew.Node)
	must(t, err)
	audit, _, err := f.r.Audit(ctx, f.p, renew.Tenant, 0, 10)
	must(t, err)
	if !current.Revoked || current.Revision != revoked.Revision || len(audit) != 3 ||
		audit[1].RequestDigest != result.RequestDigest || audit[2].Action != "REVOKE" || audit[2].State != "COMPLETE" {
		t.Fatal("renewal and revocation did not produce exactly one durable audit event each")
	}
}

func TestManagementEnrollmentReviewHTTPSRejectsAmbiguousInput(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	f.enroll(t)
	before := reviewState(t, f)
	next := f.e
	next.Revision++
	next.ExpiresUnix += 600
	input := reviewCandidate(t, f, next, "review")
	for _, method := range []string{"POST", "PUT"} {
		suffix := "/enrollment/preview"
		if method == "PUT" {
			suffix = "/enrollment/reviewed"
			input.PreviewDigest = reviewRequestDigest(f.p, input)
		}
		reject := func(path string, value any) {
			t.Helper()
			code, body := h.request(t, h.owner, method, path, value)
			if code != 400 || bytes.Contains(body, []byte(next.Node)) || bytes.Contains(body, []byte(next.Domains[0].Domain)) {
				t.Fatalf("%s: malformed enrollment returned %d or leaked scope", method, code)
			}
		}
		path := h.base() + suffix
		reject("/api/v1/tenants/"+next.Tenant+"/nodes/"+id("wrong-node")+suffix, input)
		reject(path+"?extra=1", input)
		buf, err := json.Marshal(input)
		must(t, err)
		reject(path, json.RawMessage("{\"reason\":\"POLICY_CHANGE\","+string(buf[1:])))
		var fields map[string]any
		must(t, json.Unmarshal(buf, &fields))
		for key, original := range fields {
			fields[key] = nil
			reject(path, fields)
			fields[key] = original
		}
		array := make([]int, len(input.Document))
		for i, b := range input.Document {
			array[i] = int(b)
		}
		canonical := fields["document"].(string)
		for _, invalid := range []any{array, canonical + "\n", "!"} {
			fields["document"] = invalid
			reject(path, fields)
		}
		fields["document"] = canonical
		for key, value := range map[string]any{
			"extra": true, "OperationId": input.Operation, "reason": "INITIAL_ENROLLMENT", "expectedRevision": 0,
			"previewDigest": "",
		} {
			copy := make(map[string]any, len(fields)+1)
			for k, v := range fields {
				copy[k] = v
			}
			copy[key] = value
			reject(path, copy)
		}
		if method == "PUT" {
			delete(fields, "previewDigest")
		} else {
			fields["previewDigest"] = reviewRequestDigest(f.p, input)
		}
		reject(path, fields)
	}
	if !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("malformed enrollment changed registry")
	}
}

func TestManagementEnrollmentReviewScopeSignatureAndFence(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.e.Domains = append(f.e.Domains, DomainAdmission{id("second-domain"), id("second-repository"), 1})
	f.enroll(t)
	tenant, node := f.e.Tenant, f.e.Node
	next := f.e
	next.Revision++
	next.ExpiresUnix += 600
	valid := reviewCandidate(t, f, next, "renew")
	preview, err := f.r.PreviewEnrollment(ctx, f.p, tenant, node, valid)
	must(t, err)
	before := reviewState(t, f)
	denied := func(t *testing.T, principal Principal, input SignedMutation, want error) {
		t.Helper()
		if _, err := f.r.PreviewEnrollment(ctx, principal, tenant, node, input); !errors.Is(err, want) {
			t.Fatalf("preview returned %v, want %v", err, want)
		}
		input.PreviewDigest = reviewRequestDigest(principal, input)
		if _, err := f.r.ApplyReviewedEnrollment(ctx, principal, tenant, node, input); !errors.Is(err, want) {
			t.Fatalf("confirmation returned %v, want %v", err, want)
		}
	}
	limited := f.p
	limited.Scopes = limited.Scopes[:1]
	denied(t, limited, valid, ErrDenied)
	removed := next
	removed.Domains = next.Domains[:1]
	denied(t, limited, reviewCandidate(t, f, removed, "hide-old-domain"), ErrDenied)
	denied(t, f.p, reviewCandidate(t, f, removed, "drop-domain"), ErrConflict)
	forged := valid
	forged.Document, err = SignEnrollment(next, f.node)
	must(t, err)
	denied(t, f.p, forged, ErrDenied)
	mismatch := valid
	mismatch.Reason = "REVOKE"
	denied(t, f.p, mismatch, ErrInvalid)
	for _, tc := range []struct {
		name string
		edit func(*Enrollment)
		want error
	}{
		{"class", func(e *Enrollment) { e.Class = "untrusted" }, ErrConflict},
		{"repository", func(e *Enrollment) { e.Domains[1].Repository = id("changed") }, ErrConflict},
		{"epoch", func(e *Enrollment) { e.Domains[1].Epoch++ }, ErrConflict},
		{"shorter", func(e *Enrollment) { e.ExpiresUnix = f.e.ExpiresUnix - 1 }, ErrConflict},
		{"same-expiry", func(e *Enrollment) { e.ExpiresUnix = f.e.ExpiresUnix }, ErrConflict},
		{"expired", func(e *Enrollment) { e.ExpiresUnix = time.Now().Unix() - 1 }, ErrDenied},
		{"future", func(e *Enrollment) { e.NotBefore = time.Now().Unix() + 300 }, ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := next
			changed.Domains = append([]DomainAdmission(nil), next.Domains...)
			tc.edit(&changed)
			denied(t, f.p, reviewCandidate(t, f, changed, tc.name), tc.want)
		})
	}
	other := f.p
	other.Actor = id("another-owner")
	confirmed := valid
	confirmed.PreviewDigest = preview.RequestDigest
	if _, err := f.r.ApplyReviewedEnrollment(ctx, other, tenant, node, confirmed); !errors.Is(err, ErrConflict) {
		t.Fatal("confirmation transferred to another actor", err)
	}
	if !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("rejected replacements changed the registry")
	}

	// Another node advances the domain fence without changing this node's
	// own revision. The previously valid comparison must no longer apply.
	key, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	peer := f.e
	peer.Node, peer.PublicKey = identity(key), key
	peer.Domains = []DomainAdmission{next.Domains[1]}
	peer.Domains[0].Epoch++
	raw, err := SignEnrollment(peer, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(ctx, f.p, id("new-epoch"), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)
	before = reviewState(t, f)
	denied(t, f.p, valid, ErrConflict)
	if !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("stale confirmation changed the epoch fence")
	}
}

func TestManagementEnrollmentReviewExpiredRegistration(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	ctx := t.Context()
	// Represent a previously admitted registration whose lifetime has
	// since elapsed. Keep its original request, receipt and audit coherent.
	f.e.ExpiresUnix = time.Now().Unix() - 60
	input := reviewCandidate(t, f, f.e, "enroll")
	input.Reason = "INITIAL_ENROLLMENT"
	s, err := f.r.load()
	must(t, err)
	op := s.Operations[input.Operation]
	op.Document = input.Document
	op.Receipt.ObservedUnix = f.e.NotBefore + 1
	op.Receipt.RequestDigest = reviewRequestDigest(f.p, input)
	op.Receipt.ResultDigest = storage.Hash(input.Document)
	op.Audit.ObservedUnix = op.Receipt.ObservedUnix
	op.Audit.RequestDigest = op.Receipt.RequestDigest
	op.Audit.ResultDigest = op.Receipt.ResultDigest
	s.Operations[input.Operation] = op
	s.Enrollments[f.e.Node] = input.Document
	must(t, f.r.save(s))
	f.reopen(t)
	if _, err := f.r.NodePrincipal(ctx, f.e.Node); !errors.Is(err, ErrDenied) {
		t.Fatal("expired registration was active", err)
	}
	next := f.e
	next.Revision++
	next.NotBefore, next.ExpiresUnix = time.Now().Unix()-10, time.Now().Unix()+3600
	renew := reviewCandidate(t, f, next, "renew-expired")
	before := reviewState(t, f)
	preview, err := f.r.PreviewEnrollment(ctx, f.p, next.Tenant, next.Node, renew)
	must(t, err)
	if preview.PreviousExpiresUnix != f.e.ExpiresUnix || !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("expired record was changed or omitted by preview")
	}
	renew.PreviewDigest = preview.RequestDigest
	result, err := f.r.ApplyReviewedEnrollment(ctx, f.p, next.Tenant, next.Node, renew)
	must(t, err)
	if result.State != "COMPLETE" || result.ResultDigest != storage.Hash(renew.Document) {
		t.Fatal("wrong expired renewal receipt")
	}
	f.reopen(t)
	_, err = f.r.NodePrincipal(ctx, next.Node)
	must(t, err)
}

func TestManagementEnrollmentReviewCompetingRevisions(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	ctx := t.Context()
	next := f.e
	next.Revision++
	next.ExpiresUnix += 600
	var inputs []SignedMutation
	for _, name := range []string{"left", "right"} {
		next.ExpiresUnix++
		in := reviewCandidate(t, f, next, name)
		preview, err := f.r.PreviewEnrollment(ctx, f.p, next.Tenant, next.Node, in)
		must(t, err)
		in.PreviewDigest = preview.RequestDigest
		inputs = append(inputs, in)
	}
	type outcome struct {
		receipt Receipt
		err     error
	}
	start := make(chan struct{})
	done := make(chan outcome, len(inputs))
	for _, input := range inputs {
		go func() {
			<-start
			r, err := f.r.ApplyReviewedEnrollment(ctx, f.p, next.Tenant, next.Node, input)
			done <- outcome{r, err}
		}()
	}
	close(start)
	win, lose := <-done, <-done
	if win.err != nil {
		win, lose = lose, win
	}
	must(t, win.err)
	if win.receipt.State != "COMPLETE" || !errors.Is(lose.err, ErrConflict) {
		t.Fatal("competing confirmations did not produce exactly one winner", lose.err)
	}
	s, err := f.r.load()
	must(t, err)
	if len(s.Operations) != 2 || storage.Hash(s.Enrollments[next.Node]) != win.receipt.ResultDigest {
		t.Fatal("losing confirmation left a durable intent or replaced the winner")
	}
}

func TestManagementEnrollmentReviewDoesNotCompleteLegacyScopeChange(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	ctx := t.Context()
	next := f.e
	next.Revision++
	next.ExpiresUnix += 600
	next.Class = "untrusted"
	input := reviewCandidate(t, f, next, "legacy-class-change")
	input.PreviewDigest = reviewRequestDigest(f.p, input)
	legacy := func() (Receipt, error) {
		return f.r.ApplyEnrollment(ctx, f.p, input.Operation, input.Reason, input.Document, input.Expected)
	}
	f.r.Fault = interruptAt("management-enrollment-intent-durable")
	if _, err := legacy(); err == nil {
		t.Fatal("legacy operation did not stop at durable intent")
	}
	f.reopen(t)
	before := reviewState(t, f)
	if _, err := f.r.ApplyReviewedEnrollment(ctx, f.p, next.Tenant, next.Node, input); !errors.Is(err, ErrConflict) ||
		!bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("confirmation completed a pending class change", err)
	}
	result, err := legacy()
	must(t, err)
	current, err := f.r.Enrollment(ctx, f.p, next.Tenant, next.Node)
	must(t, err)
	if current.Class != next.Class || result.State != "COMPLETE" {
		t.Fatal("original route could not reconcile its pending change")
	}
	before = reviewState(t, f)
	prior, err := f.r.ApplyReviewedEnrollment(ctx, f.p, next.Tenant, next.Node, input)
	must(t, err)
	if result != prior || !bytes.Equal(before, reviewState(t, f)) {
		t.Fatal("completed replay must return only the existing receipt")
	}
}

func TestManagementEnrollmentReviewDurableReplay(t *testing.T) {
	for _, point := range []string{"management-enrollment-intent-durable", "management-enrollment-result-durable"} {
		t.Run(point, func(t *testing.T) {
			f := newJournalFixture(t, true)
			f.enroll(t)
			ctx := t.Context()
			next := f.e
			next.Revision++
			next.ExpiresUnix += 600
			input := reviewCandidate(t, f, next, "interrupted-renewal")
			preview, err := f.r.PreviewEnrollment(ctx, f.p, next.Tenant, next.Node, input)
			must(t, err)
			input.PreviewDigest = preview.RequestDigest
			apply := func(in SignedMutation) (Receipt, error) {
				return f.r.ApplyReviewedEnrollment(ctx, f.p, next.Tenant, next.Node, in)
			}
			f.r.Fault = interruptAt(point)
			if _, err := apply(input); err == nil {
				t.Fatal("missing simulated interruption")
			}
			f.reopen(t)
			s, err := f.r.load()
			must(t, err)
			original := s.Operations[input.Operation].Receipt
			committed := point == "management-enrollment-result-durable"
			if committed && original.State != "COMPLETE" || !committed && original.State != "ADMITTED" {
				t.Fatal("unexpected durable boundary", original.State)
			}
			before := reviewState(t, f)
			wrong := input
			wrong.PreviewDigest = id("wrong confirmation")
			if _, err := apply(wrong); !errors.Is(err, ErrConflict) {
				t.Fatal("wrong digest accepted on replay", err)
			}
			changed := next
			changed.ExpiresUnix++
			wrong = reviewCandidate(t, f, changed, "interrupted-renewal")
			wrong.PreviewDigest = reviewRequestDigest(f.p, wrong)
			if _, err := apply(wrong); !errors.Is(err, ErrConflict) || !bytes.Equal(before, reviewState(t, f)) {
				t.Fatal("operation rebound after restart", err)
			}
			result, err := apply(input)
			must(t, err)
			if result.State != "COMPLETE" || result.RequestDigest != preview.RequestDigest ||
				result.ResultDigest != preview.DocumentDigest || committed && result != original {
				t.Fatal("retry failed to recover the exact renewal")
			}
			f.reopen(t)
			before = reviewState(t, f)
			again, err := apply(input)
			must(t, err)
			audit, _, err := f.r.Audit(ctx, f.p, next.Tenant, 0, 10)
			must(t, err)
			if again != result || !bytes.Equal(before, reviewState(t, f)) || len(audit) != 2 ||
				audit[1].Operation != input.Operation || audit[1].State != "COMPLETE" {
				t.Fatal("duplicate completion changed receipt or audit")
			}
		})
	}
}
