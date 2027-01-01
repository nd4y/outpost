package sourceagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
)

func TestManualRenewalBindsJournalAndPreservesCapture(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	path := filepath.Join(f.base, "candidate.json")
	raw := renewedAuthority(t, f, 3)
	must(t, os.WriteFile(path, raw, 0600))
	idle, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	head, err := f.a.load()
	must(t, err)
	var requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { requests.Add(1); return false }
	f.registryMu.Unlock()

	before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	if _, err := ApplyManualRenewal(ctx, f.b, path, idle.Approval); !errors.Is(err, ingress.ErrConflict) {
		t.Fatal("idle approval survived a capture")
	}
	review, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	if review.Phase != "COMPLETE" || review.Sequence != 1 || review.Generation != head.Generation ||
		review.AnchorDigest != storage.Hash(f.authority) || review.CurrentDigest != review.AnchorDigest ||
		review.CandidateDigest != storage.Hash(raw) || review.CurrentRevision != 1 || review.CandidateRevision != 3 ||
		review.Applied || !storage.ID(review.Approval) {
		t.Fatal("incorrect complete review")
	}
	after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("preview or stale approval changed local files")
	}
	// The same visible head can carry a different signed local index.
	// An approval of one must not authorize the other.
	changed := head
	changed.Previous = maps.Clone(head.Previous)
	changed.Previous[storage.Hash([]byte("other entry"))] = storage.Hash([]byte("other version"))
	must(t, f.a.save(changed))
	if _, err := ApplyManualRenewal(ctx, f.b, path, review.Approval); !errors.Is(err, ingress.ErrConflict) {
		t.Fatal("accepted a different signed journal under the same visible head")
	}
	changed = head
	changed.Intent = f.intent(t, 1, "")
	must(t, f.a.save(changed))
	if _, err := PreviewManualRenewal(ctx, f.b, path); err == nil {
		t.Fatal("accepted a different intent for the same checkpoint")
	}
	must(t, f.a.save(head))
	old, err := f.a.store.Read(sourceStateFile)
	must(t, err)
	review, err = PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	installed, err := ApplyManualRenewal(ctx, f.b, path, review.Approval)
	must(t, err)
	legacy := "agent-v1-" + storage.Hash(old) + ".json"
	saved, err := f.a.store.Read(legacy)
	must(t, err)
	if !bytes.Equal(saved, old) || !installed.Applied || installed.Approval != "" ||
		installed.CurrentDigest != review.CandidateDigest || installed.CurrentRevision != 3 ||
		installed.CurrentExpiresUnix != review.CandidateExpiresUnix || installed.Generation != head.Generation {
		t.Fatal("renewal lost the original journal or returned the previous grant")
	}
	f.reopen(t)
	before, _ = unavailableCacheSnapshot(t, f.b.Local.Directory)
	again, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	if again != installed {
		t.Fatal("could not recover an applied result after reopening")
	}
	if _, err := ApplyManualRenewal(ctx, f.b, path, review.Approval); !errors.Is(err, ingress.ErrConflict) {
		t.Fatal("replayed a consumed approval")
	}
	after, _ = unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("reading an installed candidate rewrote the journal")
	}

	// A second renewal keeps the authority that signed the completed intent.
	next := f.grant
	next.Revision, next.ExpiresUnix = 5, installed.CurrentExpiresUnix+600
	raw, err = ingress.SignAuthority(next, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(path, raw, 0600))
	second, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	if second.CurrentDigest != installed.CurrentDigest || second.AnchorDigest != installed.AnchorDigest {
		t.Fatal("confused the bootstrap anchor and current authority")
	}
	_, err = ApplyManualRenewal(ctx, f.b, path, second.Approval)
	must(t, err)
	f.reopen(t)
	updated, err := f.a.load()
	must(t, err)
	if !bytes.Equal(updated.Checkpoint, head.Checkpoint) || !bytes.Equal(updated.IntentAuthority, f.authority) ||
		!bytes.Equal(updated.Authority, raw) || !maps.Equal(updated.Previous, head.Previous) {
		t.Fatal("changed the original operation on subsequent renewal")
	}
	next.Revision++
	next.ExpiresUnix++
	later, err := ingress.SignAuthority(next, f.ownerSigner)
	must(t, err)
	laterPath := filepath.Join(f.base, "later.json")
	must(t, os.WriteFile(laterPath, later, 0600))
	laterReview, err := PreviewManualRenewal(ctx, f.b, laterPath)
	must(t, err)
	checkPending := func(phase string) {
		t.Helper()
		got, err := PreviewManualRenewal(ctx, f.b, path)
		must(t, err)
		if got.Phase != phase || !got.Applied || got.Approval != "" || got.CurrentRevision != 5 || got.Generation != head.Generation {
			t.Fatal("missing installed authority on a pending capture")
		}
		if _, err := PreviewManualRenewal(ctx, f.b, laterPath); !errors.Is(err, ingress.ErrConflict) {
			t.Fatal("allowed renewal of a pending intent")
		}
		if _, err := ApplyManualRenewal(ctx, f.b, laterPath, laterReview.Approval); !errors.Is(err, ingress.ErrConflict) {
			t.Fatal("replaced a pending intent")
		}
	}
	must(t, f.a.Next(ctx))
	checkPending("PREPARING")
	stop := errors.New("stop at execution fence")
	f.a.Fault = func(point string) error {
		if point == "source-agent-active-durable" {
			return stop
		}
		return nil
	}
	if err := f.a.Run(ctx); !errors.Is(err, stop) {
		t.Fatal("missing execution fence")
	}
	checkPending("ACTIVE")
	if requests.Load() != 0 {
		t.Fatal("renewal contacted the receiver")
	}
	must(t, os.WriteFile(filepath.Join(f.b.Local.Directory, "state", legacy), append(saved, ' '), 0600))
	if _, err := PreviewManualRenewal(ctx, f.b, path); err == nil {
		t.Fatal("accepted damaged migration checkpoint")
	}
}

func TestManualRenewalRejectsChangedInputsAndBusySource(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	path := filepath.Join(f.base, "candidate.json")
	raw := renewedAuthority(t, f, 2)
	must(t, os.WriteFile(path, raw, 0600))
	review, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	noApply := func(b Bootstrap, candidate, approval string) {
		t.Helper()
		got, err := ApplyManualRenewal(ctx, b, candidate, approval)
		if err == nil || got != (ManualRenewal{}) {
			t.Fatal("unreviewed renewal accepted")
		}
	}
	reject := func(b Bootstrap, candidate string) {
		t.Helper()
		if got, err := PreviewManualRenewal(ctx, b, candidate); err == nil || got != (ManualRenewal{}) {
			t.Fatal("unsafe review allowed")
		}
		noApply(b, candidate, review.Approval)
	}
	before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	noApply(f.b, path, "")
	noApply(f.b, path, storage.Hash([]byte("different review")))
	reject(f.b, filepath.Base(path))
	alias := filepath.Join(f.base, "alias")
	must(t, os.Symlink(path, alias))
	reject(f.b, alias)
	must(t, os.Chmod(path, 0644))
	reject(f.b, path)
	must(t, os.Chmod(path, 0600))
	for _, change := range []func(*ingress.Authority){
		func(g *ingress.Authority) { g.Revision = f.grant.Revision },
		func(g *ingress.Authority) { g.ExpiresUnix = f.grant.ExpiresUnix },
		func(g *ingress.Authority) { g.NotBefore = time.Now().Unix() + 120 },
		func(g *ingress.Authority) { g.MaxBytes-- },
		func(g *ingress.Authority) { g.Ingress = storage.Hash([]byte("other receiver")) },
	} {
		g := f.grant
		g.Revision++
		g.ExpiresUnix += 600
		change(&g)
		modified, err := ingress.SignAuthority(g, f.ownerSigner)
		must(t, err)
		must(t, os.WriteFile(path, modified, 0600))
		reject(f.b, path)
	}
	must(t, os.WriteFile(path, f.authority, 0600))
	reject(f.b, path)
	var bad ingress.Authority
	must(t, json.Unmarshal(raw, &bad))
	bad.Signature[0] ^= 1
	invalid, err := json.Marshal(bad)
	must(t, err)
	must(t, os.WriteFile(path, invalid, 0600))
	reject(f.b, path)
	must(t, os.WriteFile(path, renewedAuthority(t, f, 3), 0600))
	noApply(f.b, path, review.Approval)
	must(t, os.WriteFile(path, raw, 0600))
	b := f.b
	b.Companion = &CompanionIngress{}
	reject(b, path)
	b = f.b
	b.Local.CertificateFile = b.Local.CAFile
	reject(b, path)
	b = f.b
	b.Profile.MaxSourceBytes++
	reject(b, path)
	ca, err := os.ReadFile(f.b.Local.CAFile)
	must(t, err)
	must(t, os.WriteFile(f.b.Local.CAFile, append(ca, '\n'), 0600))
	changed, err := PreviewManualRenewal(ctx, f.b, path)
	must(t, err)
	if changed.Approval == review.Approval {
		t.Fatal("approval did not bind the exact CA material")
	}
	noApply(f.b, path, review.Approval)
	must(t, os.WriteFile(f.b.Local.CAFile, ca, 0600))
	must(t, f.a.lease.WithLock(ctx, func() error {
		reject(f.b, path)
		return nil
	}))
	after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
	if !maps.Equal(before, after) {
		t.Fatal("rejected renewal wrote runtime files")
	}
	must(t, f.a.store.WithLock(ctx, func() error {
		reject(f.b, path)
		return nil
	}))
	must(t, f.a.ConfigureSchedule(ctx, testSchedule()))
	reject(f.b, path)
}

func TestManualRenewalExtendsExpiredAnchor(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	b := f.b
	b.Local.Directory = filepath.Join(b.Local.Volume.Root, "manual")
	b.AuthorityFile = filepath.Join(f.base, "expired-anchor.json")
	grant := f.grant
	grant.ExpiresUnix = time.Now().Unix() - 1
	grant.NotBefore = grant.ExpiresUnix - 600
	anchor, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(b.AuthorityFile, anchor, 0600))
	a, err := Open(ctx, b, true)
	must(t, err)
	must(t, a.Close())
	raw := renewedAuthority(t, f, 7)
	path := filepath.Join(f.base, "new-grant.json")
	must(t, os.WriteFile(path, raw, 0600))
	r, err := PreviewManualRenewal(ctx, b, path)
	must(t, err)
	expected := ManualRenewal{
		Format: "outpost-source-renewal-review-1", Profile: grant.Profile, AnchorDigest: storage.Hash(anchor),
		CurrentDigest: storage.Hash(anchor), CurrentRevision: grant.Revision, CurrentExpiresUnix: grant.ExpiresUnix,
		CandidateDigest: storage.Hash(raw), CandidateRevision: 7, CandidateNotBefore: f.grant.NotBefore,
		CandidateExpiresUnix: f.grant.ExpiresUnix + 600, Phase: "IDLE", Approval: r.Approval,
	}
	if r != expected || !storage.ID(r.Approval) {
		t.Fatal("invalid review of an expired anchor")
	}
	other := filepath.Join(f.base, "restaged.json")
	must(t, os.WriteFile(other, raw, 0600))
	installed, err := ApplyManualRenewal(ctx, b, other, r.Approval)
	must(t, err)
	got, err := PreviewManualRenewal(ctx, b, path)
	must(t, err)
	if !installed.Applied || installed.Approval != "" || got != installed {
		t.Fatal("installed grant failed readback")
	}
	for _, review := range []ManualRenewal{r, installed} {
		encoded, err := json.Marshal(review)
		must(t, err)
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(encoded, &fields))
		keys := []string{"format", "profile", "anchorDigest", "currentDigest", "currentRevision", "currentExpiresUnix",
			"candidateDigest", "candidateRevision", "candidateNotBefore", "candidateExpiresUnix", "phase", "sequence", "applied"}
		if !review.Applied {
			keys = append(keys, "approval")
		}
		for _, k := range keys {
			if _, ok := fields[k]; !ok {
				t.Fatal("missing review field", k)
			}
		}
		if len(fields) != len(keys) {
			t.Fatal("unexpected review disclosure")
		}
	}
	if _, err := InspectExpired(ctx, b); !errors.Is(err, ErrAuthorityChanged) {
		t.Fatal("expired-only inspection accepted a renewed journal")
	}
	current, err := os.ReadFile(b.AuthorityFile)
	must(t, err)
	if !bytes.Equal(current, anchor) {
		t.Fatal("renewal overwrote bootstrap grant")
	}
}
