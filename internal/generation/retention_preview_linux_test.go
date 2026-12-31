package generation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestRetentionPreviewProtectsPinsReceivingAndCurrentRevision(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	now := time.Now().Unix()
	ids := make([]string, 0, 5)
	for seq := uint64(1); seq <= 5; seq++ {
		raw, objects := synthetic(t, tt, writer, seq, strconv.FormatUint(seq, 10))
		if seq == 3 {
			c, e := VerifyCatalog(raw, tt)
			ok(t, e)
			c.SnapshotUnix = now - 10
			raw, e = SignCatalog(c, writer)
			ok(t, e)
		}
		id, e := r.Receive(ctx, raw, fetch(objects))
		ok(t, e)
		ids = append(ids, id)
	}
	partial, _ := synthetic(t, tt, writer, 6, "receiving")
	_, e := r.Begin(ctx, partial)
	ok(t, e)
	ok(t, r.Pin(ctx, Hash([]byte("restoring older kit")), ids[1], "restore"))
	statePath := filepath.Join(dir, "state.json")
	before, e := os.ReadFile(statePath)
	ok(t, e)
	status, e := r.Status(ctx)
	ok(t, e)
	node := Hash([]byte("worker"))
	selection := RetentionSelection{Format: RetentionSelectionFormat, Operation: Hash([]byte("maintenance preview")), KeepLatest: 1, OlderThanUnix: now - 30, MaxRetire: 2, StartUnix: now, ExpiresUnix: now + 600}
	p, e := r.PreviewRetention(ctx, node, selection)
	ok(t, e)
	want := []string{ids[0], ids[3]}
	slices.Sort(want)
	if p == nil || len(p.Signature) != 0 || p.Revision != status.Revision || p.Window.Node != node || !slices.Equal(p.Retire, want) {
		t.Fatal("unexpected retirement preview", p)
	}
	selection.MaxRetire = 1
	bounded, e := r.PreviewRetention(ctx, node, selection)
	ok(t, e)
	if bounded == nil || !slices.Equal(bounded.Retire, []string{ids[0]}) {
		t.Fatal("bound did not select the oldest eligible generation", bounded)
	}
	selection.KeepLatest = 5
	if empty, e := r.PreviewRetention(ctx, node, selection); empty != nil || e != nil {
		t.Fatal("empty selection produced a destructive permit", empty, e)
	}
	after, e := os.ReadFile(statePath)
	ok(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("preview modified the index")
	}
	ok(t, r.Pin(ctx, Hash([]byte("new restore")), ids[0], "restore"))
	signed, e := SignPermit(*p, maintenance)
	ok(t, e)
	if removed, e := r.MaintainOnNode(ctx, signed, node, nil); removed != 0 || !errors.Is(e, ErrRollback) {
		t.Fatal("draft ignored a newer pin and index revision", removed, e)
	}
	for _, id := range ids {
		ok(t, r.VerifyComplete(ctx, id))
	}
}

func TestRetentionPreviewRejectsClosedAndUsedOperations(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	r.setIndexKey(key)
	var ids []string
	for i, marker := range []string{"old", "next", "latest"} {
		raw, objects := synthetic(t, tt, writer, uint64(i+1), marker)
		id, err := r.Receive(ctx, raw, fetch(objects))
		ok(t, err)
		ids = append(ids, id)
	}
	now := time.Now().Unix()
	selection := RetentionSelection{
		Format: RetentionSelectionFormat, Operation: Hash([]byte("closed before retirement")),
		KeepLatest: 1, OlderThanUnix: now - 30, MaxRetire: 1, StartUnix: now - 60, ExpiresUnix: now + 600,
	}
	reject := func(stage string, want error) {
		t.Helper()
		name := filepath.Join(dir, "state.json")
		before, err := os.ReadFile(name)
		ok(t, err)
		if draft, err := r.PreviewRetention(ctx, r.indexNode, selection); draft != nil || !errors.Is(err, want) {
			t.Fatalf("%s: got draft %v and error %v, want no draft and %v", stage, draft, err, want)
		}
		after, err := os.ReadFile(name)
		ok(t, err)
		if !bytes.Equal(before, after) {
			t.Fatal(stage, "rejected preview modified the index")
		}
	}
	grant, err := SignRetentionProtection(RetentionProtection{
		Format: RetentionProtectionFormat, Domain: tt.Domain, Repository: tt.Repository, Epoch: tt.Epoch,
		Action: "CLOSE", Node: r.indexNode, Operation: selection.Operation, NotBefore: selection.StartUnix, ExpiresUnix: selection.ExpiresUnix,
	}, maintenance)
	ok(t, err)
	_, err = r.ApplyRetentionProtection(ctx, grant, nil)
	ok(t, err)
	reject("closed", ErrRetirementClosed)

	selection.Operation = Hash([]byte("original retirement"))
	draft, err := r.PreviewRetention(ctx, r.indexNode, selection)
	ok(t, err)
	if draft == nil || !slices.Equal(draft.Retire, ids[:1]) {
		t.Fatal("expected the oldest generation", draft)
	}
	signed, err := SignPermit(*draft, maintenance)
	ok(t, err)
	for _, stage := range []string{"gc-plan-durable", "retirement-authority-durable", "retirement-durable"} {
		r.Fault = func(point string) error {
			if point == stage {
				return ioFailure
			}
			return nil
		}
		removed, err := r.MaintainOnNode(ctx, signed, r.indexNode, nil)
		r.Fault = nil
		if removed != 0 || !errors.Is(err, ioFailure) {
			t.Fatal("did not stop before deletion", stage, removed, err)
		}
		reject(stage, ErrConflict)
	}
	_, err = r.MaintainOnNode(ctx, signed, r.indexNode, nil)
	ok(t, err)
	reject("completed", ErrConflict)
	// Losing the frozen plan does not make the signed operation ID reusable.
	ok(t, os.Remove(filepath.Join(dir, gcName(selection.Operation))))
	reject("completed without plan", ErrConflict)
	selection.Operation = Hash([]byte("fresh retirement"))
	next, err := r.PreviewRetention(ctx, r.indexNode, selection)
	ok(t, err)
	if next == nil || next.Operation != selection.Operation || !slices.Equal(next.Retire, ids[1:2]) {
		t.Fatal("fresh operation did not select the next eligible generation", next)
	}
	ok(t, r.VerifyComplete(ctx, ids[2]))
}
