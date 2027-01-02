package generation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMaintenanceProtectsActiveReceiveAcrossRestart(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	one, data := synthetic(t, tt, writer, 1, "old")
	old, err := r.Receive(ctx, one, fetch(data))
	ok(t, err)
	raw, objects := synthetic(t, tt, writer, 2, "receiving")
	id, err := r.Begin(ctx, raw)
	ok(t, err)
	refs, err := Dependencies(raw, tt)
	ok(t, err)
	if len(refs) != 2 {
		t.Fatal("expected two distinct dependencies")
	}
	ok(t, r.Put(ctx, id, refs[0].ID, objects[refs[0].ID]))

	reject := func(targets ...string) {
		t.Helper()
		permission := permit(t, r, maintenance, targets...)
		p, err := verifyPermit(permission, tt)
		ok(t, err)
		before := forkFileBytes(t, dir, "state.json")
		if removed, err := r.Maintain(ctx, permission); removed != 0 || !errors.Is(err, ErrProtected) {
			t.Fatal("retired an active receive", removed, err)
		}
		if !bytes.Equal(before, forkFileBytes(t, dir, "state.json")) {
			t.Fatal("refusal changed the replica index")
		}
		for _, name := range []string{gcName(p.Operation), "retention.json"} {
			if _, err := r.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal left a plan or tombstone", err)
			}
		}
	}
	reject(id)
	// An older receive remains protected even alongside a valid target.
	three, data := synthetic(t, tt, writer, 3, "newest")
	latest, err := r.Receive(ctx, three, fetch(data))
	ok(t, err)
	reject(old, id)

	r = reopenBranchHistory(t, r, dir)
	status, err := r.Status(ctx)
	ok(t, err)
	if status.LatestComplete != latest || len(status.Receiving) != 1 || status.Receiving[0] != id {
		t.Fatal("lost the active receive or the latest complete catalog")
	}
	ok(t, r.VerifyComplete(ctx, old))
	fetched := 0
	resumed, err := r.Receive(ctx, raw, func(ref Object) ([]byte, error) {
		if ref != refs[1] {
			t.Fatal("requested the durable object again")
		}
		fetched++
		return objects[ref.ID], nil
	})
	ok(t, err)
	if resumed != id || fetched != 1 {
		t.Fatal("did not resume exactly the missing dependency", fetched)
	}
	ok(t, r.VerifyComplete(ctx, id))
	for _, ref := range refs {
		got, err := r.ReadObject(ctx, id, ref)
		ok(t, err)
		if !bytes.Equal(got, objects[ref.ID]) {
			t.Fatal("resumed object differs from the original")
		}
	}
	ok(t, r.VerifyComplete(ctx, latest))
}
