package upload

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestDescriptorMoveRetryReconcilesStagedAttempt(t *testing.T) {
	ctx := t.Context()
	f := fixtureBytes(t, 4<<10)
	source := f.replicas[0]
	catalog, err := source.Catalog(ctx, f.id)
	must(t, err)
	refs, err := generation.Dependencies(catalog, f.authority.Generation)
	must(t, err)
	key := "blob-" + refs[0].ID

	first, cancel := context.WithCancel(ctx)
	defer cancel()
	var moves atomic.Int32
	target := f.externalServer(t, teststore.Options{Kind: "webdav", MoveOnly: true,
		Before: func(_ http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
			// Count rejected retries too, before the store checks Overwrite.
			if r.Method == "MOVE" && strings.HasSuffix(r.Header.Get("Destination"), "-"+key) {
				moves.Add(1)
			}
			return false
		},
		AfterWrite: func(_ http.ResponseWriter, r *http.Request, _, name string, _ []byte) bool {
			if r.Method == "MOVE" && name == key && first.Err() == nil {
				// The rename is durable. Stop the worker before it can read back.
				cancel()
				panic(http.ErrAbortHandler)
			}
			return false
		},
	})
	plan := f.plan(t, target, 1, 60000)
	dir := teststore.Root(t)
	worker := f.workers[0].ID
	j, err := Open(dir, plan, worker, f.authority, true)
	must(t, err)
	b := f.backend(t, target, 0)
	_, err = j.Run(first, source, b, f.keys[0])
	must(t, j.Close())
	if !errors.Is(err, context.Canceled) || moves.Load() != 1 || target.Snapshot().Writes["complete-"+f.id] != 0 {
		t.Fatal("expected interruption after the first descriptor MOVE", err)
	}

	j, err = Open(dir, plan, worker, f.authority, false)
	must(t, err)
	defer j.Close()
	body, err := b.Get(ctx, key)
	must(t, err)
	attempt := func(phase string) string {
		t.Helper()
		book, err := storage.OpenMoveBook(ctx, j.moveBookOptions())
		must(t, err)
		defer book.Close()
		var attempts []storage.MoveAttempt
		must(t, book.WithRecord(ctx, j.plan.Profile.ID(), key, storage.Hash(body), len(body), func(tx storage.MoveTransaction) error {
			attempts = tx.State().Attempts
			return nil
		}))
		if len(attempts) != 1 || attempts[0].Phase != phase || attempts[0].Nonce == "" {
			t.Fatalf("expected one %s descriptor attempt", phase)
		}
		return attempts[0].Nonce
	}
	nonce := attempt("STAGED")
	_, err = j.Run(ctx, source, b, f.keys[0])
	must(t, err)
	if attempt("PUBLISHED") != nonce || moves.Load() != 1 {
		t.Fatal("retry replaced the descriptor attempt or repeated MOVE")
	}
	recoverBytes(t, f, target, f.id, f.version, f.data)
}
