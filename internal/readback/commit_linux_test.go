package readback

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
)

func TestRememberOneCheckedRejectsInvalidCommit(t *testing.T) {
	store, err := statefile.Open(filepath.Join(t.TempDir(), "cache"), MaxPage, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c := Cache{Store: store, Scope: generation.Hash([]byte("test scope"))}
	ref := generation.Object{ID: generation.Hash([]byte("test object")), Bytes: 11}
	now := time.Now()
	r := Record{Bytes: ref.Bytes, ObservedUnix: now.Unix() - 10}
	ctx := t.Context()
	stopped, stop := context.WithCancel(ctx)
	stop()
	forbidden := func() error { t.Fatal("sealed rejected progress"); return nil }
	if err = c.RememberOneChecked(stopped, ref, r, now, forbidden); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err = c.RememberOneChecked(ctx, ref, r, now, func() error { return ErrInvalid }); !errors.Is(err, ErrInvalid) {
		t.Fatal("seal failure lost", err)
	}
	writes := 0
	err = store.SetAdmission(ctx, func(string, int) (func(bool) error, error) {
		writes++
		return nil, statefile.ErrCapacity
	})
	if err != nil {
		t.Fatal(err)
	}
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	err = c.RememberOneChecked(interrupted, ref, r, now, func() error { cancel(); return nil })
	if writes != 1 || !errors.Is(err, statefile.ErrCapacity) || errors.Is(err, context.Canceled) {
		t.Fatal("cancellation masked a refused write", writes, err)
	}
	got, err := c.Lookup(ctx, []generation.Object{ref}, now, 60)
	if err != nil || len(got) != 0 {
		t.Fatal("failed commit left reusable evidence", err)
	}
	if err = store.SetAdmission(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err = store.Write(c.name(ref.ID[:2]), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err = c.RememberOneChecked(ctx, ref, r, now, forbidden); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed evidence accepted", err)
	}
	if _, err = c.Lookup(ctx, []generation.Object{ref}, now, 60); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed page overwritten", err)
	}
}
