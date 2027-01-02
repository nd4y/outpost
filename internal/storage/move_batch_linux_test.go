package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/statefile"
)

func TestMoveBookPreparesBoundedKeysCrashSafely(t *testing.T) {
	keys := []string{"layout", "part-" + Hash([]byte("part"))}
	prefix := Hash([]byte(keys[0]))[:3]
	if prefix == Hash([]byte(keys[1]))[:3] {
		t.Fatal("need two distinct bucket prefixes")
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Run("bounds-and-existing-record", func(t *testing.T) {
		ctx := t.Context()
		_, o := moveBookFixture(t)
		b := openMoveTest(t, o)
		defer b.Close()
		var writes int
		b.o.Fault = func(string) error {
			writes++
			return nil
		}
		for _, bad := range [][]string{nil, {keys[0], "../bad"}, {strings.Repeat("a", 171)}, append(slices.Repeat(keys, 16), keys[0])} {
			if err := b.PrepareKeys(ctx, bad); !errors.Is(err, ErrDenied) {
				t.Fatal("invalid group accepted", err)
			}
		}
		if writes != 0 {
			t.Fatal("invalid group changed the book")
		}
		check(t, b.PrepareKeys(ctx, slices.Repeat(keys, 16)))
		if writes != 4 {
			t.Fatal("two distinct buckets should cost four writes", writes)
		}
		var original MoveAttempt
		record := func(fn func(MoveTransaction) error) error {
			return b.WithRecord(ctx, o.Profile.ID(), keys[0], Hash([]byte("x")), 1, fn)
		}
		check(t, record(func(tx MoveTransaction) error {
			var err error
			original, err = tx.Allocate()
			return err
		}))
		writes = 0
		check(t, b.PrepareKeys(ctx, keys))
		check(t, record(func(tx MoveTransaction) error {
			if !slices.Equal(tx.State().Attempts, []MoveAttempt{original}) {
				t.Fatal("preparation changed an existing attempt")
			}
			return nil
		}))
		if writes != 0 {
			t.Fatal("ready buckets rewritten")
		}
	})

	want := []string{"move-bucket-intent", "move-bucket-created", "move-bucket-created", "move-bucket-ready"}
	for cut, name := range []string{"intent", "first-bucket", "last-bucket", "ready"} {
		t.Run("reopen-after-"+name, func(t *testing.T) {
			ctx := t.Context()
			_, o := moveBookFixture(t)
			b := openMoveTest(t, o)
			interrupted := errors.New("lost reply after sync")
			var points []string
			o.Fault = func(point string) error {
				points = append(points, point)
				if len(points) == cut+1 {
					return interrupted
				}
				return nil
			}
			b.o.Fault = o.Fault
			err := b.PrepareKeys(ctx, keys)
			check(t, b.Close())
			if !errors.Is(err, interrupted) {
				t.Fatal("expected interrupted preparation", err)
			}
			o.Initialize = false
			b = openMoveTest(t, o)
			defer b.Close()
			check(t, b.PrepareKeys(ctx, keys))
			for _, key := range keys {
				check(t, b.WithRecord(ctx, o.Profile.ID(), key, Hash([]byte("x")), 1, func(tx MoveTransaction) error {
					if len(tx.State().Attempts) != 0 {
						t.Fatal("preparation allocated an attempt")
					}
					return nil
				}))
			}
			if !slices.Equal(points, want) {
				t.Fatal("unexpected writes across reopen", points)
			}
		})
	}

	for _, damage := range []string{"missing-ready", "wrong-scope", "untracked", "nonempty-allocating"} {
		t.Run(damage, func(t *testing.T) {
			ctx := t.Context()
			base, o := moveBookFixture(t)
			b := openMoveTest(t, o)
			defer b.Close()
			check(t, b.PrepareKeys(ctx, keys[:1]))
			name := "bucket-" + prefix + ".json"
			h, err := b.header()
			check(t, err)
			switch damage {
			case "missing-ready":
				check(t, os.Remove(filepath.Join(base, o.Directory, name)))
			case "wrong-scope":
				bucket, err := b.readBucket(prefix)
				check(t, err)
				bucket.Scope = Hash([]byte("different scope"))
				check(t, b.persist(ctx, name, bucket, "fixture"))
			case "untracked":
				delete(h.Buckets, prefix)
				check(t, b.persist(ctx, "book.json", h, "fixture"))
			case "nonempty-allocating":
				check(t, b.WithRecord(ctx, o.Profile.ID(), keys[0], Hash([]byte("x")), 1, func(tx MoveTransaction) error {
					_, err := tx.Allocate()
					return err
				}))
				h.Buckets[prefix] = "ALLOCATING"
				check(t, b.persist(ctx, "book.json", h, "fixture"))
			}
			b.o.Fault = func(string) error {
				t.Fatal("damaged group changed before rejection")
				return nil
			}
			if err := b.PrepareKeys(ctx, []string{keys[1], keys[0]}); err == nil {
				t.Fatal("damaged group accepted")
			}
		})
	}

	t.Run("guard-quota-and-reopen", func(t *testing.T) {
		ctx := t.Context()
		_, o := moveBookFixture(t)
		b := openMoveTest(t, o)
		b.o.Guard = func(context.Context) error { return ErrDenied }
		if err := b.PrepareKeys(ctx, keys); !errors.Is(err, ErrDenied) {
			t.Fatal("guard bypassed", err)
		}
		b.o.Guard = nil
		check(t, b.store.SetAdmission(ctx, func(name string, _ int) (func(bool) error, error) {
			if strings.HasPrefix(name, "bucket-") {
				return nil, statefile.ErrCapacity
			}
			return func(bool) error { return nil }, nil
		}))
		if err := b.PrepareKeys(ctx, keys); !errors.Is(err, ErrCapacity) || !errors.Is(err, statefile.ErrCapacity) {
			t.Fatal("bucket quota failure lost", err)
		}
		if err := b.PrepareKeys(ctx, keys); !errors.Is(err, ErrConflict) {
			t.Fatal("poisoned book reused", err)
		}
		check(t, b.Close())
		o.Initialize = false
		b = openMoveTest(t, o)
		defer b.Close()
		check(t, b.PrepareKeys(ctx, keys))
	})
}
