package generation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func watchRecoveryPayloadReads(t *testing.T, path string) func() map[string]int {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	ok(t, err)
	t.Cleanup(func() { ok(t, unix.Close(fd)) })
	wd, err := unix.InotifyAddWatch(fd, path, unix.IN_ONLYDIR|unix.IN_OPEN|unix.IN_ACCESS|unix.IN_CLOSE_NOWRITE)
	ok(t, err)
	return func() map[string]int {
		t.Helper()
		open := make(map[string]bool) // value records an actual content access
		reads := make(map[string]int)
		buf := make([]byte, 4096)
		for {
			n, err := unix.Read(fd, buf)
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			ok(t, err)
			for events := buf[:n]; len(events) != 0; {
				if len(events) < unix.SizeofInotifyEvent {
					t.Fatal("short object inotify event")
				}
				watch := int32(binary.NativeEndian.Uint32(events[:4]))
				mask := binary.NativeEndian.Uint32(events[4:8])
				length := int(binary.NativeEndian.Uint32(events[12:16]))
				if watch != int32(wd) || mask&(unix.IN_Q_OVERFLOW|unix.IN_IGNORED) != 0 {
					t.Fatal("object inotify watch lost events")
				}
				if length < 0 || length > len(events)-unix.SizeofInotifyEvent {
					t.Fatal("short object inotify name")
				}
				name := strings.TrimRight(string(events[unix.SizeofInotifyEvent:unix.SizeofInotifyEvent+length]), "\x00")
				events = events[unix.SizeofInotifyEvent+length:]
				if name == "" || mask&unix.IN_ISDIR != 0 {
					continue
				}
				// Count read sessions, not IN_ACCESS events. Linux can coalesce
				// adjacent accesses, but the OPEN/CLOSE events separate sessions.
				accessed, exists := open[name]
				switch mask {
				case unix.IN_OPEN:
					if exists {
						t.Fatal("overlapping opens invalidate the serial read measurement")
					}
					open[name] = false
				case unix.IN_ACCESS:
					if !exists {
						t.Fatal("object access without an open")
					}
					open[name] = true
				case unix.IN_CLOSE_NOWRITE:
					if !exists {
						t.Fatal("object close without an open")
					}
					if accessed {
						reads[name]++
					}
					delete(open, name)
				default:
					t.Fatal("unexpected object inotify event")
				}
			}
		}
		if len(open) != 0 {
			t.Fatal("a completed receive left an unmatched object read event")
		}
		return reads
	}
}

func TestRecoveryReadsExistingPayloadOnceBeforePublication(t *testing.T) {
	ctx := t.Context()
	policy, writer, _ := trust(t)
	objects := map[string][]byte{}
	object := func(s string) Object {
		data := []byte(s)
		ref := Object{ID: Hash(data), Bytes: len(data)}
		objects[ref.ID] = data
		return ref
	}
	baseRoot, patchedRoot := object("base root"), object("patched root")
	retained, replacement := object("retained payload"), object("replacement payload")
	makeCatalog := func(sequence uint64, parent string, root Object, refs ...Object) []byte {
		slices.SortFunc(refs, func(a, b Object) int { return strings.Compare(a.ID, b.ID) })
		raw, err := SignCatalog(Catalog{
			Format: Format, Domain: policy.Domain, Repository: policy.Repository, Epoch: policy.Epoch,
			Sequence: sequence, Parent: parent, SnapshotUnix: int64(sequence), Policy: 1, KitFormat: KitFormat,
			Kits: []Kit{{File: Hash([]byte("file")), Version: root.ID, Root: root, Objects: refs}},
		}, writer)
		ok(t, err)
		return raw
	}
	base := makeCatalog(1, "", baseRoot, retained)
	patch := makeCatalog(2, Hash(base), patchedRoot, retained, replacement)
	unchanged := makeCatalog(3, Hash(patch), patchedRoot, retained, replacement)

	for _, tc := range []struct {
		name      string
		recover   bool
		retained  int
		unchanged int
	}{
		{name: "recovery", recover: true, retained: 1, unchanged: 1},
		{name: "ordinary", retained: 2, unchanged: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, policy)
			readCounts := watchRecoveryPayloadReads(t, filepath.Join(dir, "objects"))
			receive := r.Receive
			if tc.recover {
				receive = r.ReceiveRecovery
			}
			for i, phase := range []struct {
				raw         []byte
				read, fetch map[string]int
			}{
				{base, map[string]int{baseRoot.ID: 1, retained.ID: 1}, map[string]int{baseRoot.ID: 1, retained.ID: 1}},
				{patch, map[string]int{patchedRoot.ID: 1, retained.ID: tc.retained, replacement.ID: 1}, map[string]int{patchedRoot.ID: 1, replacement.ID: 1}},
				{unchanged, map[string]int{patchedRoot.ID: tc.unchanged, retained.ID: tc.unchanged, replacement.ID: tc.unchanged}, nil},
			} {
				fetched := make(map[string]int)
				id, err := receive(ctx, phase.raw, func(ref Object) ([]byte, error) {
					fetched[ref.ID]++
					return fetch(objects)(ref)
				})
				ok(t, err)
				if got := readCounts(); !maps.Equal(got, phase.read) {
					t.Fatalf("generation %d: unexpected local read sessions (got %d objects, want %d)", i+1, len(got), len(phase.read))
				}
				if !maps.Equal(fetched, phase.fetch) {
					t.Fatalf("generation %d: fetched the wrong objects or fetched them more than once", i+1)
				}
				status, err := r.Status(ctx)
				ok(t, err)
				if id != Hash(phase.raw) || status.LatestComplete != id || len(status.Complete) != i+1 {
					t.Fatalf("generation %d did not publish exactly once", i+1)
				}
			}
		})
	}

	for _, mode := range []string{"resume", "ordinary-corruption", "recovery-corruption"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, policy)
			baseID, err := r.ReceiveRecovery(ctx, base, fetch(objects))
			ok(t, err)
			var accepted, missing Object
			interrupted := errors.New("interrupted fetch")
			patchID, err := r.ReceiveRecovery(ctx, patch, func(ref Object) ([]byte, error) {
				if ref.ID == retained.ID {
					t.Fatal("reception fetched an existing shared object")
				}
				if accepted.ID == "" {
					accepted = ref
					return fetch(objects)(ref)
				}
				missing = ref
				return nil, interrupted
			})
			if patchID != Hash(patch) || !errors.Is(err, interrupted) || accepted.ID == "" || missing.ID == "" || accepted == missing {
				t.Fatal("reception did not leave exactly one newly accepted object")
			}
			if mode != "resume" {
				bad := bytes.Clone(objects[accepted.ID])
				bad[0] ^= 0xff
				ok(t, os.WriteFile(filepath.Join(dir, "objects", accepted.ID), bad, 0600))
			}
			ok(t, r.Close())
			r, err = Open(dir, policy, false)
			ok(t, err)
			defer func() { ok(t, r.Close()) }()

			receive := r.ReceiveRecovery
			if mode == "ordinary-corruption" {
				receive = r.Receive
			}
			calls := 0
			id, err := receive(ctx, patch, func(ref Object) ([]byte, error) {
				if ref != missing {
					t.Fatal("retry fetched an object already recorded locally")
				}
				calls++
				return fetch(objects)(ref)
			})
			if id != patchID {
				t.Fatal("retry addressed a different generation")
			}
			status, statusErr := r.Status(ctx)
			ok(t, statusErr)
			if mode == "resume" {
				ok(t, err)
				if calls != 1 || status.LatestComplete != patchID {
					t.Fatal("reopened recovery did not fetch only the missing object and publish")
				}
				return
			}
			if !errors.Is(err, ErrIncomplete) {
				t.Fatalf("same-size corruption returned %v", err)
			}
			if mode == "ordinary-corruption" && calls != 0 || mode == "recovery-corruption" && calls != 1 {
				t.Fatalf("same-size corruption detected at the wrong stage, fetches=%d", calls)
			}
			if status.LatestComplete != baseID || slices.Contains(status.Complete, patchID) {
				t.Fatal("corrupt recovery changed the previous complete generation")
			}
			ok(t, r.VerifyComplete(ctx, baseID))
			if _, err := r.Catalog(ctx, patchID); !errors.Is(err, ErrIncomplete) {
				t.Fatalf("corrupt generation became readable: %v", err)
			}
		})
	}
}
