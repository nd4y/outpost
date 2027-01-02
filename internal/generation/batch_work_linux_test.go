package generation

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func batchWorkCatalog(t *testing.T, tt Trust, key ed25519.PrivateKey, seq uint64, marker string, count int) ([]byte, map[string][]byte) {
	t.Helper()
	root := []byte("opaque batch-work kit " + marker)
	objects := map[string][]byte{Hash(root): root}
	kit := Kit{File: Hash([]byte("batch-work file")), Version: Hash([]byte(marker)), Root: Object{Hash(root), len(root)}}
	for i := 0; i < count; i++ {
		data := []byte(fmt.Sprintf("ciphertext %s %04d", marker, i))
		objects[Hash(data)] = data
		kit.Objects = append(kit.Objects, Object{Hash(data), len(data)})
	}
	sort.Slice(kit.Objects, func(i, j int) bool { return kit.Objects[i].ID < kit.Objects[j].ID })
	c := Catalog{Format: Format, Domain: tt.Domain, Repository: tt.Repository, Epoch: tt.Epoch, Sequence: seq,
		SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat, Kits: []Kit{kit}}
	if seq > 1 {
		c.Parent = Hash([]byte("trusted prior checkpoint"))
	}
	raw, err := SignCatalog(c, key)
	ok(t, err)
	return raw, objects
}

func TestBatchedVerificationStampWorkIsLinear(t *testing.T) {
	tt, key, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	raw, objects := batchWorkCatalog(t, tt, key, 1, "linear", 64)
	id, err := r.Begin(ctx, raw)
	ok(t, err)
	var total int64
	for object, data := range objects {
		ok(t, r.Put(ctx, id, object, data))
		total += int64(len(data))
	}
	checks := 0
	r.Fault = func(point string) error {
		if point == "verification-object-stamp" {
			checks++
		}
		return nil
	}
	var read int64
	var final BatchResult
	steps := 0
	for ; steps <= len(objects); steps++ {
		step, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, func(Object) ([]byte, error) {
			t.Fatal("prepopulated ciphertext was fetched again")
			return nil, ErrIncomplete
		})
		ok(t, err)
		read += step.ReadBytes
		if step.WrittenBytes != 0 || (steps+1 < len(objects) && step.Complete) {
			t.Fatal("unexpected copy or early completion", steps, step)
		}
		if step.Complete {
			final = step
			steps++
			break
		}
	}
	if !final.Complete || steps != len(objects) || read != total {
		t.Fatal("bounded batches did not verify every payload exactly once", steps, read, total, final)
	}
	replay, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, err)
	if !replay.Complete || replay.ReadBytes != 0 || replay.VerifiedAt != final.VerifiedAt {
		t.Fatal("completed replay lost its original proof", replay, final)
	}
	r.Fault = nil
	ok(t, r.VerifyComplete(ctx, id))
	t.Logf("BATCH_STAMP_WORK objects=%d steps=%d stampChecks=%d readBytes=%d fullScrub=PASS", len(objects), steps, checks, read)
	if checks > 3*len(objects) {
		t.Fatalf("verified prefix stamp work is not linear: got %d checks for %d objects", checks, len(objects))
	}
}

func TestBatchedFinalStampInvalidationIsDurableBeforePublication(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrupt=%t", corrupt), func(t *testing.T) {
			tt, key, _ := trust(t)
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, tt)
			old, oldObjects := synthetic(t, tt, key, 1, "prior-good")
			oldID, err := r.Receive(ctx, old, fetch(oldObjects))
			ok(t, err)
			raw, objects := batchWorkCatalog(t, tt, key, 2, "changed-during-final-batch", 3)
			id, err := r.Begin(ctx, raw)
			ok(t, err)
			refs, err := Dependencies(raw, tt)
			ok(t, err)
			victim, missing := refs[0], refs[len(refs)-1]
			for _, ref := range refs[:len(refs)-1] {
				ok(t, r.Put(ctx, id, ref.ID, objects[ref.ID]))
				step, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
				ok(t, err)
				if step.Complete {
					t.Fatal("unfinished fixture completed", step)
				}
			}
			step, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, func(ref Object) ([]byte, error) {
				if ref != missing {
					t.Fatal("unexpected final fetch", ref)
				}
				data := append([]byte(nil), objects[victim.ID]...)
				if corrupt {
					data[0] ^= 1
				}
				// A new inode invalidates the old proof even when bytes are equal.
				replacement := filepath.Join(dir, "replacement")
				ok(t, os.WriteFile(replacement, data, 0600))
				ok(t, os.Rename(replacement, filepath.Join(dir, "objects", victim.ID)))
				return objects[ref.ID], nil
			})
			if !errors.Is(err, ErrIncomplete) || step.Complete {
				t.Fatal("final stamp change was not rejected", step, err)
			}
			stored, err := os.ReadFile(filepath.Join(dir, "verification", id))
			ok(t, err)
			var proof verificationState
			ok(t, json.Unmarshal(stored, &proof))
			if _, exists := proof.Objects[victim.ID]; exists || proof.CompletedAt != 0 {
				t.Fatal("invalidated proof remained durable", proof.CompletedAt, exists)
			}
			status, err := r.Status(ctx)
			ok(t, err)
			if status.LatestComplete != oldID {
				t.Fatal("invalidated candidate changed the previous complete head", status)
			}
			ok(t, r.Close())
			r, err = Open(dir, tt, false)
			ok(t, err)
			defer r.Close()
			retry, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
			if corrupt {
				if !errors.Is(err, ErrIncomplete) || retry.Complete {
					t.Fatal("reopened progress trusted changed ciphertext", retry, err)
				}
			} else {
				ok(t, err)
				if !retry.Complete || retry.ReadBytes != int64(victim.Bytes) || retry.WrittenBytes != 0 {
					t.Fatal("unchanged replacement was not reverified without refetch", retry)
				}
				ok(t, r.VerifyComplete(ctx, id))
			}
			ok(t, r.VerifyComplete(ctx, oldID))
		})
	}
}

func TestIngressBatchSeparatesBaseReadsFromWrites(t *testing.T) {
	tt, key, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	raw, objects := batchWorkCatalog(t, tt, key, 1, "delta", 20)
	id, err := r.Begin(ctx, raw)
	ok(t, err)
	refs, err := Dependencies(raw, tt)
	ok(t, err)
	baseOnly := func(ref Object) bool { return ref != refs[10] && ref != refs[11] }
	for _, ref := range refs {
		if baseOnly(ref) {
			ok(t, r.Put(ctx, id, ref.ID, objects[ref.ID]))
		}
	}
	fetched, done := 0, 0
	load := func(ref Object) ([]byte, error) {
		if fetched >= 2 || ref != refs[10+fetched] {
			t.Fatal("unexpected fetch", ref)
		}
		fetched++
		return objects[ref.ID], nil
	}
	for _, count := range []int{8, 2, 1, 1, 8, 1} {
		fresh := 0
		r.Fault = func(point string) error {
			if point == "catalog-content-read" {
				fresh++
			}
			return nil
		}
		step, err := r.ReceiveIngressBatch(ctx, raw, load, baseOnly)
		ok(t, err)
		r.Fault = nil
		var read, written int64
		for _, ref := range refs[done : done+count] {
			read += int64(ref.Bytes)
			if !baseOnly(ref) {
				written += int64(ref.Bytes)
			}
		}
		done += count
		// Existing candidate admission, selection and commit must all read fresh bytes.
		if fresh < 3 || step.Generation != id || step.TotalObjects != len(refs) || step.VerifiedObjects != done ||
			step.Complete != (done == len(refs)) || step.ReadBytes != read || step.WrittenBytes != written {
			t.Fatal("incorrect verification or write boundary", done, step, fresh)
		}
		if done == 8 {
			ok(t, r.Close())
			r, err = Open(dir, tt, false)
			ok(t, err)
			defer r.Close()
		}
	}
	if fetched != 2 {
		t.Fatal("missing staged writes", fetched)
	}
	ok(t, r.VerifyComplete(ctx, id))
}

func TestIngressBatchNeverFetchesInvalidBase(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%t", missing), func(t *testing.T) {
			tt, key, _ := trust(t)
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, tt)
			raw, objects := batchWorkCatalog(t, tt, key, 1, "base", 3)
			id, err := r.Begin(ctx, raw)
			ok(t, err)
			for key, data := range objects {
				ok(t, r.Put(ctx, id, key, data))
			}
			refs, err := Dependencies(raw, tt)
			ok(t, err)
			victim := refs[1]
			path := filepath.Join(dir, "objects", victim.ID)
			if missing {
				ok(t, os.Remove(path))
			} else {
				data := append([]byte(nil), objects[victim.ID]...)
				data[0] ^= 1
				ok(t, os.WriteFile(path, data, 0600))
			}
			step, err := r.ReceiveIngressBatch(ctx, raw, func(Object) ([]byte, error) {
				t.Fatal("base verification attempted materialization")
				return nil, ErrIncomplete
			}, func(Object) bool { return true })
			if !errors.Is(err, ErrIncomplete) || step.Complete || step.ReadBytes != int64(refs[0].Bytes) || step.WrittenBytes != 0 {
				t.Fatal("corrupt or missing base accepted", step, err)
			}
			status, err := r.Status(ctx)
			ok(t, err)
			if status.LatestComplete != "" {
				t.Fatal("invalid base became complete")
			}
		})
	}
}

func pinnedIngressCatalog(t *testing.T, r *Replica, key ed25519.PrivateKey, prefix, writes, suffix, size int) ([]byte, []Object, map[string][]byte) {
	t.Helper()
	objects := make(map[string][]byte)
	refs := make([]Object, prefix+writes+suffix)
	for i := range refs {
		data := make([]byte, size)
		copy(data, fmt.Sprintf("ordinary ingress %04d", i))
		refs[i] = Object{Hash(data), len(data)}
		objects[refs[i].ID] = data
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })

	// Choose the changed run in dependency order, independent of the hashes.
	root := []byte("parent kit")
	objects[Hash(root)] = root
	kit := Kit{File: Hash([]byte("ordinary file")), Version: Hash([]byte("parent")), Root: Object{Hash(root), len(root)}}
	kit.Objects = append(append([]Object(nil), refs[:prefix]...), refs[prefix+writes:]...)
	c := Catalog{Format: Format, Domain: r.trust.Domain, Repository: r.trust.Repository, Epoch: r.trust.Epoch,
		Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat, Kits: []Kit{kit}}
	parent, err := SignCatalog(c, key)
	ok(t, err)
	id, err := r.Receive(ctx, parent, fetch(objects))
	ok(t, err)
	ok(t, r.Pin(ctx, Hash([]byte("ordinary parent pin")), id, "generation"))

	c.Sequence, c.Parent = 2, id
	c.Kits[0].Version = Hash([]byte("child"))
	c.Kits[0].Root = refs[prefix]
	c.Kits[0].Objects = append(append([]Object(nil), refs[:prefix]...), refs[prefix+1:]...)
	raw, err := SignCatalog(c, key)
	ok(t, err)
	return raw, refs, objects
}

func TestOrdinaryIngressBatchPinnedParent(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		prefix, writes, suffix, size int
		steps                        []int
		damage                       string
	}{
		{"mixed-reopen", 10, 2, 9, 32, []int{10, 2, 9}, ""},
		{"object-limit", 1, 257, 1, 32, []int{1, 256, 1, 1}, ""},
		// 64 objects fill 8 MiB. A longer local run cannot add the second read budget.
		{"byte-limit", 65, 65, 1, 128 << 10, []int{64, 1, 64, 1, 1}, ""},
		{"missing-base", 10, 2, 9, 32, []int{10, 2}, "missing"},
		{"corrupt-base", 10, 2, 9, 32, []int{10, 2}, "corrupt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tt, key, _ := trust(t)
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, tt)
			raw, refs, objects := pinnedIngressCatalog(t, r, key, tc.prefix, tc.writes, tc.suffix, tc.size)
			id := Hash(raw)
			end := tc.prefix + tc.writes
			baseOnly := func(ref Object) bool { return ref.ID < refs[tc.prefix].ID || ref.ID >= refs[end].ID }
			fetched, done := 0, 0
			load := func(ref Object) ([]byte, error) {
				if fetched >= tc.writes || ref != refs[tc.prefix+fetched] {
					t.Fatal("unexpected source fetch", fetched, ref)
				}
				fetched++
				return objects[ref.ID], nil
			}
			for _, count := range tc.steps {
				step, err := r.ReceiveOrdinaryIngressBatch(ctx, raw, load, baseOnly)
				ok(t, err)
				read := int64(count * tc.size)
				var written int64
				if !baseOnly(refs[done]) {
					written = read
				}
				done += count
				if step.Generation != id || step.TotalObjects != len(refs) || step.VerifiedObjects != done ||
					step.ReadBytes != read || step.WrittenBytes != written || step.Complete != (done == len(refs)) {
					t.Fatal("unexpected ordinary ingress batch", done, step)
				}
				if done == tc.prefix || done == end {
					ok(t, r.Close())
					r, err = Open(dir, tt, false)
					ok(t, err)
					defer r.Close()
				}
			}
			if fetched != tc.writes {
				t.Fatal("missing source writes", fetched)
			}
			if tc.damage == "" {
				ok(t, r.VerifyComplete(ctx, id))
				return
			}
			victim := refs[end+1]
			path := filepath.Join(dir, "objects", victim.ID)
			if tc.damage == "missing" {
				ok(t, os.Remove(path))
			} else {
				data := append([]byte(nil), objects[victim.ID]...)
				data[0] ^= 1
				ok(t, os.WriteFile(path, data, 0600))
			}
			step, err := r.ReceiveOrdinaryIngressBatch(ctx, raw, load, baseOnly)
			if !errors.Is(err, ErrIncomplete) || step.Complete || step.ReadBytes != int64(refs[end].Bytes) || step.WrittenBytes != 0 {
				t.Fatal("invalid pinned object accepted or replaced", step, err)
			}
			status, err := r.Status(ctx)
			ok(t, err)
			if status.LatestComplete == id {
				t.Fatal("invalid child became the complete head", status)
			}
			if _, err := r.Catalog(ctx, id); !errors.Is(err, ErrIncomplete) {
				t.Fatal("invalid child became available", err)
			}
		})
	}
}
