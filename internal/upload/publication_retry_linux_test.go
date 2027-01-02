package upload

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPublicationRetryVerifiesExistingDescriptors(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := fixtureBytes(t, 128<<10)
			// Count attempts before the store can reject a duplicate PUT.
			var mu sync.Mutex
			puts := map[string]int{}
			target := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				if r.Method == http.MethodPut {
					mu.Lock()
					puts[key]++
					mu.Unlock()
				}
				return false
			})
			b := f.backend(t, target, 0)
			raw := f.plan(t, target, 1, 10000)
			plan, err := Verify(raw, f.authority)
			must(t, err)
			j := &Journal{plan: plan, authority: f.authority}
			if len(plan.Blobs) < 2 {
				t.Fatal("need two independent dependencies")
			}
			first := plan.Blobs[0]
			check := func(published int) {
				t.Helper()
				mu.Lock()
				defer mu.Unlock()
				desc, catalog, marker := puts["blob-"+first.Object.ID], puts["blob-"+f.id], puts["complete-"+f.id]
				if desc != 1 || catalog != published || marker != published {
					t.Fatalf("unexpected PUT attempts: descriptor=%d catalog=%d marker=%d", desc, catalog, marker)
				}
			}
			stage := func(blob storage.Blob) []byte {
				t.Helper()
				data, err := f.replicas[0].ReadObject(ctx, f.id, blob.Object)
				must(t, err)
				off := 0
				for _, part := range blob.Parts {
					must(t, b.PutPart(ctx, part, data[off:off+part.Bytes]))
					off += part.Bytes
				}
				return data
			}
			data := stage(first)
			var missing *storage.MissingPart
			if err := j.publish(ctx, b); !errors.As(err, &missing) {
				t.Fatal("partial publication did not report a missing part", err)
			}
			must(t, checkDescriptor(ctx, b, first))
			check(0)
			for _, blob := range plan.Blobs[1:] {
				stage(blob)
			}

			// A different signed part map cannot reuse the existing descriptor.
			other := changePlan(t, f, raw, func(p *Plan) {
				p.Operation = storage.Hash([]byte("alternate operation"))
				p.Blobs[0].Parts[0].ID = storage.Hash([]byte("different part"))
			})
			wrong, err := Verify(other, f.authority)
			must(t, err)
			mismatch := &Journal{plan: wrong, authority: f.authority}
			if err := mismatch.publish(ctx, b); !errors.Is(err, storage.ErrConflict) {
				t.Fatal("different part map did not block publication", err)
			}
			check(0)

			// Keep the valid descriptor but remove one part from the test store.
			lost := first.Parts[0]
			path := target.Path("part-" + lost.ID)
			corrupt := append([]byte(nil), data[:lost.Bytes]...)
			corrupt[0] ^= 1
			must(t, os.WriteFile(path, corrupt, 0600))
			if err := j.publish(ctx, b); !errors.Is(err, storage.ErrIntegrity) {
				t.Fatal("unchanged descriptor hid corrupt content", err)
			}
			check(0)
			must(t, os.Remove(path))
			if err := j.publish(ctx, b); !errors.As(err, &missing) || missing.Part != lost {
				t.Fatal("publication did not identify the lost payload", err)
			}
			check(0)
			must(t, b.PutPart(ctx, lost, data[:lost.Bytes]))
			must(t, j.publish(ctx, b))
			must(t, j.verifyComplete(ctx, b, nil))
			check(1)
		})
	}
}

func TestPublicationHintRechecksMissingTail(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := fixtureBytes(t, 192<<10)
			var mu sync.Mutex
			calls := map[string]int{}
			target := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				mu.Lock()
				calls[r.Method]++
				calls[r.Method+" "+key]++
				mu.Unlock()
				return false
			})
			count := func(key string) int {
				mu.Lock()
				defer mu.Unlock()
				return calls[key]
			}
			b := f.backend(t, target, 0)
			raw := f.plan(t, target, 3, 1000)
			dir := filepath.Join(f.base, "hint")
			must(t, os.Mkdir(dir, 0700))
			j, err := Open(dir, raw, f.workers[0].ID, f.authority, true)
			must(t, err)
			defer j.Close()

			// Pick both ends of a single unsealed blob. Omitting its last part
			// otherwise forces a fresh read of the entire prefix on each retry.
			var prefix, tail generation.Object
			data := map[string][]byte{}
			for _, blob := range j.plan.Blobs {
				if len(blob.Parts) >= 3 {
					prefix, tail = blob.Parts[0], blob.Parts[len(blob.Parts)-1]
				}
				body, err := f.replicas[0].ReadObject(ctx, f.id, blob.Object)
				must(t, err)
				off := 0
				for _, p := range blob.Parts {
					data[p.ID] = body[off : off+p.Bytes]
					must(t, b.PutPart(ctx, p, data[p.ID]))
					off += p.Bytes
				}
			}
			if prefix.ID == tail.ID {
				t.Fatal("need distinct early and late parts")
			}
			must(t, j.beginParts(ctx, []string{prefix.ID, tail.ID}, 0))
			must(t, j.doneParts(ctx, []partAcknowledgement{{id: prefix.ID}, {id: tail.ID}}))
			state, err := j.Status(ctx)
			must(t, err)
			var hint publicationHint
			marker := "PUT complete-" + f.id
			missing := func(want generation.Object) {
				t.Helper()
				err := hint.publish(ctx, j, b)
				var absent *storage.MissingPart
				if !errors.As(err, &absent) || absent.Part != want || count(marker) != 0 {
					t.Fatal("wrong missing part or premature marker", err)
				}
				_, err = j.resetMissingPart(ctx, err, state, nil, nil, nil)
				must(t, err)
			}
			early, late := "GET part-"+prefix.ID, "GET part-"+tail.ID
			firstPath := target.Path("part-" + prefix.ID)
			must(t, os.Remove(target.Path("part-"+tail.ID)))
			before := count(early)
			missing(tail)
			if count(early) != before+1 || !state.Parts[prefix.ID].Complete || state.Parts[tail.ID].Complete {
				t.Fatal("first scan or targeted acknowledgement reset failed")
			}
			// No old result is replayed. A new GET must observe the same loss.
			first, last, gets := count(early), count(late), count(http.MethodGet)
			saved := hint
			missing(tail)
			if count(http.MethodGet) != gets+1 || count(early) != first || count(late) != last+1 {
				t.Fatal("retry did not probe just the missing tail")
			}

			// Mismatched signed lengths cannot authorize even the probe.
			saved.part.Bytes++
			if err := saved.publish(ctx, j, b); !errors.Is(err, storage.ErrConflict) || count(late) != last+1 || count(marker) != 0 {
				t.Fatal("wrong hint length was not rejected", err)
			}

			// Repeated tail loss cannot permanently hide a second loss.
			must(t, os.Remove(firstPath))
			missing(prefix)
			if state.Parts[prefix.ID].Complete {
				t.Fatal("earlier missing part kept its acknowledgement")
			}
			must(t, b.PutPart(ctx, prefix, data[prefix.ID]))
			missing(tail)
			stale := hint
			stale.plan = storage.Hash([]byte("previous synthetic plan"))
			first = count(early)
			var absent *storage.MissingPart
			if err := stale.publish(ctx, j, b); !errors.As(err, &absent) || absent.Part != tail || count(early) != first+1 || count(marker) != 0 {
				t.Fatal("a stale hint replaced the current plan scan", err)
			}
			must(t, b.PutPart(ctx, tail, data[tail.ID]))

			// A successful targeted probe must still scan the prefix again.
			bad := append([]byte(nil), data[prefix.ID]...)
			bad[0] ^= 1
			must(t, os.WriteFile(firstPath, bad, 0600))
			first, last = count(early), count(late)
			if err := hint.publish(ctx, j, b); !errors.Is(err, storage.ErrIntegrity) || count(marker) != 0 || count(early) != first+1 || count(late) != last+1 {
				t.Fatal("intact tail hid a corrupt prefix", err)
			}
			must(t, os.Remove(firstPath))
			must(t, b.PutPart(ctx, prefix, data[prefix.ID]))
			must(t, hint.publish(ctx, j, b))
			must(t, j.verifyComplete(ctx, b, nil))
			if count(marker) != 1 {
				t.Fatal("expected exactly one final marker")
			}
		})
	}
}
