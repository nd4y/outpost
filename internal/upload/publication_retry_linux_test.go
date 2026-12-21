package upload

import (
	"errors"
	"net/http"
	"os"
	"sync"
	"testing"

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
