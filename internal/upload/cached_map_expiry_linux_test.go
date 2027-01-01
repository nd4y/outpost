//go:build linux

package upload

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the boundary between the part scheduler and the publication
// callback. Loading a payload record alone cannot prove a remote map.
func TestDescriptorPreparationRequiresLiveProofAndCurrentEpoch(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := fixtureBytes(t, 96<<10)
			f.childTimeout = 2 * time.Minute
			var descriptors, bodies atomic.Int32
			s := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				if r.Method == http.MethodGet {
					if strings.HasPrefix(key, "blob-") {
						descriptors.Add(1)
					}
					if strings.HasPrefix(key, "part-") {
						bodies.Add(1)
					}
				}
				return false
			})
			dir := filepath.Join(f.base, "prepare")
			must(t, os.Mkdir(dir, 0700))
			j, err := Open(dir, f.plan(t, s, 1, 1000), f.workers[0].ID, f.authority, true)
			must(t, err)
			defer j.Close()
			b := f.backend(t, s, 0)
			blob := j.plan.Blobs[0]
			id := blob.Object.ID
			data, err := f.replicas[0].ReadObject(ctx, f.id, blob.Object)
			must(t, err)
			must(t, b.PutBlob(ctx, blob.Object, data))
			j.Readback.MaxAgeSeconds = 3600
			open := func() *cloudAudit {
				t.Helper()
				a, e := j.newAudit(ctx, b)
				must(t, e)
				return a
			}
			seed := open()
			must(t, seed.verify(ctx, id, false))
			seed.close()

			cold := open()
			if !cold.usable(id) || cold.skipChecked[id] {
				t.Fatal("persisted proof crossed the map check boundary")
			}
			descriptors.Store(0)
			bodies.Store(0)
			must(t, cold.prepareDescriptor(ctx, id))
			if descriptors.Load() != 1 || bodies.Load() != 0 {
				t.Fatal("an unchecked map needs one GET, without payload reads")
			}
			cold.close()

			checked := open()
			defer checked.close()
			ok, err := checked.reusable(ctx, id)
			must(t, err)
			if !ok {
				t.Fatal("map was not checked")
			}
			descriptors.Store(0)
			must(t, checked.prepareDescriptor(ctx, id))
			if descriptors.Load() != 0 || bodies.Load() != 0 || checked.verified[id] {
				t.Fatal("preparation read a checked map or counted it as verification")
			}
			cancelled, stop := context.WithCancel(ctx)
			stop()
			if err := checked.prepareDescriptor(cancelled, id); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost during preparation", err)
			}
			// The map was checked, but its supporting observation has expired
			// locally. Do not extend its lifetime by merely re-reading the map.
			old := checked.proofs[id]
			old.ObservedUnix = time.Now().Unix() - checked.maxAge - 1
			checked.proofs[id] = old
			must(t, checked.prepareDescriptor(ctx, id))
			if descriptors.Load() != 1 || int(bodies.Load()) != len(blob.Parts) || !checked.usable(id) ||
				checked.proofs[id].ObservedUnix <= old.ObservedUnix {
				t.Fatal("expired observation bypassed independent readback", descriptors.Load(), bodies.Load())
			}
			// A concurrent audit can revoke the reusable proof in the shared store.
			peer := open()
			must(t, peer.invalidate(ctx, id))
			peer.close()
			descriptors.Store(0)
			bodies.Store(0)
			if err := checked.prepareDescriptor(ctx, id); !errors.Is(err, storage.ErrUnavailable) ||
				descriptors.Load() != 0 || bodies.Load() != 0 {
				t.Fatal("revoked proof did not stop preparation before remote I/O", err)
			}
		})
	}
}
