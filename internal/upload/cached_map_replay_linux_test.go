package upload

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/readback"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func TestCachedMapReplayUsesOneLessGetWithoutExtendingAge(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := fixtureBytes(t, 96<<10)
			previous := f.id
			_, original, err := f.store.LoadVersionContext(ctx, f.version)
			must(t, err)
			if len(original.Blocks) != 1 {
				t.Fatal("expected a single original data block")
			}
			retained := original.Blocks[0].Object
			type request struct{ method, key string }
			var mu sync.Mutex
			var trace []request
			server := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				mu.Lock()
				trace = append(trace, request{r.Method, key})
				mu.Unlock()
				return false
			})

			// Each signed operation gets its own journal and client. Only the
			// durable readback store and the actual remote objects survive.
			run := func(name string, initial bool) (Receipt, readback.Record, storage.Blob) {
				t.Helper()
				raw := f.plan(t, server, 1, 10000)
				dir := filepath.Join(f.base, name)
				must(t, os.Mkdir(dir, 0700))
				j, err := Open(dir, raw, f.workers[0].ID, f.authority, true)
				must(t, err)
				defer j.Close()
				cache, err := statefile.Open(filepath.Join(f.base, "readback"), readback.MaxPage, initial)
				must(t, err)
				defer cache.Close()
				j.Readback = ReadbackOptions{Store: cache, MaxAgeSeconds: 3600}
				b := f.backend(t, server, 0)
				mu.Lock()
				trace = nil
				mu.Unlock()
				result, err := j.Run(ctx, f.replicas[0], b, f.keys[0])
				must(t, err)
				state, err := j.Status(ctx)
				must(t, err)
				if result.CleanupPending || state.Phase != "COMPLETE" || state.Receipt == nil ||
					*state.Receipt != result.Receipt || result.Receipt.Generation != f.id ||
					result.Receipt.Operation != j.plan.Operation {
					t.Fatal("missing durable whole-generation receipt")
				}
				audit, err := j.newAudit(ctx, b)
				must(t, err)
				defer audit.close()
				proof, ok := audit.proofs[retained.ID]
				blob := audit.blobs[retained.ID]
				if !ok || !audit.usable(retained.ID) || proof.Bytes != retained.Bytes || len(blob.Parts) < 2 {
					t.Fatal("missing reusable evidence for the original multipart data object")
				}
				return result.Receipt, proof.Record, blob
			}

			first, proof, blob := run("initial", true)
			if first.Verification != "full-target-readback" || first.ObservedUnix > proof.ObservedUnix {
				t.Fatal("unexpected initial evidence")
			}
			// A zero prefix cuts at the minimum chunk boundary. The original
			// short suffix therefore retains its exact encrypted object.
			changed := append(make([]byte, 256<<10), f.data...)
			must(t, os.WriteFile(f.input, changed, 0640))
			next, err := f.store.Backup(ctx, f.input, filekit.BackupOptions{
				File: original.File, Previous: f.version, Names: original.Names,
			})
			must(t, err)
			_, current, err := f.store.LoadVersionContext(ctx, next.Version)
			must(t, err)
			if next.Version == f.version || len(current.Blocks) != 2 || current.Blocks[1] != original.Blocks[0] ||
				current.Blocks[0].Object == retained {
				t.Fatal("expected one new block and one unchanged block")
			}
			f.id, err = generation.Seal(ctx, f.store, []string{next.Version}, f.replicas[0], generation.Catalog{
				Format: generation.Format, Domain: f.authority.Generation.Domain, Repository: f.authority.Generation.Repository,
				Epoch: f.authority.Generation.Epoch, Sequence: 2, Parent: previous, SnapshotUnix: time.Now().Unix(),
				Policy: 1, KitFormat: generation.KitFormat,
			}, f.writer)
			must(t, err)
			// Make a refreshed timestamp distinguishable even on a fast disk.
			must(t, sleep(ctx, time.Until(time.Unix(proof.ObservedUnix+1, 0))))
			second, after, reused := run("delta", false)
			if second.Verification != "cached-target-readback" || second.ObservedUnix != proof.ObservedUnix ||
				after != proof || reused.Object != blob.Object || !slices.Equal(reused.Parts, blob.Parts) {
				t.Fatal("replay changed the retained map or renewed the original observation")
			}

			// Snapshot every request through durable completion, before either
			// independent restore reads the retained payload.
			mu.Lock()
			requests := slices.Clone(trace)
			mu.Unlock()
			mapGET := request{http.MethodGet, "blob-" + retained.ID}
			markerPUT := request{http.MethodPut, "complete-" + f.id}
			var events []request
			for _, r := range requests {
				if r.key == mapGET.key && r.method != http.MethodGet {
					t.Fatalf("unexpected %s of the retained descriptor", r.method)
				}
				if r == mapGET || r == markerPUT {
					events = append(events, r)
				}
				for _, part := range blob.Parts {
					if r.key == "part-"+part.ID {
						t.Fatalf("unexpected %s of a retained payload part", r.method)
					}
				}
			}
			// reusable and PublishChecked precede the marker. readTargetClosure
			// must check the map again after publication, before the receipt.
			if !slices.Equal(events, []request{mapGET, mapGET, markerPUT, mapGET}) {
				t.Fatalf("unexpected retained descriptor and publication sequence: %v", events)
			}
			for _, replica := range f.replicas {
				must(t, replica.Close())
			}
			must(t, f.store.Close())
			must(t, os.Remove(f.input))
			recoverBytes(t, f, server, previous, f.version, f.data)
			recoverBytes(t, f, server, f.id, next.Version, changed)
			t.Logf("%s cached replay: retained map GETs=%d, retained part GETs=0, original observation preserved, restored both versions", kind, len(events)-1)
		})
	}
}
