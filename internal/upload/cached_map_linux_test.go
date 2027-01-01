package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestCachedPublicationRechecksDescriptorBeforeMarker(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	trust := f.authority.Generation
	raw, err := f.replicas[0].Catalog(t.Context(), f.id)
	must(t, err)
	refs, err := generation.Dependencies(raw, trust)
	must(t, err)
	if len(refs) == 0 {
		t.Fatal("expected a signed catalog with dependencies")
	}
	id := refs[0].ID
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			var gets atomic.Int64
			s := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				if r.Method == http.MethodGet && key == "blob-"+id {
					gets.Add(1)
				}
				return false
			})
			b := f.backend(t, s, 0)
			dir := filepath.Join(f.base, "map-journal-"+kind)
			must(t, os.Mkdir(dir, 0700))
			j, err := Open(dir, f.plan(t, s, 1, 500), f.workers[0].ID, f.authority, true)
			must(t, err)
			defer j.Close()
			j.Readback.MaxAgeSeconds = 3600
			withAudit := func(run func(*cloudAudit)) {
				t.Helper()
				a, err := j.newAudit(ctx, b)
				must(t, err)
				defer a.close()
				run(a)
			}

			// Seal the objects without publishing the catalog or its marker.
			for _, ref := range refs {
				data, err := f.replicas[0].ReadObject(ctx, f.id, ref)
				must(t, err)
				must(t, b.PutBlob(ctx, ref, data))
			}
			path := s.Path("blob-" + id)
			original, err := os.ReadFile(path)
			must(t, err)
			var changed storage.Blob
			must(t, json.Unmarshal(original, &changed))
			changed.Parts[0].ID = storage.Hash([]byte("different physical part"))
			replacement, err := json.Marshal(changed)
			must(t, err)

			for _, state := range []string{"missing", "replaced", "intact"} {
				// Each retry starts with the original map restored. A revoked
				// proof must stay absent across reopen until a fresh readback.
				var saved blobEvidence
				withAudit(func(a *cloudAudit) {
					if _, ok := a.proofs[id]; ok {
						t.Fatal(state, "unexpected durable evidence before readback")
					}
					must(t, a.verify(ctx, id, false))
					saved = a.proofs[id]
					if saved.Reused || !a.usable(id) {
						t.Fatal(state, "expected fresh payload evidence")
					}
				})
				withAudit(func(a *cloudAudit) {
					before := gets.Load()
					reuse, err := a.reusable(ctx, id)
					must(t, err)
					if !reuse || !a.proofs[id].Reused || a.proofs[id].Record != saved.Record || gets.Load()-before != 1 {
						t.Fatal(state, "expected one map check and the original saved proof")
					}
					// PublishChecked rejects an invalid catalog before its callback.
					// Any GET of this map here would be a preliminary read.
					if err := a.publish(ctx, nil, trust); !errors.Is(err, generation.ErrInvalid) || gets.Load()-before != 1 || a.verified[id] {
						t.Fatal(state, "preparation rechecked or certified the cached map", err)
					}
					switch state {
					case "missing":
						must(t, os.Remove(path))
					case "replaced":
						must(t, os.WriteFile(path, replacement, 0600))
					}
					err = a.publish(ctx, raw, trust)
					if n := gets.Load() - before - 1; n != 1 {
						t.Fatalf("%s: expected one publication map GET, got %d", state, n)
					}
					writes := s.Snapshot().Writes["complete-"+f.id]
					if state == "intact" {
						must(t, err)
						got, err := b.Catalog(ctx, f.id, trust)
						must(t, err)
						if writes != 1 || !bytes.Equal(got, raw) || !a.verified[id] || !a.proofs[id].Reused || a.proofs[id].Record != saved.Record {
							t.Fatal("retry did not publish the exact catalog with the original evidence")
						}
						return
					}
					if state == "missing" && !storage.Missing(err) || state == "replaced" && !errors.Is(err, storage.ErrConflict) {
						t.Fatal(state, "unexpected publication outcome", err)
					}
					if _, ok := a.proofs[id]; ok || a.skipChecked[id] || a.verified[id] || writes != 0 {
						t.Fatal(state, "invalid map retained evidence or published a marker")
					}
					if _, err := b.Catalog(ctx, f.id, trust); !storage.Missing(err) {
						t.Fatal(state, "generation was not absent", err)
					}
					must(t, os.WriteFile(path, original, 0600))
				})
			}
		})
	}
}
