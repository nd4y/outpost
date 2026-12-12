package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func TestCompleteTargetCannotCertifyDifferentPlannedParts(t *testing.T) {
	f := fixtureBytes(t, 512<<10)
	s := f.server(t, "webdav", 0, nil)
	raw := f.plan(t, s, 1, 1000)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run := func(name string, plan []byte) error {
		dir := filepath.Join(f.base, name)
		must(t, os.Mkdir(dir, 0700))
		j, e := Open(dir, plan, f.workers[0].ID, f.authority, true)
		must(t, e)
		defer j.Close()
		b := f.backend(t, s, 0)
		defer b.Close()
		_, e = j.Run(ctx, f.replicas[0], b, f.keys[0])
		return e
	}
	must(t, run("valid-target", raw))
	wrong := changePlan(t, f, raw, func(p *Plan) {
		p.Operation = storage.Hash([]byte("different planned part map"))
		p.Blobs[0].Parts[0].ID = storage.Hash([]byte("part absent from actual descriptor"))
	})
	if e := run("wrong-part-map", wrong); !errors.Is(e, storage.ErrConflict) {
		t.Fatal("complete object certified different planned parts", e)
	}
}

func TestMissingRepairRequiresCurrentDescriptors(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := fixtureBytes(t, 128<<10)
			var puts atomic.Int64
			target := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, _ string, _ []byte) bool {
				if r.Method == http.MethodPut {
					puts.Add(1)
				}
				return false
			})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			grant, err := SignDelegation(Delegation{
				Format: DelegationFormat, Trust: f.authority.Generation, Epoch: 1, Profile: profile(target),
				AllowedClasses: []string{"trusted"}, Workers: f.workers[:1], AllowMissingRepair: true,
				StartMillis: time.Now().Add(-time.Second).UnixMilli(), ExpiresUnix: f.expiresUnix(), SlotMillis: 5000,
			}, f.planner)
			must(t, err)
			raw, err := BuildDerived(ctx, f.replicas[0], f.id, grant, f.authority)
			must(t, err)
			open := func(name string, plan []byte) *Journal {
				t.Helper()
				dir := filepath.Join(f.base, name)
				must(t, os.Mkdir(dir, 0700))
				j, err := Open(dir, plan, f.workers[0].ID, f.authority, true)
				must(t, err)
				t.Cleanup(func() { j.Close() })
				return j
			}
			backend := f.backend(t, target, 0)
			run := func(j *Journal) error {
				_, err := j.Run(ctx, f.replicas[0], backend, f.keys[0])
				return err
			}
			original := open("initial", raw)
			must(t, run(original))
			blob := original.plan.Blobs[0]
			part := blob.Parts[0]
			partPath := target.Path("part-" + part.ID)
			mapPath := target.Path("blob-" + blob.Object.ID)
			descriptor, err := os.ReadFile(mapPath)
			must(t, err)
			must(t, os.Remove(partPath))
			repairPlan, err := DeriveMissingRepair(raw, f.authority, MissingRepair{Part: part.ID, ObservedUnix: time.Now().Unix()})
			must(t, err)
			repair := open("repair", repairPlan)
			refuse := func(want error) {
				t.Helper()
				before := puts.Load()
				err := run(repair)
				if !errors.Is(err, want) || puts.Load() != before {
					t.Fatalf("invalid descriptor allowed repair: error %v, PUTs %d", err, puts.Load()-before)
				}
				state, err := repair.Status(ctx)
				must(t, err)
				if _, err := os.Stat(partPath); !errors.Is(err, os.ErrNotExist) || state.Receipt != nil || len(state.Parts) != 0 {
					t.Fatal("invalid descriptor allowed payload, progress or receipt")
				}
			}
			markerPath := target.Path("complete-" + f.id)
			marker, err := os.ReadFile(markerPath)
			must(t, err)
			must(t, os.Remove(markerPath))
			refuse(storage.ErrNotFound)
			must(t, os.WriteFile(markerPath, marker, 0600))
			// Model a second descriptor referring to the same physical part.
			// The first descriptor still matches, but the second is absent.
			shared := blob
			shared.Object.ID = storage.Hash([]byte("second object using the missing part"))
			sharedPlan := repair.plan
			sharedPlan.Blobs = []storage.Blob{blob, shared}
			check := &Journal{plan: sharedPlan, authority: f.authority}
			if err := check.checkRepairTarget(ctx, backend, part); !errors.Is(err, storage.ErrNotFound) {
				t.Fatal("deduplication hid a missing descriptor", err)
			}
			must(t, os.Remove(mapPath))
			refuse(storage.ErrNotFound)
			var changed storage.Blob
			must(t, json.Unmarshal(descriptor, &changed))
			changed.Parts[0].ID = storage.Hash([]byte("conflicting descriptor"))
			conflict, err := json.Marshal(changed)
			must(t, err)
			must(t, os.WriteFile(mapPath, conflict, 0600))
			refuse(storage.ErrConflict)
			must(t, os.WriteFile(mapPath, []byte("{"), 0600))
			refuse(storage.ErrIntegrity)
			must(t, os.WriteFile(mapPath, descriptor, 0600))
			must(t, run(repair))
			got, err := os.ReadFile(partPath)
			must(t, err)
			after, err := os.ReadFile(mapPath)
			must(t, err)
			state, err := repair.Status(ctx)
			must(t, err)
			if storage.Hash(got) != part.ID || !bytes.Equal(after, descriptor) || state.Receipt == nil {
				t.Fatal("retry failed to restore the exact part under the original descriptor")
			}
		})
	}
}
