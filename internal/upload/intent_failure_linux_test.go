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

	"github.com/nd4y/outpost/internal/storage"
)

func TestLocalIntentFailureDoesNotAuthorizeUpload(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		for _, stage := range []string{"guard", "prepared", "reopened"} {
			t.Run(kind+"/"+stage, func(t *testing.T) {
				f := fixtureBytes(t, 4096)
				var refusals, reads, unexpected atomic.Int64
				target := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
					// Probe and plan binding precede local intent admission. Observe
					// attempted writes even if the endpoint never commits them.
					write := r.Method == http.MethodPut && (strings.HasPrefix(key, "claim-") ||
						strings.HasPrefix(key, "part-") || strings.HasPrefix(key, "blob-") ||
						strings.HasPrefix(key, "complete-"))
					if refusals.Load() != 0 || write {
						unexpected.Add(1)
						w.WriteHeader(http.StatusForbidden)
						return true
					}
					if r.Method == http.MethodGet && strings.HasPrefix(key, "part-") {
						// Leave the durable batch pending. The next prepared part
						// must recheck local admission without a remote 404.
						reads.Add(1)
						w.WriteHeader(http.StatusServiceUnavailable)
						return true
					}
					return false
				})
				raw := f.plan(t, target, 1, 10000)
				dir := filepath.Join(f.base, "intent-journal")
				must(t, os.Mkdir(dir, 0700))
				j, err := Open(dir, raw, f.workers[0].ID, f.authority, true)
				must(t, err)
				if stage == "reopened" {
					tasks, err := j.plan.Tasks()
					must(t, err)
					must(t, j.beginParts(t.Context(), []string{tasks[0].Part.ID}, 0))
					must(t, j.Close())
					j, err = Open(dir, raw, f.workers[0].ID, f.authority, false)
					must(t, err)
				}
				defer j.Close()
				refuse := func() error {
					refusals.Add(1)
					return storage.ErrNotFound
				}
				if stage == "guard" {
					j.Guard = func(context.Context) error { return refuse() }
				} else {
					j.CheckWrite = func(context.Context, string, int) error { return refuse() }
				}
				backend := f.backend(t, target, 0)
				_, runErr := j.Run(t.Context(), f.replicas[0], backend, f.keys[0])
				if unexpected.Load() != 0 || refusals.Load() != 1 || !errors.Is(runErr, storage.ErrNotFound) {
					t.Fatalf("local refusal lost: refusals=%d unexpected requests=%d missing error=%t",
						refusals.Load(), unexpected.Load(), errors.Is(runErr, storage.ErrNotFound))
				}
				state, err := j.Status(t.Context())
				must(t, err)
				// Even the first remote part read after reopen needs fresh
				// admission. The failed check cannot rewrite that one intent.
				if stage == "reopened" && len(state.Parts) != 1 {
					t.Fatal("reopen changed the pending batch before admission")
				}
				if (reads.Load() > 0) != (stage == "prepared") || (len(state.Parts) > 0) != (stage != "guard") {
					t.Fatalf("wrong intent boundary: part reads=%d intents=%d", reads.Load(), len(state.Parts))
				}
				for _, part := range state.Parts {
					if part.Complete || part.Attempts != 1 || part.SubmittedBytes != 0 {
						t.Fatal("refusal changed a durable pending intent")
					}
				}
				if state.Phase == "COMPLETE" || state.Receipt != nil {
					t.Fatal("local refusal admitted completion")
				}
				source, err := f.replicas[0].Status(t.Context())
				must(t, err)
				if _, ok := source.Pins[workerPin(j.planID, j.worker)]; !ok {
					t.Fatal("local refusal released source protection")
				}
			})
		}
	}
}
