package worker

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
)

func TestWorkerCatalogUpgradeBlocksUntilExplicitRetry(t *testing.T) {
	if code := errorCode(errors.Join(generation.ErrIncomplete, generation.ErrUpgradeRequired)); code != "UPGRADE_REQUIRED" || !blocked(code) {
		t.Fatal("catalog incompatibility degraded to a damaged copy", code)
	}
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.Limits.AttemptMillis = 60000
			var calls atomic.Int32
			f.endpoint(t, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/catalog") {
						calls.Add(1)
						w.Header().Set("Outpost-Catalog-Status", "UPGRADE_REQUIRED")
						w.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			push, pull := f.jobs()
			job, executor := push, 0
			if mode == "pull" {
				job, executor = pull, 2
			}
			local := f.nodes[executor]
			f.config(t, 1, []control.Job{job})
			cfg := f.config(t, executor, []control.Job{job})
			stopBridge := start(t, f.nodes[1])
			waitFor(t, 90*time.Second, func() bool {
				f.nodes[1].mu.Lock()
				defer f.nodes[1].mu.Unlock()
				return f.nodes[1].active != nil
			})
			stop := start(t, local)
			check := func(ctx context.Context) bool {
				state, err := local.Status(ctx)
				must(t, err)
				j := state.Jobs[job.Operation]
				switch j.Phase {
				case "", "QUEUED", "RUNNING":
					return false
				case "BLOCKED":
					if j.ErrorCode != "UPGRADE_REQUIRED" || len(j.Receipt) != 0 || j.Attempts != 1 || j.NextMillis != 0 || calls.Load() != 1 {
						t.Fatalf("unconfirmed job was retried or acknowledged: %s %d", j.ErrorCode, j.Attempts)
					}
					return true
				default:
					t.Fatal("unexpected catalog outcome", j.Phase, j.ErrorCode)
					return false
				}
			}
			waitFor(t, 90*time.Second, func() bool { return check(t.Context()) })
			stop()
			stopBridge()
			must(t, local.admit(t.Context(), cfg))
			if !check(t.Context()) {
				t.Fatal("readmission lost the upgrade requirement")
			}
		})
	}
}
