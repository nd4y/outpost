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
			push, pull := f.jobs()
			job, executor, method := push, 0, http.MethodPut
			if mode == "pull" {
				job, executor, method = pull, 2, http.MethodGet
			}
			var calls, seedReadbacks atomic.Int32
			var blockedCatalog atomic.Bool
			blockedCatalog.Store(true)
			f.endpoint(t, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					catalog := strings.HasSuffix(r.URL.Path, "/catalog")
					kind, op := r.Header.Get("Outpost-Mode"), r.Header.Get("Outpost-Operation")
					// PUSH verifies the remote catalog with a GET of its own.
					if mode == "pull" && kind == "push" && op == push.Operation && catalog && r.Method == http.MethodGet {
						seedReadbacks.Add(1)
					}
					if blockedCatalog.Load() && kind == mode && op == job.Operation && r.Method == method && catalog {
						calls.Add(1)
						w.Header().Set("Outpost-Catalog-Status", "UPGRADE_REQUIRED")
						w.WriteHeader(http.StatusUnprocessableEntity)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			bridgeJobs := []control.Job{push}
			if mode == "pull" {
				bridgeJobs = append(bridgeJobs, pull)
				f.config(t, 0, []control.Job{push})
			}
			local := f.nodes[executor]
			f.config(t, 1, bridgeJobs)
			cfg := f.config(t, executor, []control.Job{job})
			stopBridge := start(t, f.nodes[1])
			waitFor(t, 90*time.Second, func() bool {
				f.nodes[1].mu.Lock()
				defer f.nodes[1].mu.Unlock()
				return f.nodes[1].active != nil
			})
			// A pull leases the complete generation before requesting its
			// catalog. Seed the bridge through its actual PUSH endpoint.
			if mode == "pull" {
				stopSource := start(t, f.nodes[0])
				waitFor(t, 90*time.Second, func() bool {
					status, err := f.nodes[0].Status(t.Context())
					must(t, err)
					j := status.Jobs[push.Operation]
					if j.Phase == "BLOCKED" {
						t.Fatal("setup PUSH blocked before PULL", j.ErrorCode)
					}
					return j.Phase == "COMPLETE" && len(j.Receipt) > 0
				})
				stopSource()
				if calls.Load() != 0 || seedReadbacks.Load() == 0 {
					t.Fatal("setup PUSH must read back the catalog before the PULL refusal")
				}
			}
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
			must(t, local.admit(t.Context(), cfg))
			if !check(t.Context()) {
				t.Fatal("readmission lost the upgrade requirement")
			}
			blockedCatalog.Store(false)
			must(t, local.Retry(t.Context(), job.Operation))
			stop = start(t, local)
			waitFor(t, 90*time.Second, func() bool { return complete(local, job.Operation) })
			stop()
			stopBridge()
			recovered, err := local.Status(t.Context())
			must(t, err)
			j := recovered.Jobs[job.Operation]
			if j.Attempts != 2 || len(j.Receipt) == 0 || j.ErrorCode != "" || j.NextMillis != 0 || calls.Load() != 1 {
				t.Fatal("explicit retry did not yield one confirmed transfer", j.Phase, j.Attempts, j.ErrorCode)
			}
		})
	}
}
