package upload

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestOrdinaryUploadWriteGuardCoversPhysicalRetries(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			testOrdinaryWriteRevocation(t, kind, false)
		})
	}
}

func TestOrdinaryUploadWriteGuardStopsMoveAfterStaging(t *testing.T) {
	testOrdinaryWriteRevocation(t, "webdav", true)
}

func testOrdinaryWriteRevocation(t *testing.T, kind string, move bool) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	f := fixtureBytes(t, 16<<10)
	_, desc, err := f.store.LoadVersionContext(ctx, f.version)
	must(t, err)
	if len(desc.Blocks) != 1 || desc.Blocks[0].Object.Bytes > 64<<10 {
		t.Fatal("expected a single encrypted payload part")
	}
	part := desc.Blocks[0].Object
	final := "part-" + part.ID

	// Probe, binding and claim writes precede the selected data part. Count
	// physical requests, including unsuccessful mutations, at the HTTP server.
	type trace struct {
		checks, writes, firstCheck int
		puts, reads, moves         int
		key                        string
	}
	var mu sync.Mutex
	var events trace
	snapshot := func() trace {
		mu.Lock()
		defer mu.Unlock()
		return events
	}
	server := f.externalServer(t, teststore.Options{
		Kind: kind, MoveOnly: move,
		Before: func(w http.ResponseWriter, r *http.Request, _, key string, body []byte) bool {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodPut || r.Method == "MOVE" {
				events.writes++
			}
			if events.key != "" && key == events.key {
				switch r.Method {
				case http.MethodGet:
					events.reads++
				case "MOVE":
					events.moves++
				}
			}
			if r.Method != http.MethodPut || len(body) != part.Bytes || storage.Hash(body) != part.ID {
				return false
			}
			events.puts++
			if events.puts == 1 {
				events.key, events.firstCheck = key, events.checks
				if !move {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
			}
			return false
		},
	})
	limits := queueLimits()
	limits.AttemptMillis = 30000
	q, _ := queueFor(t, f, limits)
	source := f.replicas[0]
	raw := f.plan(t, server, 1, 30000)
	op := planOperation(t, raw, f.authority)
	must(t, q.Enqueue(ctx, source, raw))
	run := func(active context.Context) error {
		return q.Run(active, source, f.resolve(t, server), f.keys[0])
	}
	parent, revoke := context.WithCancel(ctx)
	defer revoke()
	guarded := storage.WithWriteCheck(parent, func(active context.Context) error {
		mu.Lock()
		events.checks++
		deny := events.puts != 0
		mu.Unlock()
		if deny {
			// Withdraw the entire attempt as well as refusing this request.
			// The first PUT has either failed or left a staged object.
			revoke()
			return context.Canceled
		}
		return active.Err()
	})
	if err = run(guarded); !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("expected cancellation by the write guard, got %v", err)
	}
	first := snapshot()
	if first.firstCheck == 0 || first.checks != first.firstCheck+1 || first.checks != first.writes+1 ||
		first.puts != 1 || first.reads != 1 || first.moves != 0 {
		t.Fatalf("expected one PUT, one reconciliation GET and denial of the next write: %+v", first)
	}
	writes := server.Snapshot().Writes
	if writes[final] != 0 || writes["complete-"+f.id] != 0 {
		t.Fatal("revoked operation published the part or generation")
	}
	if move {
		if !strings.HasPrefix(first.key, "attempt-") || writes[first.key] != 1 {
			t.Fatal("revocation did not preserve the stage")
		}
		staged, err := os.ReadFile(server.Path(first.key))
		must(t, err)
		if storage.Hash(staged) != part.ID {
			t.Fatal("staged payload differs")
		}
	} else if first.key != final {
		t.Fatal("injected failure missed the canonical PUT")
	}

	state, err := q.Status(ctx)
	must(t, err)
	job := state.Jobs[op]
	if len(state.Jobs) != 1 || job.Attempts != 1 || job.Phase != "RETRY_WAIT" ||
		job.ErrorCode != "CANCELLED" || job.Receipt != nil || !bytes.Equal(job.Plan, raw) {
		t.Fatalf("revoked job is not retryable: %s %s, attempts=%d", job.Phase, job.ErrorCode, job.Attempts)
	}
	j, err := q.journal(job, false)
	must(t, err)
	progress, err := j.Status(ctx)
	must(t, j.Close())
	must(t, err)
	if p, ok := progress.Parts[part.ID]; !ok || p.Complete || progress.Receipt != nil {
		t.Fatal("unpublished part lost its intent or was acknowledged")
	}

	// No Retry, re-enqueue or replacement plan. An authorized run drains
	// exactly the same pending operation and reuses a verified WebDAV stage.
	must(t, run(ctx))
	state, err = q.Status(ctx)
	must(t, err)
	job = state.Jobs[op]
	if len(state.Jobs) != 1 || job.Attempts != 2 || job.Phase != "COMPLETE" || job.ErrorCode != "" ||
		job.CleanupPending || job.Receipt == nil || job.Receipt.Operation != op || job.Receipt.Generation != f.id ||
		!bytes.Equal(job.Plan, raw) {
		t.Fatalf("retry did not finish the original job: %s %s, attempts=%d", job.Phase, job.ErrorCode, job.Attempts)
	}
	last := snapshot()
	writes = server.Snapshot().Writes
	if writes[final] != 1 || writes["complete-"+f.id] != 1 || last.checks != first.checks {
		t.Fatal("retry failed to publish exactly once under the fresh context")
	}
	if move {
		if last.puts != 1 || last.moves != 1 || writes[first.key] != 1 {
			t.Fatal("retry did not MOVE the original staged payload exactly once")
		}
	} else if last.puts != 2 {
		t.Fatal("expected only the failed and resumed payload PUTs")
	}
}
