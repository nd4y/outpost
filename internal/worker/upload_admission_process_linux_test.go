package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

func TestWorkerUploadStopsBeforeStaleMarkerAndResumes(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f, _ := domainUploadFixture(t)
			w := f.nodes[0]
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			var grant upload.Delegation
			must(t, json.Unmarshal(f.cfg.Uploads[0], &grant))
			marker := "complete-" + f.generation
			var catalogStored atomic.Bool
			var partPuts, markerPuts atomic.Int64
			replacement := make(chan []byte, 1)
			accepted := make(chan error, 1)
			target := teststore.New(t, teststore.Options{
				Kind: kind, Namespace: grant.Profile.Namespace,
				AfterWrite: func(_ http.ResponseWriter, _ *http.Request, _, key string, _ []byte) bool {
					if key == "blob-"+f.generation {
						catalogStored.Store(true)
					}
					return false
				},
				Before: func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
					// Count requests even if the target rejects a duplicate PUT.
					if r.Method == http.MethodPut {
						if key == marker {
							markerPuts.Add(1)
						}
						if strings.HasPrefix(key, "part-") {
							partPuts.Add(1)
						}
					}
					// Ignore earlier probes. Replace the signed policy during
					// the final absence check immediately before the marker PUT.
					if r.Method == http.MethodGet && key == marker && catalogStored.Load() {
						select {
						case raw := <-replacement:
							accepted <- w.Accept(ctx, raw)
						default:
						}
					}
					return false
				},
			})
			p := grant.Profile
			p.Kind, p.Endpoint = kind, target.Endpoint()
			p.RequestsPerSecond, p.TimeoutMillis = 1000, 30000
			if kind == "s3" {
				p.Region = target.Options.Region
			}
			pub, planner := key(t)
			f.domain.Planner = pub
			f.cfg.Targets = []control.Target{{ID: p.ID(), Profile: p}}
			f.domain.Placement.Targets[0] = p.ID()
			f.domain.Placement.CloudEdges[0].Target = p.ID()
			grant.Profile, grant.SlotMillis = p, 30000
			raw, err := upload.SignDelegation(grant, planner)
			must(t, err)
			f.cfg.Uploads = []json.RawMessage{raw}
			f.cfg.Limits.AttemptMillis, f.cfg.Limits.OperationMillis = 30000, 90000
			job := control.UploadJob(raw, grant, f.generation, w.node)
			cfg := f.config(t, 0, nil)
			next := cfg
			next.Revision++ // The same delegation and operation remain authorized.
			signed, err := control.Sign(next, f.owner)
			must(t, err)
			replacement <- signed
			w.resolve = func(_ context.Context, profile storage.Profile) (*storage.Backend, error) {
				return storage.New(profile, storage.Credentials{Access: "test-worker",
					Secret: target.Options.Logins["test-worker"].Secret, ExpiresUnix: cfg.ExpiresUnix}, target.Roots)
			}
			replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
			must(t, err)
			defer replica.Close()
			gate, err := storage.NewRequestGate(p)
			must(t, err)
			attempt := func(c control.Config, want uint64) (json.RawMessage, error) {
				t.Helper()
				v := domainJobView(t, w, c)
				v.domains = map[string]*domainState{job.Domain: {replica: replica}}
				v.requestGates = map[string]*storage.RequestGate{job.Target: gate}
				must(t, w.discoverUploads(v))
				n, err := w.beginJob(v, job)
				must(t, err)
				if n != want {
					t.Fatalf("worker attempt %d, want %d", n, want)
				}
				return w.attempt(ctx, v, job, n)
			}
			queued := func() upload.QueueJob {
				t.Helper()
				var state upload.QueueState
				must(t, w.withLocalUploadQueue(ctx, job.Domain, job.Operation, false, func(q *upload.Queue) error {
					var err error
					state, err = q.Status(ctx)
					return err
				}))
				return state.Jobs[job.Operation]
			}

			receipt, err := attempt(cfg, 1)
			select {
			case acceptErr := <-accepted:
				must(t, acceptErr)
			default:
				t.Fatal("did not reach the marker precondition", err)
			}
			if !errors.Is(err, context.Canceled) || ctx.Err() != nil || len(receipt) != 0 {
				t.Fatal("stale publication did not cancel its own attempt", err, ctx.Err())
			}
			before := queued()
			puts := partPuts.Load()
			if before.Phase != "RETRY_WAIT" || before.ErrorCode != "CANCELLED" || before.Attempts != 1 || before.Receipt != nil ||
				puts == 0 || markerPuts.Load() != 0 || target.Snapshot().Writes[marker] != 0 {
				t.Fatal("stale publication crossed the marker boundary or lost the retry", before.Phase, before.ErrorCode, puts, markerPuts.Load())
			}

			receipt, err = attempt(next, 2)
			must(t, err)
			after := queued()
			if after.Phase != "COMPLETE" || after.Attempts != 2 || !bytes.Equal(before.Plan, after.Plan) || after.Receipt == nil ||
				after.Receipt.Operation != job.Operation || after.Receipt.Generation != job.Generation || after.Receipt.Target != job.Target ||
				after.Receipt.Executor != w.node || after.Receipt.Verification != "full-target-readback" {
				t.Fatal("fresh view did not complete the retained upload", after.Phase, after.Attempts)
			}
			want, err := json.Marshal(after.Receipt)
			must(t, err)
			if !bytes.Equal(receipt, want) || partPuts.Load() != puts || markerPuts.Load() != 1 || target.Snapshot().Writes[marker] != 1 {
				t.Fatal("resume changed the receipt, rewrote parts or repeated publication", puts, partPuts.Load(), markerPuts.Load())
			}
		})
	}
}
