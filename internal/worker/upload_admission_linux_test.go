package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

func uploadAdmissionFixture(t *testing.T, explicit bool) (*fixture, *view, control.Job, func(string, string, uint64) []byte) {
	t.Helper()
	f, job := domainUploadFixture(t)
	w := f.nodes[0]
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	t.Cleanup(func() { must(t, replica.Close()) })
	var jobs []control.Job
	if explicit {
		var grant upload.Delegation
		must(t, json.Unmarshal(f.cfg.Uploads[0], &grant))
		pub, planner := key(t)
		f.domain.Planner = pub
		f.cfg.Uploads = nil
		job.Delegation = ""
		job.Operation = storage.Hash([]byte("explicit upload admission"))
		job.Plan, err = upload.Build(t.Context(), replica, job.Generation, upload.Plan{
			Format: upload.Format, Operation: job.Operation, Profile: grant.Profile, AllowExternal: true,
			AllowedClasses: grant.AllowedClasses, Workers: grant.Workers, StartMillis: grant.StartMillis,
			ExpiresUnix: grant.ExpiresUnix, SlotMillis: grant.SlotMillis,
		}, planner)
		must(t, err)
		jobs = []control.Job{job}
	}
	cfg, sign := workerCommandFixture(t, f, 0, jobs)
	v := domainJobView(t, w, cfg)
	v.domains = map[string]*domainState{job.Domain: {replica: replica}}
	if !explicit {
		must(t, w.discoverUploads(v))
	}
	status, err := w.Status(t.Context())
	must(t, err)
	if item := status.Jobs[job.Operation]; item.Phase != "QUEUED" || item.Attempts != 0 || item.Binding != binding(job) || job.MissingRepair != nil {
		t.Fatal("expected the exact ordinary upload at initial admission")
	}
	return f, v, job, sign
}

// Keep the job authorized. Only the signed revision changes, before the
// worker poll replaces its view or updates the queue.
func replaceUploadRevision(t *testing.T, f *fixture, cfg control.Config) control.Config {
	t.Helper()
	cfg.Revision++
	raw, err := control.Sign(cfg, f.owner)
	must(t, err)
	must(t, f.nodes[0].Accept(t.Context(), raw))
	return cfg
}

func TestWorkerUploadAdmissionRequiresCurrentPolicy(t *testing.T) {
	for _, kind := range []string{"delegated", "explicit"} {
		t.Run(kind, func(t *testing.T) {
			f, v, job, _ := uploadAdmissionFixture(t, kind == "explicit")
			w := f.nodes[0]
			next := replaceUploadRevision(t, f, v.cfg)
			if v.ctx.Err() != nil || !v.cfg.DomainActive(job.Domain, time.Now()) {
				t.Fatal("old view unexpectedly expired")
			}
			before, err := w.state.Read("worker.json")
			must(t, err)
			if attempt, err := w.beginJob(v, job); attempt != 0 || !errors.Is(err, control.ErrInactive) {
				t.Fatal("stale policy admitted an ordinary upload", attempt, err)
			}
			after, err := w.state.Read("worker.json")
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("stale admission changed the worker journal")
			}
			current := domainJobView(t, w, next)
			current.domains = v.domains
			if attempt, err := w.beginJob(current, job); err != nil || attempt != 1 {
				t.Fatal("current policy did not admit the original first attempt", attempt, err)
			}
		})
	}
}

func TestWorkerUploadWriteRejectsStaleAttemptAndPause(t *testing.T) {
	for _, kind := range []string{"delegated", "explicit"} {
		t.Run(kind, func(t *testing.T) {
			f, v, job, sign := uploadAdmissionFixture(t, kind == "explicit")
			ctx, w := t.Context(), f.nodes[0]
			// A backend can retain the same guard while waiting for a slot.
			// Each invocation must observe the current journal and policy.
			guard := func(candidate control.Job, attempt uint64) func(string, bool) {
				t.Helper()
				round, stop := context.WithCancel(ctx)
				t.Cleanup(stop)
				check := w.uploadWriteGuard(v, candidate, attempt, stop)
				return func(label string, allowed bool) {
					t.Helper()
					must(t, round.Err())
					before, err := w.state.Read("worker.json")
					must(t, err)
					err = check(round)
					if allowed {
						if err != nil || round.Err() != nil {
							t.Fatal(label, "current upload rejected", err, round.Err())
						}
					} else if err != context.Canceled || round.Err() != context.Canceled {
						t.Fatal(label, "obsolete upload did not cancel its attempt", err, round.Err())
					}
					after, err := w.state.Read("worker.json")
					must(t, err)
					if !bytes.Equal(before, after) {
						t.Fatal(label, "write check modified the worker journal")
					}
				}
			}
			first, err := w.beginJob(v, job)
			must(t, err)
			running := guard(job, first)
			running("running", true)
			guard(job, 0)("no attempt", false)
			other := job
			other.Operation = storage.Hash([]byte("another operation"))
			guard(other, first)("different operation", false)
			other = job
			other.Generation = storage.Hash([]byte("another generation"))
			guard(other, first)("same operation, different binding", false)
			if len(job.Plan) != 0 {
				guard(publicJob(job), first)("missing signed plan", false)
			}

			// Re-admission requeues the interrupted attempt without changing
			// its number. The next begin changes only the attempt identity.
			previousAttempt := guard(job, first)
			must(t, w.admit(ctx, v.cfg))
			running("queued", false)
			second, err := w.beginJob(v, job)
			must(t, err)
			if first != 1 || second != 2 {
				t.Fatal("unexpected attempts", first, second)
			}
			previousAttempt("previous attempt", false)
			guard(job, second)("current attempt", true)

			var sequence uint64
			apply := func(action, operation string) *Controls {
				t.Helper()
				sequence++
				envelope := sign(action, operation, sequence)
				raw, err := w.ExecuteCommand(ctx, envelope)
				must(t, err)
				ack := verifyWorkerAck(t, w, envelope, raw)
				s, err := w.Status(ctx)
				must(t, err)
				if ack.State != "COMPLETE" || ack.ControlRevision != s.Controls.Revision || s.Controls.Applied != s.Controls.Revision ||
					s.Controls.paused(job.Domain, job.Operation) != (action == "pause") || s.Jobs[job.Operation].Phase != "RUNNING" {
					t.Fatal("control did not preserve the running upload and apply the requested hold")
				}
				return s.Controls
			}
			for _, operation := range []string{job.Operation, ""} {
				previous := v.controls
				prior := guard(job, second)
				prior("before hold", true)
				v.controls = apply("pause", operation)
				guard(job, second)("current controls with hold", false)
				resumed := apply("resume", operation)
				v.controls = previous
				prior("stale controls without hold", false)
				v.controls = resumed
				guard(job, second)("resumed", true)
			}
			current := guard(job, second)
			current("current policy", true)
			replaceUploadRevision(t, f, v.cfg)
			current("stale policy", false)
		})
	}
}
