package worker

import (
	"bytes"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

func TestWorkerQueuePauseReportSurvivesReopenAndDomainResume(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	// Admit two real jobs, but do not start a transfer while testing the
	// projection. The stopped worker can acknowledge holds under its lease.
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	first, _ := f.jobs()
	second := first
	second.Operation = storage.Hash([]byte("second-queued-transfer"))
	cfg, sign := workerCommandFixture(t, f, 0, []control.Job{first, second})
	w := f.nodes[0]
	must(t, w.admit(ctx, cfg))
	initial, err := w.Status(ctx)
	must(t, err)
	if len(initial.Jobs) != 2 || len(initial.Rejected) != 0 {
		t.Fatal("expected two admitted jobs")
	}
	for _, job := range []control.Job{first, second} {
		j := initial.Jobs[job.Operation]
		if j.Phase != "QUEUED" || j.Attempts != 0 || j.NextMillis != 0 || j.UpdatedUnix <= 0 ||
			j.Binding != binding(job) || j.ErrorCode != "" || len(j.Receipt) != 0 {
			t.Fatal("invalid initial queue state", j.Phase, j.Attempts, j.UpdatedUnix)
		}
	}

	domain := first.Domain
	enrollment := commandEnrollment(t, f)
	grant, err := management.VerifyEnrollment(enrollment, w.owner)
	must(t, err)
	service, signer := key(t)
	registry, err := management.Open(management.Options{
		Directory: filepath.Join(f.base, "management"), Owner: w.owner, Signer: signer, Initialize: true,
	})
	must(t, err)
	defer registry.Close()
	principal := management.Principal{
		Actor: storage.Hash([]byte("owner")), Roles: []string{"owner"},
		Scopes: []management.Scope{{Tenant: grant.Tenant, Domain: domain}},
	}
	_, err = registry.ApplyEnrollment(ctx, principal, storage.Hash([]byte("enroll-queue")), "INITIAL_ENROLLMENT", enrollment, 0)
	must(t, err)
	schedule := management.DispatchConfig{
		Format: management.DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 10, AttemptSeconds: 5,
	}
	apply := func(kind, operation string, sequence uint64) {
		t.Helper()
		envelope := sign(kind, operation, sequence)
		raw, err := w.ExecuteCommand(ctx, envelope)
		must(t, err)
		ack := verifyWorkerAck(t, w, envelope, raw)
		if ack.State != "COMPLETE" || ack.ControlRevision != sequence+1 {
			t.Fatalf("control %d: %s revision %d", sequence, ack.State, ack.ControlRevision)
		}
	}
	observe := func(sequence uint64, domainHeld, firstHeld bool, firstPhase, secondPhase string) {
		t.Helper()
		status, err := w.Status(ctx)
		must(t, err)
		c := status.Controls
		if c == nil || c.Applied != c.Revision || c.Domains[domain] != domainHeld ||
			(c.Jobs[first.Operation] == domain) != firstHeld || c.Jobs[second.Operation] != "" {
			t.Fatalf("report %d: unexpected applied holds", sequence)
		}
		if !reflect.DeepEqual(status.Jobs, initial.Jobs) || len(status.Rejected) != 0 {
			t.Fatalf("report %d: controls changed durable jobs", sequence)
		}
		before, err := w.state.Read("worker.json")
		must(t, err)
		// Read the persisted fields too. Status may supply a timestamp for
		// legacy records, which must not mask a missing time on a new job.
		var durable Status
		must(t, storage.Decode(before, &durable, 32<<20))
		if !reflect.DeepEqual(durable.Jobs, initial.Jobs) {
			t.Fatalf("report %d: stored queue differs from admission", sequence)
		}
		snapshot, err := w.ManagementSnapshot(ctx, enrollment, domain)
		must(t, err)
		want := map[string]string{first.Operation: firstPhase, second.Operation: secondPhase}
		for _, j := range snapshot.Jobs {
			phase, ok := want[j.Operation]
			if !ok || j.Phase != phase || j.Domain != domain || j.Generation != first.Generation ||
				j.Kind != "PEER" || j.UpdatedUnix != initial.Jobs[j.Operation].UpdatedUnix ||
				j.CompletedBytes != nil || j.TotalBytes != nil || j.ErrorCode != "" {
				t.Fatalf("report %d: unexpected observed job phase %q, want %q", sequence, j.Phase, phase)
			}
			delete(want, j.Operation)
		}
		if len(want) != 0 {
			t.Fatalf("report %d: missing queued job", sequence)
		}

		// Use a single durable reporting sequence. Only a receipt from the
		// enrolled registry clears the pending signed document.
		reporter, err := w.OpenReporter(ctx, command.Identity(service), domain, enrollment, sequence == 1)
		must(t, err)
		defer reporter.Close()
		if sequence == 1 {
			must(t, reporter.SetDispatch(ctx, schedule))
		}
		raw, err := reporter.EnqueuePull(ctx, enrollment, schedule, snapshot)
		must(t, err)
		report, err := management.VerifyReport(raw, grant, time.Now())
		must(t, err)
		if report.Sequence != sequence || report.ObservedUnix != snapshot.ObservedUnix ||
			report.ConfigurationRevision != cfg.Revision || !reflect.DeepEqual(report.Jobs, snapshot.Jobs) {
			t.Fatalf("report %d: signed queue differs from observation", sequence)
		}
		receipt, err := registry.PublishReport(ctx, w.node, grant.Tenant, w.node, raw)
		must(t, err)
		must(t, reporter.AcknowledgePull(ctx, enrollment, schedule, receipt))
		view, err := registry.Report(ctx, principal, grant.Tenant, w.node, domain, time.Minute)
		must(t, err)
		if view.Sequence != sequence || !reflect.DeepEqual(view.Jobs, snapshot.Jobs) {
			t.Fatalf("report %d: registry projected a different queue", sequence)
		}
		after, err := w.state.Read("worker.json")
		must(t, err)
		if !bytes.Equal(before, after) {
			t.Fatalf("report %d: observation rewrote the worker state", sequence)
		}
	}

	observe(1, false, false, "QUEUED", "QUEUED")
	apply("pause", first.Operation, 1)
	observe(2, false, true, "PAUSED", "QUEUED")
	apply("pause", "", 2)
	observe(3, true, true, "PAUSED", "PAUSED")
	w, err = Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, err)
	defer w.Close()
	observe(4, true, true, "PAUSED", "PAUSED")
	apply("resume", "", 3)
	observe(5, false, true, "PAUSED", "QUEUED")
	apply("resume", first.Operation, 4)
	observe(6, false, false, "QUEUED", "QUEUED")
}

func TestObservedJobProjectsOnlyAppliedWaitingHolds(t *testing.T) {
	job := control.Job{Operation: storage.Hash([]byte("job")), Domain: storage.Hash([]byte("domain"))}
	controls := newControls(storage.Hash([]byte("node")))
	controls.Domains[job.Domain] = true
	controls.Revision++
	status := Status{Controls: controls}
	for _, phase := range []string{"QUEUED", "RETRY_WAIT", "RUNNING", "BLOCKED", "COMPLETE"} {
		j := JobState{Job: job, Phase: phase, UpdatedUnix: 100}
		if phase == "RETRY_WAIT" {
			j.Attempts, j.NextMillis, j.ErrorCode = 3, 120000, "RETRY_REQUIRED"
		}
		controls.Applied = controls.Revision - 1
		if got := status.observedJob(j); !reflect.DeepEqual(got, j) {
			t.Fatalf("unapplied hold changed %s", phase)
		}
		controls.Applied = controls.Revision
		want := j
		if phase == "QUEUED" || phase == "RETRY_WAIT" {
			want.Phase = "PAUSED"
		}
		if got := status.observedJob(j); !reflect.DeepEqual(got, want) {
			t.Fatalf("applied hold on %s: got %+v, want %+v", phase, got, want)
		}
	}
}
