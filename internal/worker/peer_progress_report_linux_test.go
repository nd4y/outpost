package worker

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func expectPeerProgressRow(t *testing.T, rows []management.Job, job control.Job, phase string, want ...int64) {
	t.Helper()
	if len(rows) != 1 {
		t.Fatal("expected exactly one reported peer job")
	}
	row := rows[0]
	if row.Operation != job.Operation || row.Generation != job.Generation || row.Domain != job.Domain || row.Kind != "PEER" || row.Phase != phase {
		t.Fatal("unexpected peer job identity or phase", row.Kind, row.Phase)
	}
	if len(want) == 0 {
		if row.CompletedBytes != nil || row.TotalBytes != nil {
			t.Fatal("peer job exposed bytes without a current observation")
		}
		return
	}
	if len(want) != 2 || row.CompletedBytes == nil || row.TotalBytes == nil || *row.CompletedBytes != want[0] || *row.TotalBytes != want[1] {
		t.Fatal("peer progress did not match confirmed and planned bytes", want)
	}
}

func TestWorkerSignedPeerProgressTracksOnlyRunningTransfer(t *testing.T) {
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	push, _ := f.jobs()
	_, pull := f.rules()
	for _, kind := range []string{"push", "pull"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			index, job := 0, push
			var cfg control.Config
			if kind == "pull" {
				index, job = 2, pull.Job(f.domain.Trust, f.generation)
				cfg = f.replicationConfig(t, index, 1, pull)
			} else {
				cfg = f.config(t, index, []control.Job{job})
			}
			w := f.nodes[index]
			v := domainJobView(t, w, cfg)
			if kind == "pull" {
				must(t, w.admitDiscovered(ctx, v, pull, []generation.InventoryEntry{{Generation: f.generation, Sequence: 1}}))
			}
			attempt, err := w.beginJob(v, job)
			must(t, err)
			enrollment := workerEnrollment(t, f, index)
			read := func(node *Worker, phase string, want ...int64) {
				t.Helper()
				s, err := node.ManagementSnapshot(ctx, enrollment, job.Domain)
				must(t, err)
				expectPeerProgressRow(t, s.Jobs, job, phase, want...)
			}
			read(w, "RUNNING")
			before, err := w.state.Read("worker.json")
			must(t, err)
			client := new(peer.Client)
			finish := w.trackPeerProgress(v.ctx, v, job, attempt, client)
			defer finish()
			if client.ObserveTransferProgress == nil {
				t.Fatal("missing peer progress observer")
			}
			read(w, "RUNNING")
			client.ObserveTransferProgress(0, 123)
			read(w, "RUNNING", 0, 123)
			client.ObserveTransferProgress(50, 123)
			// This helper enqueues a real local snapshot and verifies its
			// signature against the independently signed node enrollment.
			report := signedDiscoveryReport(t, f, index, "peer-progress-"+kind)
			if report.ConfigurationRevision != cfg.Revision {
				t.Fatal("signed progress used the wrong policy revision")
			}
			expectPeerProgressRow(t, report.Jobs, job, "RUNNING", 50, 123)

			// A second reporting process sees the journal but no live callback.
			other, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
			must(t, err)
			defer other.Close()
			read(other, "RUNNING")
			client.ObserveTransferProgress(123, 123)
			read(w, "RUNNING", 123, 123)
			after, err := w.state.Read("worker.json")
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("live progress changed the durable job")
			}
			// Model the scheduler's terminal transition before observer cleanup.
			must(t, w.update(ctx, func(s *Status) error {
				item := s.Jobs[job.Operation]
				item.Phase = "COMPLETE"
				s.Jobs[job.Operation] = item
				return nil
			}))
			read(w, "COMPLETE")
		})
	}
}

func TestWorkerPeerProgressRequiresCurrentAttemptAndControls(t *testing.T) {
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	ctx, w := t.Context(), f.nodes[0]
	job, _ := f.jobs()
	cfg, sign := workerCommandFixture(t, f, 0, []control.Job{job})
	v := domainJobView(t, w, cfg)
	enrollment := workerEnrollment(t, f, 0)
	read := func(want ...int64) {
		t.Helper()
		s, err := w.ManagementSnapshot(ctx, enrollment, job.Domain)
		must(t, err)
		expectPeerProgressRow(t, s.Jobs, job, "RUNNING", want...)
	}
	track := func(ctx context.Context, candidate control.Job, attempt uint64) func() {
		t.Helper()
		client := new(peer.Client)
		finish := w.trackPeerProgress(ctx, v, candidate, attempt, client)
		if client.ObserveTransferProgress != nil {
			client.ObserveTransferProgress(0, 123)
			client.ObserveTransferProgress(50, 123)
		}
		return finish
	}
	first, err := w.beginJob(v, job)
	must(t, err)
	round, cancel := context.WithCancel(v.ctx)
	finish := track(round, job, first)
	read(50, 123)
	cancel()
	read()
	finish()

	wrong := job
	wrong.Generation = storage.Hash([]byte("different generation"))
	finish = track(v.ctx, wrong, first)
	read()
	finish()
	finish = track(v.ctx, job, first)
	read(50, 123)
	must(t, w.admit(ctx, cfg))
	second, err := w.beginJob(v, job)
	must(t, err)
	if second != first+1 {
		t.Fatal("expected a new attempt of the same job")
	}
	read()
	finishOld := finish
	finish = track(v.ctx, job, second)
	finishOld()
	read(50, 123)

	apply := func(action string, sequence uint64) {
		t.Helper()
		envelope := sign(action, job.Operation, sequence)
		raw, err := w.ExecuteCommand(ctx, envelope)
		must(t, err)
		if ack := verifyWorkerAck(t, w, envelope, raw); ack.State != "COMPLETE" {
			t.Fatal("peer hold command failed", action)
		}
	}
	apply("pause", 1)
	read()
	finish()
	// Even a sample with the current controls revision cannot report
	// progress while the signed hold itself is in force.
	status, err := w.Status(ctx)
	must(t, err)
	v.controls = status.Controls
	finish = track(v.ctx, job, second)
	read()
	apply("resume", 2)
	read()
	finish()
	status, err = w.Status(ctx)
	must(t, err)
	v.controls = status.Controls
	finish = track(v.ctx, job, second)
	read(50, 123)
	finish()
	read()

	finish = track(v.ctx, job, second)
	read(50, 123)
	next := cfg
	next.Revision++
	raw, err := control.Sign(next, f.owner)
	must(t, err)
	must(t, w.Accept(ctx, raw))
	if _, err := w.ManagementSnapshot(ctx, enrollment, job.Domain); !errors.Is(err, management.ErrConflict) {
		t.Fatal("mixed policy and journal revisions produced a snapshot", err)
	}
	finish()
	current := domainJobView(t, w, next)
	third, err := w.beginJob(current, job)
	must(t, err)
	// Match the new attempt number while retaining only the old policy.
	finish = track(v.ctx, job, third)
	read()
	finish()
	v = current
	finish = track(v.ctx, job, third)
	read(50, 123)
	finish()
	read()
}
