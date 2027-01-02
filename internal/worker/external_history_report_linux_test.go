package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
	"github.com/nd4y/outpost/internal/upload"
)

// Both reporters read the same stopped worker and signed revision. Keep
// the bootstrap compatible with the previous CLI until the caller opts in.
func reportHistoryFixture(t *testing.T, f *fixture) Bootstrap {
	t.Helper()
	w := f.nodes[0]
	b := boundBootstrapFixture(t, f)
	must(t, os.Rename(w.dir, b.Directory))
	w.dir = b.Directory
	w.guard = func(ctx context.Context) error { return b.Volume.CheckHandle(ctx, w.dir, w.root) }
	run := startExternalHistory(t, f, 300)
	run.stop()
	old, err := w.ScheduledExternalAuditStatus(t.Context(), run.firstOp)
	must(t, err)
	current, err := w.ScheduledExternalAuditStatus(t.Context(), run.nextOp)
	must(t, err)
	before := run.target.Snapshot()
	if old.State != "MISSING" || old.Repair != nil || old.Generation != f.generation ||
		current.State != "VERIFIED_CIPHERTEXT" || current.Receipt == nil || current.Generation == f.generation ||
		old.Target != current.Target || !reflect.DeepEqual(before.Writes, run.writes) {
		t.Fatal("expected a missing historical copy and a verified current copy without repair")
	}
	t.Cleanup(func() {
		if run.target.Snapshot().Requests != before.Requests {
			t.Error("reporting contacted external storage")
		}
	})
	return b
}

func TestWorkerExternalHistoryReportSignedWindow(t *testing.T) {
	f := newFixture(t)
	b := reportHistoryFixture(t, f)
	ctx := t.Context()
	domain := f.domain.Trust.Domain
	legacy := signedDiscoveryReport(t, f, 0, "external-history-default")
	if b.EnableExternalHistoryReport || legacy.Format != management.ExternalAuditReportFormat || len(legacy.ExternalCopies) != 2 {
		t.Fatal("default report did not retain the single-generation format")
	}
	b.EnableExternalHistoryReport = true
	w, closeWorker, err := b.Open(false)
	must(t, err)
	defer closeWorker()
	f.nodes[0] = w
	state, err := w.Status(ctx)
	must(t, err)
	report := signedDiscoveryReport(t, f, 0, "external-history-enabled")
	if report.Format != management.ExternalHistoryReportFormat || report.ConfigurationRevision != f.cfg.Revision ||
		len(report.ExternalCopies) != 2 || len(report.Jobs) != 2 || len(report.Generations) != 2 {
		t.Fatal("signed report omitted the external history or selected a different policy")
	}
	var missing, verified int
	for i, row := range report.ExternalCopies {
		item := state.Jobs[row.Operation]
		var receipt upload.Receipt
		must(t, json.Unmarshal(item.Receipt, &receipt))
		if item.Phase != "COMPLETE" || row.State != "OBSERVED_COMPLETE" || row.ReceiptDigest != storage.Hash(item.Receipt) ||
			row.VerifiedUnix != receipt.ObservedUnix || row.Generation != receipt.Generation || row.Target != receipt.Target ||
			row.Operation != receipt.Operation || row.Audit == nil {
			t.Fatal("history changed the upload receipt or lost an audit")
		}
		record, err := w.ScheduledExternalAuditStatus(ctx, row.Operation)
		must(t, err)
		stamp := record.FinishedUnix
		if row.Generation == f.generation {
			missing++
			if record.State != "MISSING" || legacy.ExternalCopies[i].Audit != nil {
				t.Fatal("default report included the historical loss or opted-in report missed it")
			}
			row.Audit = nil
		} else {
			verified++
			if record.State != "VERIFIED_CIPHERTEXT" || record.Receipt == nil {
				t.Fatal("latest scheduled readback was not verified")
			}
			stamp = record.Receipt.ObservedUnix
		}
		want := management.ExternalAuditObservation{State: record.State, ObservedUnix: stamp, FinishedUnix: record.FinishedUnix,
			ExpiresUnix: min(stamp+f.domain.ExternalAuditIntervalSeconds, record.PolicyExpiresUnix, f.cfg.ExpiresUnix)}
		if *report.ExternalCopies[i].Audit != want || !reflect.DeepEqual(row, legacy.ExternalCopies[i]) {
			t.Fatal("saved outcome, original age or copy changed between reports")
		}
	}
	if missing != 1 || verified != 1 {
		t.Fatal("expected a different outcome for each generation")
	}
	checkHistoryTelemetry(t, f)

	for _, limit := range []int{1, 0, 2} {
		f.cfg.Revision++
		f.domain.ExternalAuditGenerations = limit
		must(t, w.admit(ctx, f.config(t, 0, nil)))
		s, err := w.ManagementSnapshot(ctx, workerEnrollment(t, f, 0), domain)
		must(t, err)
		want := legacy.ExternalCopies
		if limit == 2 {
			want = report.ExternalCopies
		}
		if s.ConfigurationRevision != f.cfg.Revision || !reflect.DeepEqual(s.ExternalCopies, want) {
			t.Fatal("snapshot ignored the active generation window or refreshed prior observations", limit)
		}
	}
	f.cfg.Revision++
	f.cfg.Uploads = nil
	f.domain.Placement.CloudEdges = nil
	must(t, w.admit(ctx, f.config(t, 0, nil)))
	s, err := w.ManagementSnapshot(ctx, workerEnrollment(t, f, 0), domain)
	must(t, err)
	if len(s.ExternalCopies) != 2 {
		t.Fatal("revocation erased a receipt")
	}
	for _, row := range s.ExternalCopies {
		if row.Audit != nil || row.ReceiptDigest != storage.Hash(state.Jobs[row.Operation].Receipt) {
			t.Fatal("revoked cloud route retained an audit or changed the upload receipt")
		}
	}
}

func checkHistoryTelemetry(t *testing.T, f *fixture) {
	t.Helper()
	ctx := t.Context()
	w := f.nodes[0]
	p := telemetryProfile(f, f.nodes[1].node, "https://127.0.0.1:1")
	q, err := w.OpenTelemetry(ctx, p, workerEnrollment(t, f, 0), true)
	must(t, err)
	defer q.Close()
	var frame []byte
	step, err := w.TelemetryOnce(ctx, p, q, telemetrySendFunc(func(_ context.Context, m telemetry.Message) telemetry.Outcome {
		if m.Signal == "metrics" {
			frame = m.Body
		}
		return telemetry.Outcome{State: "ACCEPTED"}
	}))
	must(t, err)
	if step.Sample != "SAMPLED" || !bytes.Contains(frame, []byte(f.domain.Placement.Targets[0])) {
		t.Fatal("missing external audit metric")
	}
	var body struct {
		ResourceMetrics []struct {
			ScopeMetrics []struct {
				Metrics []struct {
					Name  string
					Gauge struct{ DataPoints []struct{ AsInt string } }
				}
			}
		}
	}
	must(t, json.Unmarshal(frame, &body))
	found := 0
	for _, resource := range body.ResourceMetrics {
		for _, scope := range resource.ScopeMetrics {
			for _, metric := range scope.Metrics {
				if metric.Name == "outpost_external_audit_result" {
					found++
					points := metric.Gauge.DataPoints
					if len(points) != 1 || points[0].AsInt != "1" {
						t.Fatal("historical loss displaced the newest audit in a target-only metric")
					}
				}
			}
		}
	}
	if found != 1 {
		t.Fatal("expected one audit metric per target")
	}
}

func TestWorkerExternalHistoryReportBindsScheduledOperation(t *testing.T) {
	f, job := domainUploadFixture(t)
	f.domain.ExternalAuditGenerations = 2
	w, ctx := f.nodes[0], t.Context()
	cfg := f.config(t, 0, nil)
	must(t, w.admit(ctx, cfg))
	store, err := statefile.OpenAt(w.root, externalScheduleDirectory, 4096, true)
	must(t, err)
	defer store.Close()
	store.Admit = w.admission(externalScheduleDirectory)
	s := Status{Jobs: map[string]JobState{}}
	now := time.Now().Unix()
	add := func(id string, updated int64, repair bool) string {
		t.Helper()
		j := job
		j.Operation = strings.Repeat(id, 64)
		if repair {
			j.MissingRepair = &upload.MissingRepair{Part: storage.Hash([]byte("repair")), ObservedUnix: now - 1}
		}
		receipt, err := json.Marshal(upload.Receipt{Operation: j.Operation, Generation: j.Generation, Target: j.Target,
			Executor: j.Executor, Verification: "full-target-readback", ObservedUnix: updated})
		must(t, err)
		s.Jobs[j.Operation] = JobState{Job: j, Phase: "COMPLETE", UpdatedUnix: updated, Receipt: receipt}
		record := w.externalAuditScope(j, f.domain.ExternalAuditIntervalSeconds)
		record.State, record.FinishedUnix, record.PolicyExpiresUnix = "MISSING", now, now+60
		must(t, w.writeScheduledAudit(ctx, store, record))
		return j.Operation
	}
	add("f", now-3, false)
	add("1", now-2, false)
	exact := add("2", now-2, false)
	add("e", now-1, true)
	check := func(want string) {
		t.Helper()
		copies, err := externalCopyObservations(s, job.Domain, w.node)
		must(t, err)
		w.addExternalAuditObservations(ctx, cfg, f.domain, s, []string{storage.Hash([]byte("new")), f.generation}, copies)
		if len(copies) != len(s.Jobs) {
			t.Fatal("lost an upload row")
		}
		for _, row := range copies {
			if (row.Audit != nil) != (row.Operation == want) || row.Audit != nil && row.Audit.ExpiresUnix != now+60 {
				t.Fatal("audit attached to the wrong operation or extended its recorded deadline")
			}
		}
	}
	check(exact)
	// No fallback to a different completed upload if the chosen one lacks
	// a valid receipt, or if its saved audit predates the receipt.
	winner := s.Jobs[exact]
	bad := winner
	bad.Receipt = nil
	s.Jobs[exact] = bad
	check("")
	s.Jobs[exact] = winner
	record := w.externalAuditScope(winner.Job, f.domain.ExternalAuditIntervalSeconds)
	record.State, record.FinishedUnix, record.PolicyExpiresUnix = "MISSING", now-3, now+60
	must(t, w.writeScheduledAudit(ctx, store, record))
	check("")
}
