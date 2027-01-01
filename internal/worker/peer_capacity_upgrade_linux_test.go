package worker

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

func TestWorkerPeerCapacityReportUpgradeActualCLI(t *testing.T) {
	oldPath, ok := os.LookupEnv("OUTPOST_PREVIOUS_V8_CLI")
	if !ok {
		t.Skip("requires separately built OUTPOST_PREVIOUS_V8_CLI and OUTPOST_CURRENT_CLI")
	}
	newPath := os.Getenv("OUTPOST_CURRENT_CLI")
	if oldPath == "" || newPath == "" {
		t.Fatal("both OUTPOST_PREVIOUS_V8_CLI and OUTPOST_CURRENT_CLI are required")
	}
	old := reportUpgradeBinary(t, oldPath, 8)
	current := reportUpgradeBinary(t, newPath, 10)
	for _, direction := range []string{"push", "pull"} {
		t.Run(direction, func(t *testing.T) {
			checkPeerCapacityUpgrade(t, old, current, direction)
		})
	}
}

func checkPeerCapacityUpgrade(t *testing.T, old, current reportUpgradeCLI, direction string) {
	t.Helper()
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 30000
	executor, target := 0, 1
	if direction == "pull" {
		executor, target = 2, 2
		// This fixture also admits an addressable restore on the executor.
		f.cfg.Nodes[executor].Class = "trusted"
	}
	p := enrollCapacityExecutor(t, f, executor)
	w := f.nodes[executor]
	f.endpoint(t, nil)
	push, pull := f.jobs()
	// Only the receiving volume has a 768 KiB data allowance. The first
	// generation fits there while the next one needs over a MiB.
	normal := f.cfg.Limits
	receiver := normal
	receiver.CapacityBytes = 16 << 20
	receiver.ReserveBytes = (8 << 20) + (256 << 10)
	receiver.SpoolBytes = 6 << 20
	receiver.TelemetryBytes = 1 << 20
	configure := func(index int, jobs ...control.Job) {
		t.Helper()
		f.cfg.Limits = normal
		if index == target {
			f.cfg.Limits = receiver
		}
		f.config(t, index, jobs)
	}
	configure(0, push)
	configure(1, push, pull)
	runCapacityTransfer(t, f, 0, push, "COMPLETE")
	if direction == "pull" {
		configure(2, pull)
		runCapacityTransfer(t, f, 2, pull, "COMPLETE")
	}
	next, _ := sealCapacityGeneration(t, f)
	f.cfg.Revision = 2
	for _, job := range []*control.Job{&push, &pull} {
		job.Generation, job.PeerRevision = next, 2
		job.Operation = storage.Hash([]byte("report-upgrade-" + job.Kind))
	}
	configure(1, push, pull)
	job := push
	if direction == "pull" {
		configure(0, push)
		runCapacityTransfer(t, f, 0, push, "COMPLETE")
		job = pull
	}
	// Bind the command authority before the failed attempt. Replacing the
	// policy later would invalidate the signed capacity observation.
	f.cfg.Limits = normal
	if executor == target {
		f.cfg.Limits = receiver
	}
	_, sign := workerCommandFixture(t, f, executor, []control.Job{job})
	runCapacityTransfer(t, f, executor, job, "BLOCKED")
	short := measuredPeerShortfall(t, f, executor, target, job)
	attempt := checkCapacityStatus(t, w, job, "BLOCKED", &short, "", "")
	state, err := w.Status(t.Context())
	must(t, err)
	updated := state.Jobs[job.Operation].UpdatedUnix
	want := management.PeerCapacity{
		Direction: strings.ToUpper(job.Kind), Attempt: attempt,
		DataBytes:   strconv.FormatInt(max(0, short.Required.Data-short.Available.Data), 10),
		SpoolBytes:  strconv.FormatInt(max(0, short.Required.Spool-short.Available.Spool), 10),
		SharedBytes: strconv.FormatInt(max(0, short.Required.Data+short.Required.Spool-short.Shared), 10),
	}

	// The v8 CLI itself admits the restore and emits the first report.
	// Never start the execution loop again during queue replay.
	b := p.bootstrap
	b.EnableRestoreControl = true
	raw, err := json.Marshal(b)
	must(t, err)
	must(t, os.WriteFile(p.profile, raw, 0600))
	restore := old.applyUpgradeRestore(t, f, p.profile, sign("restore", f.generation, 1))
	enrollment, err := management.VerifyEnrollment(workerEnrollment(t, f, executor), w.owner)
	must(t, err)
	enrollment.Tenant = storage.Hash([]byte("tenant"))
	enrollment.Class = f.cfg.Nodes[executor].Class
	grant, err := management.SignEnrollment(enrollment, f.owner)
	must(t, err)

	runReportUpgradePair(t, f, w, old, current, grant, b, false, func(report management.Report, view management.ReportView, setBootstrap func(Bootstrap) string) {
		v9 := report.Sequence == 2
		if report.ConfigurationRevision != 2 || view.ConfigurationRevision != 2 ||
			!v9 && (report.Format != management.RestoreControlReportFormat || view.Format != "outpost-management-report-view-8") ||
			v9 && (report.Format != management.PeerCapacityReportFormat || view.Format != "outpost-management-report-view-9") {
			t.Fatal("unexpected report or view version", report.Sequence)
		}
		for _, commands := range [][]management.CommandObservation{report.Commands, view.Commands} {
			if len(commands) != 1 || commands[0].Kind != "restore" || commands[0].Phase != "QUEUED" ||
				commands[0].Generation != f.generation || commands[0].EnvelopeDigest != restore || commands[0].RestoreControl != "AVAILABLE" {
				t.Fatal("upgrade changed the v8 restore command", report.Sequence)
			}
		}
		for _, jobs := range [][]management.Job{report.Jobs, view.Jobs} {
			found := false
			for _, row := range jobs {
				if row.Operation != job.Operation {
					if row.PeerCapacity != nil {
						t.Fatal("capacity observation attached to another job")
					}
					continue
				}
				if found || row.Generation != next || row.Domain != job.Domain || row.Kind != "PEER" ||
					row.Phase != "BLOCKED" || row.ErrorCode != "CAPACITY_BLOCKED" || row.UpdatedUnix != updated ||
					row.CompletedBytes != nil || row.TotalBytes != nil || (row.PeerCapacity != nil) != v9 ||
					v9 && *row.PeerCapacity != want {
					t.Fatal("wrong blocked transfer or receiving volume shortfalls", report.Sequence)
				}
				found = true
			}
			if !found {
				t.Fatal("missing blocked transfer", report.Sequence)
			}
		}
		// Enable while v8 is pending, then disable while v9 is pending. The
		// previous reader sees its original bootstrap on the very same queue.
		b.EnablePeerCapacityReport = !v9
		setBootstrap(b)
		if v9 {
			must(t, w.Retry(t.Context(), job.Operation))
			if checkCapacityStatus(t, w, job, "QUEUED", nil, "", "") != attempt {
				t.Fatal("queuing a later attempt changed the attempt counter")
			}
		}
	})
}
