package worker

import (
	"os"
	"reflect"
	"testing"

	"github.com/nd4y/outpost/internal/management"
)

// Exercise an actual v9 reader and two different retained generations on
// one target. The legacy binary must emit only the newest scheduled result.
// Neither losing a reply nor upgrading readers can refresh the original age.
func TestWorkerExternalHistoryReportUpgradeActualCLI(t *testing.T) {
	previous, ok := os.LookupEnv("OUTPOST_PREVIOUS_V9_CLI")
	if !ok {
		t.Skip("requires separately built OUTPOST_PREVIOUS_V9_CLI and OUTPOST_CURRENT_CLI")
	}
	current := os.Getenv("OUTPOST_CURRENT_CLI")
	if previous == "" || current == "" {
		t.Fatal("supply both old and current command paths")
	}
	old := reportUpgradeBinary(t, previous, 9)
	fresh := reportUpgradeBinary(t, current, 10)
	f := newFixture(t)
	bootstrap := reportHistoryFixture(t, f)
	if bootstrap.EnableExternalHistoryReport {
		t.Fatal("upgrade fixture must start with the legacy bootstrap")
	}
	w := f.nodes[0]
	grant := workerEnrollment(t, f, 0)
	var prior map[string]management.ExternalCopy
	runReportUpgradePair(t, f, w, old, fresh, grant, bootstrap, true, func(report management.Report, view management.ReportView, setBootstrap func(Bootstrap) string) {
		newer := report.Sequence == 2
		if report.ConfigurationRevision != f.cfg.Revision || view.ConfigurationRevision != report.ConfigurationRevision ||
			!newer && (report.Format != management.ExternalAuditReportFormat || view.Format != "outpost-management-report-view-6") ||
			newer && (report.Format != management.ExternalHistoryReportFormat || view.Format != "outpost-management-report-view-10") {
			t.Fatal("wrong report or configuration revision", report.Sequence, report.Format, view.Format)
		}
		if len(report.ExternalCopies) != 2 || !reflect.DeepEqual(view.ExternalCopies, report.ExternalCopies) {
			t.Fatal("signed copies do not match registry view")
		}
		copies := map[string]management.ExternalCopy{}
		for _, row := range report.ExternalCopies {
			if row.Target != f.cfg.Targets[0].ID || row.State != "OBSERVED_COMPLETE" || row.ReceiptDigest == "" || row.VerifiedUnix <= 0 {
				t.Fatal("wrong external receipt")
			}
			if _, exists := copies[row.Generation]; exists {
				t.Fatal("duplicate external generation")
			}
			copies[row.Generation] = row
			if row.Generation == f.generation {
				if !newer && row.Audit != nil || newer && (row.Audit == nil || row.Audit.State != "MISSING") {
					t.Fatal("historic failure misattributed")
				}
			} else if row.Audit == nil || row.Audit.State != "VERIFIED_CIPHERTEXT" {
				t.Fatal("healthy latest copy lost")
			}
			if newer {
				// Restore only the newly exposed audit to its previous value.
				// Every receipt and the current audit must be unchanged.
				if row.Generation == f.generation {
					row.Audit = nil
				}
				if !reflect.DeepEqual(row, prior[row.Generation]) {
					t.Fatal("upgrade changed the earlier receipt or current audit")
				}
			}
		}
		if _, ok := copies[f.generation]; !ok {
			t.Fatal("older copy disappeared")
		}
		if !newer {
			prior = copies
			bootstrap.EnableExternalHistoryReport = true
			setBootstrap(bootstrap)
		}
	})
}
