// outpost exposes the versioned worker and independent recovery commands.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/isolation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/managementservice"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/recoverybundle"
	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
	"github.com/nd4y/outpost/internal/upload"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
)

var revision = "development"
var errUsage = errors.New("invalid command arguments")

func writeNew(path string, b []byte) error {
	if !filepath.IsAbs(path) {
		return errUsage
	}
	root, e := localfs.OpenRoot(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer root.Close()
	return writeNewAt(root, filepath.Base(path), b)
}

func writeNewAt(root *os.Root, name string, b []byte) error {
	f, e := localfs.OpenFile(root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	dir, e := root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

func openNewDestination(path string) (*os.Root, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "/" {
		return nil, "", errUsage
	}
	parent, err := localfs.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(path)
	if _, err = parent.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		parent.Close()
		if err == nil {
			err = os.ErrExist
		}
		return nil, "", err
	}
	return parent, name, nil
}

// A repeated flag can silently replace a recovery scope or raise the limit
// on paid archive requests. Reject it during parsing, before any I/O.
type recoveryFlag struct {
	flag.Value
	seen bool
}

func (v *recoveryFlag) Set(s string) error {
	if v.seen || s == "" {
		return errUsage
	}
	v.seen = true
	return v.Value.Set(s)
}

func (v *recoveryFlag) IsBoolFlag() bool {
	b, ok := v.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// Expose only the documented arguments. Reuse the original flag values so
// parsing still updates the same typed variables as the other commands.
func recoveryFlags(all *flag.FlagSet) *flag.FlagSet {
	names := []string{"trust", "generation", "require-isolation"}
	switch all.Name() {
	case "list-peer":
		names = []string{"generation", "input", "bootstrap", "key", "output", "require-isolation"}
	case "restore-peer":
		names = []string{"generation", "input", "bootstrap", "key", "version", "output", "require-isolation", "restore-progress-fd", "restore-control-fd"}
	case "release-peer-restore":
		names = []string{"bootstrap", "input", "generation", "require-isolation"}
	case "retention-step-build":
		names = []string{"input", "trust", "owner-public", "signed", "hold", "output", "require-isolation"}
	case "worker-bootstrap-plan", "worker-bootstrap-apply":
		names = []string{"require-isolation", "store", "bootstrap", "input", "node"}
		if all.Name() == "worker-bootstrap-apply" {
			names = append(names, "sha256", "output")
		}
	case "source-native-btrfs-capacity":
		names = []string{"input", "require-isolation"}
	case "source-schedule-pass":
		names = []string{"bootstrap", "input", "capture-progress-fd"}
	case "worker-external-pins":
		names = []string{"bootstrap", "domain", "target", "require-isolation"}
	case "worker-replica-conflict-status", "worker-replica-media-status":
		names = []string{"bootstrap", "domain", "require-isolation"}
	case "worker-replica-publication-status":
		names = []string{"bootstrap", "domain", "index-revision", "require-isolation"}
	case "restore-kit", "verify-kit":
		names = []string{"key", "store", "version", "require-isolation"}
		if all.Name() == "restore-kit" {
			names = append(names, "output")
		}
	case "restore-replica", "verify-replica", "list-replica":
		names = append(names, "key", "store", "output", "input")
	case "list-external":
		names = append(names, "key", "bootstrap", "output", "input")
	case "export-replica-kit":
		names = append(names, "key", "store", "output", "version", "min-free-bytes")
	case "export-external-kit":
		names = append(names, "key", "bootstrap", "output", "version", "min-free-bytes")
	case "restore-external":
		names = append(names, "key", "bootstrap", "output", "input", "version", "scope-sha256", "archive-plan", "archive-plan-sha256", "restore-progress-fd", "restore-control-fd")
	case "audit-external":
		names = append(names, "bootstrap", "output")
	case "archive-external-status", "archive-external-request":
		names = append(names, "key", "bootstrap", "input", "sha256", "version")
		if all.Name() == "archive-external-request" {
			names = append(names, "max-requests")
		}
	default:
		return all
	}
	if directRestore(all.Name()) {
		names = append(names, "audit-dir", "operation", "reason")
	}
	selected := flag.NewFlagSet(all.Name(), flag.ContinueOnError)
	selected.SetOutput(all.Output())
	for _, name := range names {
		f := all.Lookup(name)
		selected.Var(&recoveryFlag{Value: f.Value}, name, f.Usage)
	}
	return selected
}

// An explicit selection must contain a nonempty filter. Decode each field
// once so a duplicate cannot replace an earlier restriction.
func decodeRecoverySelection(raw []byte) (generation.RecoverySelection, error) {
	var selection generation.RecoverySelection
	if !utf8.Valid(raw) {
		return selection, errUsage
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return selection, errUsage
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return selection, errUsage
		}
		switch key {
		case "versions":
			if selection.Versions != nil || d.Decode(&selection.Versions) != nil ||
				len(selection.Versions) == 0 || len(selection.Versions) > generation.MaxKits {
				return selection, errUsage
			}
			seen := make(map[string]bool, len(selection.Versions))
			for _, id := range selection.Versions {
				if !storage.ID(id) || seen[id] {
					return selection, errUsage
				}
				seen[id] = true
			}
		case "directory":
			if selection.Directory != "" || d.Decode(&selection.Directory) != nil || !filekit.ValidRecoveryName(selection.Directory) {
				return selection, errUsage
			}
		default:
			return selection, errUsage
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF || (len(selection.Versions) == 0 && selection.Directory == "") {
		return selection, errUsage
	}
	return selection, nil
}

func run(ctx context.Context, args []string) (any, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		type introduction struct {
			Purpose  string `json:"purpose"`
			NextStep string `json:"nextStep"`
		}
		about := map[string]introduction{
			"en": {
				Purpose:  "Outpost creates encrypted backups on permitted nodes and lets you restore individual files and earlier versions.",
				NextStep: "Run outpost version and compare revision with the commit in your installation manifest.",
			},
			"ru": {
				Purpose:  "Outpost создаёт зашифрованные резервные копии на разрешённых узлах и позволяет восстановить отдельные файлы и их прежние версии.",
				NextStep: "Выполните outpost version и сверьте поле revision с коммитом в манифесте установки.",
			},
		}
		return map[string]any{"format": "outpost-cli-1", "about": about, "sourceProgress": "outpost-source-progress-1", "scheduleProgress": "outpost-source-progress-1", "restoreProgress": restoreProgressFormat, "commands": []string{"version", "signing-keygen --role owner|planner --output NEW_DIRECTORY", "issuance-verify --key PUBLIC_JSON --input SIGNED_FILE --receipt AUDIT_JSON", "issuance-reconcile --key PRIVATE_JSON --input SIGNED_FILE --receipt AUDIT_JSON", "runtime-observe", "runtime-check", "source-probe --store SOURCE --node ORIGIN_ID --output NEW_TREE_BINDING", "source-native-btrfs-capacity --input FILE", "source-native-btrfs-export --input PRIVATE_REQUEST --key PRODUCER_KEY --output PRIVATE_MANIFEST", "source-native-release-ticket --bootstrap FILE --operation ID --output TICKET", "source-native-btrfs-dispose --input PRIVATE_REQUEST --trust SOURCE_TRUST --key PRODUCER_KEY", "source-prepared-export-create --bootstrap SOURCE_FILE --key PRODUCER_KEY --input CLAIM --output NEW_SIGNED_MANIFEST", "source-authority-sign --key OWNER_KEY --input AUTHORITY --output NEW_SIGNED_AUTHORITY", "observation-grant-sign --key OWNER_KEY --input GRANT --output NEW_SIGNED_GRANT", "upload-delegation-sign --key PLANNER_KEY --input DELEGATION --output NEW_SIGNED_DELEGATION", "source-init --bootstrap FILE", "source-next --bootstrap FILE", "source-renew --bootstrap FILE --input NEW_SIGNED_AUTHORITY [--trust NEW_OBSERVATION_GRANT] [--companion NEW_SIGNED_COMPANION_AUTHORITY] [--reserve NEW_SIGNED_RESERVE_AUTHORITY]", "source-receipt-recovery-preview --bootstrap FILE --output NEW_REQUEST", "source-receipt-recovery-sign --key OWNER_KEY --input REQUEST --output NEW_ADMISSION", "worker-ingress-receipt-recover --bootstrap FILE --domain ID --input SIGNED_ADMISSION", "source-unstarted-preview --bootstrap FILE --output NEW_REQUEST", "source-unstarted-sign --key OWNER_KEY --input REQUEST --output NEW_RETIREMENT", "source-unstarted-retire --bootstrap FILE --input SIGNED_RETIREMENT", "source-settlement-preview --bootstrap FILE [--purpose publish-staged|inspect-active|retire-unadmitted|retire-unsealed] [--node RECEIVER_ID] --output NEW_REQUEST", "source-settlement-sign --key OWNER_KEY --input REQUEST --output NEW_ADMISSION", "source-settle --bootstrap FILE --input SIGNED_ADMISSION [--companion SIGNED_COMPANION_ADMISSION]", "source-reconcile --bootstrap FILE --input SIGNED_ADMISSION", "source-retire-active --bootstrap FILE --input SIGNED_ADMISSION [--companion SIGNED_ADMISSION] [--superseded SIGNED_ADMISSION]", "source-prepare --bootstrap FILE --input SIGNED_INTENT", "source-run --bootstrap FILE [[--input SIGNED_RELAY_RECIPIENT_AUTHORITY] [--observe-direct-source-bodies] | --capture-progress-fd FD]", "source-schedule-set --bootstrap FILE --input SCHEDULE", "source-schedule-status --bootstrap FILE", "source-schedule-assignment --bootstrap FILE --input ASSIGNMENT", "source-schedule-review --bootstrap FILE --input ASSIGNMENT", "source-schedule-refuse --bootstrap FILE --input ASSIGNMENT", "source-schedule-policy-preview --bootstrap FILE --input REVIEW", "source-schedule-policy-apply --bootstrap FILE --input APPROVAL", "source-schedule-observe --bootstrap FILE --input OBSERVATION", "source-schedule-pass --bootstrap FILE --input PASS", "source-loop --bootstrap FILE", "source-expired-status --bootstrap FILE", "source-renewal-preview --bootstrap FILE --input SIGNED_AUTHORITY", "source-renewal-apply --bootstrap FILE --input SIGNED_AUTHORITY --sha256 APPROVAL", "source-schedule-renewal-preview --bootstrap FILE --input RENEWAL", "source-schedule-renewal-apply --bootstrap FILE --input RENEWAL --sha256 APPROVAL", "source-status --bootstrap FILE [--capture-measurements] [--primary-ingress-readback]", "source-checkpoint --bootstrap FILE --output NEW_CHECKPOINT", "source-writer-fence-sign --key OLD_SOURCE_OWNER_KEY --input PRIVATE_REQUEST --output NEW_SIGNED_FENCE", "source-writer-fence --bootstrap OLD_SOURCE_FILE --input SIGNED_FENCE", "source-recovery-export --bootstrap FILE --input PRIVATE_EXPORT_PROFILE --output NEW_PRIVATE_PACKAGE", "owner-epoch-create --input PRIVATE_REQUEST --key OWNER_AUTHORITY --output NEW_PRIVATE_DIRECTORY", "owner-epoch-inspect --input PREPARATION_RECEIPT --trust OWNER_PUBLIC_KEY", "recovery-package-inspect --input PRIVATE_PACKAGE --sha256 EXPECTED_PACKAGE_SHA256", "recovery-package-extract --input PRIVATE_PACKAGE --sha256 EXPECTED_PACKAGE_SHA256 --output NEW_PRIVATE_DIRECTORY", "volume-probe --store DIRECTORY --output PRIVATE_PROBE_FILE", "volume-enroll --store DIRECTORY --input PRIVATE_PROBE_FILE --node NODE_ID --epoch 1 --output NEW_BINDING_FILE [--volume-authority SYSTEM_DIRECTORY --volume-worker-directory WORKER_DIRECTORY --trust OWNER_PUBLIC_KEY]", "worker-volume-transition-sign --input PRIVATE_REQUEST --key OWNER_KEY --output SIGNED_PERMIT", "worker-volume-transition --bootstrap FILE --input SIGNED_PERMIT --output NEW_PRIVATE_BOOTSTRAP", "management-init --input PRIVATE_PROFILE", "management-run --input PRIVATE_PROFILE [--report-pull PRIVATE_COLLECTOR]", "management-status --input PRIVATE_PROFILE", "management-profile-set --input PRIVATE_PROFILE", "management-reconcile --input PRIVATE_PROFILE", "management-snapshot --input PRIVATE_PROFILE --output NEW_PRIVATE_FILE [--max-bytes BYTES]", "management-snapshot-inspect --input PRIVATE_SNAPSHOT --trust EXPECTED_CHECKPOINT [--max-bytes BYTES]", "management-snapshot-stage --input PRIVATE_SNAPSHOT --trust CHECKPOINT_TRUST --output NEW_PRIVATE_DIRECTORY --max-bytes COUNT", "management-registry-recover --input PRIVATE_PROFILE", "management-registry-copy-enable --input PRIVATE_NEXT_PROFILE", "management-enrollment-sign --key OWNER_KEY --input ENROLLMENT --output NEW_SIGNED_ENROLLMENT", "worker-telemetry-init --bootstrap FILE --input TELEMETRY_PROFILE", "worker-telemetry-status --bootstrap FILE --input TELEMETRY_PROFILE", "worker-telemetry-once --bootstrap FILE --input TELEMETRY_PROFILE", "worker-telemetry-loop --bootstrap FILE --input TELEMETRY_PROFILE", "worker-telemetry-renew --bootstrap FILE --input TELEMETRY_PROFILE", "worker-telemetry-discard --bootstrap FILE --input TELEMETRY_PROFILE --operation EXPECTED_REQUEST_DIGEST", "worker-report-init --bootstrap FILE --input REPORT_PROFILE", "worker-report-set --bootstrap FILE --input REPORT_PROFILE", "worker-report-renew --bootstrap FILE --input REPORT_PROFILE", "worker-report-status --bootstrap FILE --input REPORT_PROFILE", "worker-report-loop --bootstrap FILE --input REPORT_PROFILE", "command-authority-sign --key OWNER_KEY --input AUTHORITY --output NEW_SIGNED_AUTHORITY", "maintenance-permit-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_PERMIT --output NEW_SIGNED_PERMIT", "retention-protection-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_GRANT --output NEW_SIGNED_GRANT", "retention-step-build --input PRIVATE_SELECTION --trust TRUST --owner-public PUBLIC_JSON --signed GRANT_OR_PERMIT [--hold ORIGINAL_HOLD] --output NEW_PRIVATE_REQUEST", "worker-controls-migrate --bootstrap FILE", "worker-controls-rollback --bootstrap FILE", "worker-command-apply --bootstrap FILE --input SIGNED_ENVELOPE", "worker-command-once --bootstrap FILE --input COMMAND_PROFILE", "worker-command-loop --bootstrap FILE --input COMMAND_PROFILE", "recovery-init --input PRIVATE_PROFILE", recoveryAppendPresetsUsage, "trusted-worker-run --bootstrap FILE --input PRIVATE_PROFILE", "worker-bootstrap-plan --require-isolation --store VOLUME --bootstrap TEMPLATE --input SIGNED_POLICY --node NODE_ID", "worker-bootstrap-apply --require-isolation --store VOLUME --bootstrap TEMPLATE --input SIGNED_POLICY --node NODE_ID --sha256 APPROVED_PLAN --output NEW_BOOTSTRAP", "worker-init --bootstrap FILE", "worker-run --bootstrap FILE [--report-pull PRIVATE_PROFILE]", "worker-status --bootstrap FILE", "worker-discovery-status --bootstrap FILE", "worker-observation-status --bootstrap FILE", "worker-retry --bootstrap FILE --operation ID", "worker-ingress-renew --bootstrap FILE --domain ID --trust PREVIOUS_SIGNED_AUTHORITY --input NEW_SIGNED_AUTHORITY", "worker-ingress-journal-enable --bootstrap FILE --domain ID --input SIGNED_AUTHORITY", "worker-ingress-journal-recover --bootstrap FILE --domain ID --input SIGNED_AUTHORITY", "replica-migrate --bootstrap FILE --domain ID", "replica-rollback --bootstrap FILE --domain ID", "replica-retention-export --bootstrap FILE --domain ID --output NEW_PRIVATE_FILE", "replica-retention-protect --bootstrap FILE --domain ID --input SIGNED_GRANT", "replica-retention-restore --bootstrap FILE --domain ID --input PRIVATE_FILE --sha256 EXPECTED_SHA256", "replica-index-mirror-enable --bootstrap FILE --domain ID", "replica-index-recover --bootstrap FILE --domain ID", "replica-metadata-export --bootstrap FILE --domain ID --output NEW_PRIVATE_FILE", "replica-metadata-restore --bootstrap FILE --domain ID --input PRIVATE_FILE --sha256 EXPECTED_SHA256", "replica-maintenance-plan-export --bootstrap FILE --domain ID --operation ID --output NEW_PRIVATE_FILE", "replica-maintenance-plan-restore --bootstrap FILE --domain ID --operation ID --input PRIVATE_FILE --sha256 EXPECTED_SHA256", "replica-maintenance-preview --bootstrap FILE --domain ID --input PRIVATE_SELECTION --output NEW_PERMIT_DRAFT", "config-apply --bootstrap FILE --input FILE", "config-routes --input SIGNED_CONFIG --trust OWNER_PUBLIC_KEY --node NODE_ID --domain DOMAIN_ID", "config-route-compare --input SIGNED_CONFIG --node NODE_ID --peer-config SIGNED_PEER_CONFIG --peer PEER_ID --trust OWNER_PUBLIC_KEY --domain DOMAIN_ID", "config-route-audit --input SIGNED_CONFIG --node NODE_ID --peer-configs PRIVATE_INDEX --trust OWNER_PUBLIC_KEY --domain DOMAIN_ID [--generation GENERATION_ID]", "config-sign --key FILE --input FILE --output FILE", "restore-kit --key FILE --store DIRECTORY --version ID --output DIRECTORY [--audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON]", "verify-kit --key FILE --store DIRECTORY --version ID", "verify-replica --key FILE --trust FILE --store DIRECTORY --generation ID --output NEW_REPORT [--input VERSION_SELECTION]", "replica-loss-assess --input PRIVATE_SCOPE --sha256 SCOPE_SHA256 --trust TRUST --generation ID --output NEW_PRIVATE_REPORT", "replica-loss-check-external --input PRIVATE_SCOPE --sha256 SCOPE_SHA256 --trust TRUST --generation ID --output NEW_PRIVATE_REPORT", "export-replica-kit --key FILE --trust FILE --store REPLICA --generation ID --version ID --output NEW_KIT [--min-free-bytes N]", "export-external-kit --bootstrap PRIVATE_READER --key FILE --trust FILE --generation ID --version ID --output NEW_KIT [--min-free-bytes N]", "list-replica --key FILE --trust FILE --store REPLICA --generation ID --output NEW_PRIVATE_LIST [--input SELECTION_FILE]", "list-external --bootstrap PRIVATE_READER --key FILE --trust FILE --generation ID --output NEW_PRIVATE_LIST [--input SELECTION_FILE] [--audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON]", "restore-replica --key FILE --trust FILE --store DIRECTORY --generation ID --output DIRECTORY [--input SELECTION_FILE] [--audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON]", "list-peer --bootstrap FILE --input PRIVATE_REQUEST --key DECRYPTION_KEY --generation ID --output NEW_PRIVATE_REPORT --audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON", "restore-peer --bootstrap FILE --input PRIVATE_REQUEST --key DECRYPTION_KEY --generation ID --version ID --output NEW_DIRECTORY --audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON [--restore-progress-fd FD | --restore-control-fd FD]", "release-peer-restore --bootstrap FILE --input PRIVATE_REQUEST --generation ID", "restore-external --bootstrap PRIVATE_READER_OR_SCOPE [--scope-sha256 SCOPE_SHA256] --key FILE --trust FILE --generation ID --output DIRECTORY [--version ID [--restore-progress-fd FD | --restore-control-fd FD] | --input SELECTION_FILE] [--archive-plan FILE --archive-plan-sha256 EXPECTED_SHA256] [--audit-dir PRIVATE_DIRECTORY --operation ID --reason REASON]", "archive-external-status --bootstrap PRIVATE_READER --trust FILE --key FILE --input SIGNED_PLAN --sha256 PLAN_SHA256 --generation ID [--version ID]", "archive-external-request --bootstrap PRIVATE_READER --trust FILE --key FILE --input SIGNED_PLAN --sha256 PLAN_SHA256 --generation ID --max-requests COUNT [--version ID]", "audit-external --bootstrap PRIVATE_READER --trust FILE --generation ID [--output NEW_PRIVATE_REPORT]", "worker-external-audit-init --bootstrap FILE --operation UPLOAD_ID --input WINDOW_PROFILE", "worker-external-audit --bootstrap FILE --operation UPLOAD_ID --input WINDOW_PROFILE", "worker-external-audit-status --bootstrap FILE --operation UPLOAD_ID", "worker-peer-object-transfer-status --bootstrap FILE --domain DOMAIN_ID --peer PEER_ID [--direction pull]", "worker-replica-damage-status --bootstrap FILE --domain DOMAIN_ID --generation ID", "worker-replica-conflict-status --bootstrap FILE --domain DOMAIN_ID", "worker-replica-media-status --bootstrap FILE --domain DOMAIN_ID", "worker-replica-publication-status --bootstrap FILE --domain DOMAIN_ID --index-revision UINT64", "worker-external-transfer-status --bootstrap FILE --operation UPLOAD_ID", "worker-external-pins --bootstrap FILE --domain DOMAIN_ID --target TARGET_ID", "worker-upload-staging-status --bootstrap FILE --domain ID --operation ID [--after BUCKET]", "worker-upload-staging-check --bootstrap FILE --domain ID --operation ID --input PRIVATE_READER --temporary NAME [--after BUCKET]", "worker-upload-abandon-preview --bootstrap FILE --domain ID --operation ID --output NEW_PRIVATE_REQUEST", "upload-abandon-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_REQUEST --output NEW_SIGNED_GRANT", "worker-upload-abandon --bootstrap FILE --domain ID --operation ID --input SIGNED_GRANT", "upload-plan-build --key PLANNER_KEY --trust FILE --store REPLICA --generation ID --input PLAN_REQUEST --output NEW_SIGNED_PLAN"}}, nil
	}
	if args[0] == "recovery-append-presets" {
		return runRecoveryAppendPresets(ctx, args[1:])
	}
	scheduledRenewal := args[0] == "source-schedule-renewal-preview" || args[0] == "source-schedule-renewal-apply"
	if scheduledRenewal || args[0] == "source-renewal-preview" || args[0] == "source-renewal-apply" {
		apply := args[0] == "source-renewal-apply" || args[0] == "source-schedule-renewal-apply"
		if (!apply && len(args) != 5) || (apply && len(args) != 7) ||
			args[1] != "--bootstrap" || args[3] != "--input" || args[2] == args[4] ||
			!filepath.IsAbs(args[2]) || filepath.Clean(args[2]) != args[2] ||
			!filepath.IsAbs(args[4]) || filepath.Clean(args[4]) != args[4] ||
			apply && (args[5] != "--sha256" || !storage.ID(args[6])) {
			return nil, errUsage
		}
		b, err := sourceagent.Load(args[2])
		if err != nil {
			return nil, err
		}
		if scheduledRenewal {
			raw, err := worker.ReadPrivate(args[4], 16384)
			if err != nil {
				return nil, err
			}
			var in sourceagent.ScheduleRenewalInput
			if storage.Decode(raw, &in, 16384) != nil || in.Format != sourceagent.ScheduleRenewalInputFormat {
				return nil, errUsage
			}
			if apply {
				return sourceagent.ApplyScheduleRenewal(ctx, b, in, args[6])
			}
			return sourceagent.PreviewScheduleRenewal(ctx, b, in)
		}
		if apply {
			return sourceagent.ApplyManualRenewal(ctx, b, args[4], args[6])
		}
		return sourceagent.PreviewManualRenewal(ctx, b, args[4])
	}
	if args[0] == "source-expired-status" {
		if len(args) != 3 || args[1] != "--bootstrap" || !filepath.IsAbs(args[2]) || filepath.Clean(args[2]) != args[2] {
			return nil, errUsage
		}
		b, err := sourceagent.Load(args[2])
		if err != nil {
			return nil, err
		}
		return sourceagent.InspectExpired(ctx, b)
	}
	if args[0] == "runtime-observe" || args[0] == "runtime-check" {
		if len(args) != 1 {
			return nil, errUsage
		}
		observed := isolation.Observe()
		if args[0] == "runtime-check" {
			if e := observed.Check(); e != nil {
				return nil, e
			}
		}
		return observed, nil
	}
	if args[0] == "version" {
		if len(args) != 1 {
			return nil, errUsage
		}
		return map[string]any{
			"revision":   revision,
			"cli":        "outpost-cli-1",
			"worker":     worker.Format,
			"workerRead": []string{worker.LegacyFormat, worker.Format, worker.ScheduledFormat, worker.RecoveryFormat},
			"managementReportRead": []string{
				management.ReportFormat, management.CommandReportFormat, management.RecoveryReportFormat,
				management.CatalogReportFormat, management.ExternalReportFormat, management.ExternalAuditReportFormat,
				management.PeerDiscoveryReportFormat, management.RestoreControlReportFormat, management.PeerCapacityReportFormat, management.ExternalHistoryReportFormat,
			},
			"managementService":      managementservice.Format,
			"managementSnapshot":     management.SnapshotFormat,
			"ownerRecoveryPackage":   recoverybundle.Format,
			"processIsolation":       isolation.Format,
			"recovery":               recovery.ProfileFormat,
			"bootstrap":              worker.BootstrapFormat,
			"config":                 control.Format,
			"configRead":             []string{control.Format, control.SettlementConfigFormat},
			"sourceSettlement":       ingress.SettlementFormat,
			"sourceReceiptRecovery":  ingress.ReceiptRecoveryFormat,
			"sourcePrepared":         sourceagent.PreparedAgentFormat,
			"preparedExport":         capture.PreparedExportFormat,
			"preparedMetadataExport": capture.PreparedMetadataExportFormat,
			"ingressRegistryRead":    []string{ingress.RegistryFormat, ingress.RenewedRegistryFormat},
			"generation":             generation.Format,
			"fileKit":                filekit.Format,
			"fileKitRead":            []string{filekit.Format, filekit.TypedFormat},
			"replicaState":           generation.StateFormat,
			"replicaStateRead": []string{
				generation.StateFormat, generation.MaintenanceStateFormat, generation.IntegrityStateFormat,
				generation.CatalogStateFormat, generation.BranchStateFormat,
			},
			"peerJournalRead": []string{peer.Format, peer.JournalIndexFormat},
		}, nil
	}
	if args[0] == "issuance-verify" {
		return verifyIssue(ctx, args[1:])
	}
	if args[0] == "issuance-reconcile" {
		return reconcileIssue(ctx, args[1:])
	}
	if args[0] == "signing-keygen" {
		return generateSigningKey(ctx, args[1:])
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	requireIsolation := flags.Bool("require-isolation", false, "require observable bounded process isolation before an operation")
	bootstrap := flags.String("bootstrap", "", "private local bootstrap JSON")
	input := flags.String("input", "", "input file")
	version := flags.String("version", "", "expected opaque version")
	sha256 := flags.String("sha256", "", "independently retained artifact SHA-256")
	archivePlanFile := flags.String("archive-plan", "", "original signed physical plan for an archive recovery")
	archivePlanDigest := flags.String("archive-plan-sha256", "", "independently retained archive plan SHA-256")
	output := flags.String("output", "", "new output path")
	after := flags.String("after", "", "previous staging bucket cursor")
	temporary := flags.String("temporary", "", "temporary staging name from the local report")
	key := flags.String("key", "", "private key file")
	store := flags.String("store", "", "file kit directory")
	operation := flags.String("operation", "", "operation ID")
	domain := flags.String("domain", "", "opaque domain ID")
	trustFile := flags.String("trust", "", "public generation trust JSON")
	companionFile := flags.String("companion", "", "signed companion ingress authority or settlement admission")
	supersededFile := flags.String("superseded", "", "signed retirement admission for the superseded receiver")
	reserveFile := flags.String("reserve", "", "new signed reserve ingress authority")
	generationID := flags.String("generation", "", "expected generation checkpoint")
	nodeID := flags.String("node", "", "owner-selected node identity")
	peerID := flags.String("peer", "", "expected peer node identity")
	peerDirection := flags.String("direction", "", "local peer transfer observation (pull; omit for push)")
	peerConfig := flags.String("peer-config", "", "signed peer configuration file")
	peerConfigs := flags.String("peer-configs", "", "private index of signed peer configurations")
	purpose := flags.String("purpose", "", "settlement purpose")
	captureMeasurements := flags.Bool("capture-measurements", false, "measure verified receipts for the current local capture")
	ingressReadback := flags.Bool("primary-ingress-readback", false, "include the committed full ciphertext readback for the active primary ingress")
	directSourceBodies := flags.Bool("observe-direct-source-bodies", false, "include volatile object body samples from this source run")
	maxBytes := flags.Int64("max-bytes", 16<<20, "bounded private snapshot bytes")
	epoch := flags.Uint64("epoch", 0, "explicit admission epoch")
	volumeAuthority := flags.String("volume-authority", "", "private local volume authority directory")
	volumeWorkerDirectory := flags.String("volume-worker-directory", "", "explicit worker state directory for migratable enrollment")
	maxRequests := flags.Int("max-requests", 0, "maximum paid archive requests in one invocation")
	var publicationRevision uint64
	if args[0] == "worker-replica-publication-status" {
		flags.Func("index-revision", "positive decimal replica index revision", func(text string) error {
			n, err := strconv.ParseUint(text, 10, 64)
			if err != nil || n == 0 {
				return errUsage
			}
			publicationRevision = n
			return nil
		})
	}
	var externalPinTarget string
	if args[0] == "worker-external-pins" {
		flags.StringVar(&externalPinTarget, "target", "", "opaque external target ID")
	}
	var export *filekit.ExportOptions
	if args[0] == "export-replica-kit" || args[0] == "export-external-kit" {
		export = &filekit.ExportOptions{}
		flags.Func("min-free-bytes", "additional free bytes to retain after kit export", func(text string) error {
			n, err := strconv.ParseUint(text, 10, 64)
			if err != nil {
				return errUsage
			}
			export.MinFreeBytes = n
			return nil
		})
	}
	var audit recoveryAudit
	if directRestore(args[0]) {
		flags.StringVar(&audit.dir, "audit-dir", "", "existing private recovery journal directory")
		flags.StringVar(&audit.reason, "reason", "", "OPERATOR_REQUEST, INCIDENT_RESPONSE or RECOVERY_DRILL")
	}
	var pullFile string
	if args[0] == "management-run" || args[0] == "worker-run" {
		flags.Func("report-pull", "private local report transport profile", func(path string) error {
			if pullFile != "" || !filepath.IsAbs(path) {
				return errUsage
			}
			pullFile = path
			return nil
		})
	}
	var progress captureProgressSocket
	if args[0] == "source-run" || args[0] == "source-schedule-pass" {
		flags.Func("capture-progress-fd", "inherited, connected unnamed Unix datagram socket for local capture progress", progress.set)
	}
	var scopeDigest string
	if args[0] == "restore-external" {
		flags.StringVar(&scopeDigest, "scope-sha256", "", "SHA256 of a private multi-reader scope")
	}
	var restoreObserver restoreObservation
	if args[0] == "restore-peer" || args[0] == "restore-external" {
		flags.Func("restore-progress-fd", "inherited, connected unnamed Unix datagram socket for selected restore progress", restoreObserver.progress.set)
		flags.Func("restore-control-fd", "private Unix datagram socket for selected restore progress and pause control", restoreObserver.control.set)
	}
	var stepFiles retentionStepFiles
	if args[0] == "retention-step-build" {
		stepFiles.register(flags)
	}
	flags = recoveryFlags(flags)
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return nil, errUsage
	}
	policyTransition := args[0] == "source-schedule-policy-preview" || args[0] == "source-schedule-policy-apply"
	assignmentCommand := args[0] == "source-schedule-assignment" || args[0] == "source-schedule-review" || args[0] == "source-schedule-refuse"
	if policyTransition || args[0] == "source-schedule-pass" || assignmentCommand || args[0] == "source-schedule-observe" {
		required := 2
		if args[0] == "source-schedule-pass" && progress != 0 {
			required++
		}
		if len(args) != 1+2*required || flags.NFlag() != required || !filepath.IsAbs(*input) || !filepath.IsAbs(*bootstrap) {
			return nil, errUsage
		}
	}
	if restoreObserver.progress != 0 && restoreObserver.control != 0 ||
		(restoreObserver.progress != 0 || restoreObserver.control != 0) && !storage.ID(*version) {
		return nil, errUsage
	}
	if err := audit.configure(args[0], *operation, *generationID, *version, *input); err != nil {
		return nil, err
	}
	peerRead := args[0] == "restore-peer" || args[0] == "list-peer"
	if peerRead && (audit.dir == "" || !storage.ID(*operation) || !storage.ID(*generationID) ||
		args[0] == "restore-peer" && !storage.ID(*version) ||
		!filepath.IsAbs(*output) || !filepath.IsAbs(*key) || !filepath.IsAbs(*bootstrap) || !filepath.IsAbs(*input)) {
		return nil, errUsage
	}
	externalRead := args[0] == "restore-external" || args[0] == "list-external"
	if audit.dir != "" && !peerRead && (!filepath.IsAbs(*output) || !filepath.IsAbs(*key) ||
		args[0] != "restore-kit" && !filepath.IsAbs(*trustFile) ||
		externalRead && !filepath.IsAbs(*bootstrap) ||
		!externalRead && !filepath.IsAbs(*store)) {
		return nil, errUsage
	}
	if args[0] == "restore-kit" || args[0] == "verify-kit" {
		if !filepath.IsAbs(*key) || !filepath.IsAbs(*store) || !storage.ID(*version) ||
			args[0] == "restore-kit" && !filepath.IsAbs(*output) {
			return nil, errUsage
		}
	}
	if export != nil && (!storage.ID(*generationID) || !storage.ID(*version) || *trustFile == "" || *key == "" ||
		!filepath.IsAbs(*output) || args[0] == "export-replica-kit" && !filepath.IsAbs(*store) ||
		args[0] == "export-external-kit" && *bootstrap == "") {
		return nil, errUsage
	}
	if args[0] == "worker-bootstrap-plan" || args[0] == "worker-bootstrap-apply" {
		if !*requireIsolation || !storage.ID(*nodeID) || !bootstrapPath(*store) || !bootstrapPath(*bootstrap) || !bootstrapPath(*input) {
			return nil, errUsage
		}
		if args[0] == "worker-bootstrap-apply" {
			rel, err := filepath.Rel(*store, *output)
			if !storage.ID(*sha256) || !bootstrapPath(*output) || err != nil || filepath.IsLocal(rel) {
				return nil, errUsage
			}
		}
	}
	if args[0] == "source-native-btrfs-capacity" && *input == "" {
		return nil, errUsage
	}
	if args[0] == "worker-external-pins" && (*bootstrap == "" || !storage.ID(*domain) || !storage.ID(externalPinTarget)) {
		return nil, errUsage
	}
	if (args[0] == "worker-replica-conflict-status" || args[0] == "worker-replica-media-status") && (*bootstrap == "" || !storage.ID(*domain)) {
		return nil, errUsage
	}
	if args[0] == "worker-replica-publication-status" && (!bootstrapPath(*bootstrap) || !storage.ID(*domain) || publicationRevision == 0) {
		return nil, errUsage
	}
	if (*captureMeasurements || *ingressReadback) && args[0] != "source-status" {
		return nil, errUsage
	}
	if progress != 0 && args[0] == "source-run" && (*input != "" || *directSourceBodies) {
		return nil, errUsage
	}
	if *directSourceBodies && args[0] != "source-run" {
		return nil, errUsage
	}
	if *companionFile != "" && args[0] != "source-renew" && args[0] != "source-settle" && args[0] != "source-retire-active" ||
		*reserveFile != "" && args[0] != "source-renew" || *supersededFile != "" && args[0] != "source-retire-active" {
		return nil, errUsage
	}
	if *peerDirection != "" && (args[0] != "worker-peer-object-transfer-status" || *peerDirection != "pull") {
		return nil, errUsage
	}
	if args[0] != "config-route-audit" && *peerConfigs != "" {
		return nil, errUsage
	}
	if args[0] != "config-route-compare" && *peerConfig != "" ||
		args[0] != "config-route-compare" && args[0] != "worker-peer-object-transfer-status" && *peerID != "" {
		return nil, errUsage
	}
	if (args[0] == "archive-external-request") != (*maxRequests > 0) || *maxRequests < 0 {
		return nil, errUsage
	}
	if args[0] == "restore-external" && *version != "" && (*input != "" || !storage.ID(*version)) {
		return nil, errUsage
	}
	if scopeDigest != "" && (!storage.ID(scopeDigest) || *archivePlanFile != "" || *archivePlanDigest != "" || !lossAbsolutePath(*key) || !lossAbsolutePath(*trustFile)) {
		return nil, errUsage
	}
	if (*archivePlanFile == "") != (*archivePlanDigest == "") || *archivePlanFile != "" && args[0] != "restore-external" {
		return nil, errUsage
	}
	if *requireIsolation {
		if e := isolation.Observe().Check(); e != nil {
			return nil, e
		}
	}
	switch args[0] {
	case "retention-step-build":
		return stepFiles.build(ctx, *input, *trustFile, *output)
	case "worker-bootstrap-plan", "worker-bootstrap-apply":
		return bootstrapWorker(ctx, *store, *bootstrap, *input, *nodeID, *sha256, *output, args[0] == "worker-bootstrap-apply")
	case "config-route-audit":
		var requested *string
		flags.Visit(func(option *flag.Flag) {
			if option.Name == "generation" {
				requested = generationID
			}
		})
		return auditConfigRoutes(ctx, *input, *peerConfigs, *trustFile, *nodeID, *domain, requested, time.Now())
	case "config-route-compare":
		return compareConfigRoutes(*input, *peerConfig, *trustFile, *nodeID, *peerID, *domain, time.Now())
	case "config-routes":
		return inspectConfigRoutes(*input, *trustFile, *nodeID, *domain, time.Now())
	case "management-snapshot-inspect", "management-snapshot-stage":
		raw, e := worker.ReadPrivate(*trustFile, 4096)
		if e != nil {
			return nil, e
		}
		var trust management.SnapshotTrust
		if e = worker.DecodeInput(raw, &trust, 4096); e != nil {
			return nil, e
		}
		if args[0] == "management-snapshot-stage" {
			return management.StageSnapshotFile(ctx, *input, *output, trust, *maxBytes)
		}
		return management.InspectSnapshotFile(ctx, *input, trust, *maxBytes)
	case "management-init", "management-run", "management-status", "management-profile-set", "management-reconcile", "management-snapshot", "management-registry-recover", "management-registry-copy-enable":
		profile, e := managementservice.Load(*input)
		if e != nil {
			return nil, e
		}
		if args[0] == "management-registry-recover" {
			return managementservice.RecoverRegistry(ctx, profile)
		}
		if args[0] == "management-registry-copy-enable" {
			return managementservice.EnableRegistryJournal(ctx, profile)
		}
		service, e := managementservice.Open(ctx, profile, args[0] == "management-init")
		if e != nil {
			return nil, e
		}
		defer service.Close()
		switch args[0] {
		case "management-run":
			if pullFile != "" {
				service.ReportPullUnavailable = reportPullWarning
				if e := service.EnableReportPull(pullFile); e != nil {
					reportPullWarning()
				}
			}
			return map[string]any{"service": profile.Local.Node, "stopped": true}, service.Run(ctx)
		case "management-profile-set":
			if e := service.ApplyProfile(ctx); e != nil {
				return nil, e
			}
		case "management-snapshot":
			return service.Snapshot(ctx, *output, *maxBytes)
		case "management-reconcile":
			return service.Reconcile(ctx)
		}
		return service.Status(ctx)
	case "recovery-init", "trusted-worker-run":
		raw, e := worker.ReadPrivate(*input, 1<<20)
		if e != nil {
			return nil, e
		}
		var profile recovery.Profile
		if e = worker.DecodeInput(raw, &profile, 1<<20); e != nil {
			return nil, e
		}
		var b worker.Bootstrap
		if args[0] == "trusted-worker-run" {
			b, e = worker.LoadBootstrap(*bootstrap)
			if e != nil {
				return nil, e
			}
			if b.Node != profile.Node {
				return nil, worker.ErrDenied
			}
		}
		x, e := recovery.OpenExecutor(ctx, profile, args[0] == "recovery-init")
		if e != nil {
			return nil, e
		}
		defer x.Close()
		if args[0] == "recovery-init" {
			return map[string]any{"format": recovery.ProfileFormat, "node": profile.Node, "initialized": true}, nil
		}
		w, close, e := b.OpenTrusted(x)
		if e != nil {
			return nil, e
		}
		defer close()
		return map[string]any{"node": b.Node, "stopped": true}, serveWorker(ctx, b, w)
	case "source-probe":
		binding, e := capture.ProbeTree(ctx, *store, *nodeID)
		if e != nil {
			return nil, e
		}
		raw, e := json.Marshal(binding)
		if e != nil {
			return nil, e
		}
		if e = writeNew(*output, raw); e != nil {
			return nil, e
		}
		return map[string]any{"format": capture.TreeFormat, "probed": true}, nil
	case "source-receipt-recovery-preview", "source-settlement-preview", "source-settle", "source-reconcile", "source-retire-active", "source-unstarted-preview", "source-unstarted-retire", "source-recovery-export", "source-writer-fence", "source-renew", "source-init", "source-next", "source-prepare", "source-run", "source-status", "source-checkpoint", "source-schedule-set", "source-schedule-status", "source-schedule-assignment", "source-schedule-review", "source-schedule-refuse", "source-schedule-observe", "source-schedule-policy-preview", "source-schedule-policy-apply", "source-schedule-pass", "source-loop":
		var transition sourceagent.PolicyReviewInput
		if policyTransition {
			raw, err := worker.ReadPrivate(*input, sourceagent.MaxPolicyReviewInput)
			if err != nil {
				return nil, err
			}
			transition, err = sourceagent.DecodePolicyReviewInput(raw)
			if err != nil || (args[0] == "source-schedule-policy-apply") != (transition.Approval != "") {
				return nil, errUsage
			}
		}
		var observationInput sourceagent.ObservationInput
		if args[0] == "source-schedule-observe" {
			raw, err := worker.ReadPrivate(*input, sourceagent.MaxObservationInput)
			if err != nil {
				return nil, err
			}
			observationInput, err = sourceagent.DecodeObservationInput(raw)
			if err != nil {
				return nil, errUsage
			}
		}
		var assignment sourceagent.AssignmentInput
		if assignmentCommand {
			raw, err := worker.ReadPrivate(*input, sourceagent.MaxAssignmentInput)
			if err != nil {
				return nil, err
			}
			assignment, err = sourceagent.DecodeAssignmentInput(raw)
			if err != nil {
				return nil, errUsage
			}
		}
		b, e := sourceagent.Load(*bootstrap)
		if e != nil {
			return nil, e
		}
		if policyTransition || args[0] == "source-schedule-set" || args[0] == "source-schedule-status" || assignmentCommand || args[0] == "source-schedule-observe" {
			control, e := sourceagent.OpenScheduleControl(ctx, b)
			if e != nil {
				return nil, e
			}
			defer control.Close()
			if args[0] == "source-schedule-status" {
				return control.Status(ctx)
			}
			if args[0] == "source-schedule-observe" {
				document, err := control.ObserveAssignment(ctx, observationInput)
				if err != nil {
					return nil, err
				}
				return map[string]any{"format": "outpost-source-observation-result-1", "document": document}, nil
			}
			if policyTransition {
				if args[0] == "source-schedule-policy-preview" {
					return control.ReviewPolicy(ctx, transition)
				}
				return control.ApplyPolicy(ctx, transition)
			}
			if args[0] == "source-schedule-review" {
				return control.ReviewAssignment(ctx, assignment)
			}
			if args[0] == "source-schedule-refuse" {
				document, err := control.RefuseAssignment(ctx, assignment)
				if err != nil {
					return nil, err
				}
				return map[string]any{"format": "outpost-source-assignment-refusal-result-1", "document": document}, nil
			}
			if args[0] == "source-schedule-assignment" {
				return control.ApplyAssignment(ctx, assignment)
			}
			raw, e := worker.ReadPrivate(*input, 16384)
			if e != nil {
				return nil, e
			}
			var schedule sourceagent.Schedule
			if worker.DecodeInput(raw, &schedule, 16384) != nil {
				return nil, errUsage
			}
			if e = control.Configure(ctx, schedule); e != nil {
				return nil, e
			}
			return control.Status(ctx)
		}
		a, e := sourceagent.Open(ctx, b, args[0] == "source-init")
		if e != nil {
			return nil, e
		}
		defer a.Close()
		switch args[0] {
		case "source-unstarted-preview":
			grant, e := a.UnstartedRetirementPreview(ctx)
			if e != nil {
				return nil, e
			}
			raw, e := json.Marshal(grant)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return map[string]any{"format": sourceagent.UnstartedRetirementFormat, "signed": false}, nil
		case "source-unstarted-retire":
			raw, e := worker.ReadPrivate(*input, sourceagent.MaxUnstartedRetirement)
			if e != nil {
				return nil, e
			}
			if e = a.RetireUnstarted(ctx, raw); e != nil {
				return nil, e
			}
		case "source-receipt-recovery-preview":
			item, e := a.ReceiptRecoveryPreview(ctx)
			if e != nil {
				return nil, e
			}
			raw, e := json.Marshal(item)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return map[string]any{"format": ingress.ReceiptRecoveryFormat, "signed": false}, nil
		case "source-settlement-preview":
			item, e := a.SettlementPreviewFor(ctx, *purpose, *nodeID)
			if e != nil {
				return nil, e
			}
			raw, e := json.Marshal(item)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return map[string]any{"format": ingress.SettlementFormat, "signed": false}, nil
		case "source-settle", "source-reconcile", "source-retire-active":
			raw, e := worker.ReadPrivate(*input, sourceagent.MaxSettlementAdmission)
			if e != nil {
				return nil, e
			}
			var item control.SettlementAdmission
			if worker.DecodeInput(raw, &item, sourceagent.MaxSettlementAdmission) != nil {
				return nil, errUsage
			}
			if args[0] == "source-reconcile" {
				return a.Reconcile(ctx, item)
			}
			var paired *control.SettlementAdmission
			if *companionFile != "" {
				raw, e = worker.ReadPrivate(*companionFile, sourceagent.MaxSettlementAdmission)
				if e != nil {
					return nil, e
				}
				paired = new(control.SettlementAdmission)
				if worker.DecodeInput(raw, paired, sourceagent.MaxSettlementAdmission) != nil {
					return nil, errUsage
				}
			}
			if args[0] == "source-retire-active" {
				items := []control.SettlementAdmission{item}
				if paired != nil {
					items = append(items, *paired)
				}
				if *supersededFile != "" {
					raw, err := worker.ReadPrivate(*supersededFile, sourceagent.MaxSettlementAdmission)
					if err != nil {
						return nil, err
					}
					var superseded control.SettlementAdmission
					if worker.DecodeInput(raw, &superseded, sourceagent.MaxSettlementAdmission) != nil {
						return nil, errUsage
					}
					items = append(items, superseded)
				}
				e = a.RetireActiveWithAdmissions(ctx, items)
			} else {
				e = a.SettleWithCompanion(ctx, item, paired)
			}
			if e != nil {
				return nil, e
			}
		case "source-recovery-export":
			profile, e := sourceagent.LoadRecoveryExport(*input)
			if e != nil {
				return nil, e
			}
			return a.ExportRecovery(ctx, profile, revision, *output)
		case "source-writer-fence":
			raw, e := worker.ReadPrivate(*input, sourceagent.MaxWriterFence)
			if e != nil {
				return nil, e
			}
			return a.FenceWriter(ctx, raw)
		case "source-schedule-pass":
			raw, err := worker.ReadPrivate(*input, 16384)
			if err != nil {
				return nil, err
			}
			var pass sourceagent.SchedulePass
			if worker.DecodeInput(raw, &pass, 16384) != nil {
				return nil, errUsage
			}
			if progress != 0 {
				return a.RunSchedulePassWithCaptureProgress(ctx, pass, progress.sample)
			}
			return a.RunSchedulePass(ctx, pass)
		case "source-loop":
			if e = a.RunSchedule(ctx); e != nil {
				return nil, e
			}
			return a.ScheduleStatus(ctx)
		case "source-renew":
			raw, e := worker.ReadPrivate(*input, ingress.MaxDocument)
			if e != nil {
				return nil, e
			}
			var observed []byte
			if *trustFile != "" {
				observed, e = worker.ReadPrivate(*trustFile, observation.MaxDocument)
				if e != nil {
					return nil, e
				}
			}
			var companion, reserve []byte
			if *companionFile != "" {
				companion, e = worker.ReadPrivate(*companionFile, ingress.MaxDocument)
				if e != nil {
					return nil, e
				}
			}
			if *reserveFile != "" {
				reserve, e = worker.ReadPrivate(*reserveFile, ingress.MaxDocument)
				if e != nil {
					return nil, e
				}
			}
			return a.RenewReceivers(ctx, raw, companion, reserve, observed)
		case "source-next":
			if e = a.Next(ctx); e != nil {
				return nil, e
			}
		case "source-prepare":
			raw, e := worker.ReadPrivate(*input, ingress.MaxDocument)
			if e != nil {
				return nil, e
			}
			if e = a.Prepare(ctx, raw); e != nil {
				return nil, e
			}
		case "source-run":
			if progress != 0 {
				e = a.RunWithCaptureProgress(ctx, progress.sample)
			} else if *input == "" {
				if *directSourceBodies {
					return a.RunWithObjectBodyObservations(ctx, nil)
				}
				e = a.Run(ctx)
			} else {
				raw, err := worker.ReadPrivate(*input, ingress.MaxDocument)
				if err != nil {
					return nil, err
				}
				if *directSourceBodies {
					return a.RunWithObjectBodyObservations(ctx, raw)
				}
				e = a.RunWithRelay(ctx, raw)
			}
			if e != nil {
				return nil, e
			}
		case "source-checkpoint":
			raw, e := a.Checkpoint(ctx)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
		}
		if *captureMeasurements || *ingressReadback {
			return a.StatusWithOptions(ctx, sourceagent.StatusOptions{CaptureMeasurements: *captureMeasurements,
				PrimaryIngressReadback: *ingressReadback})
		}
		return a.Status(ctx)
	case "volume-probe":
		if !filepath.IsAbs(*output) {
			return nil, errUsage
		}
		observation, e := volume.Probe(ctx, *store)
		if e != nil {
			return nil, e
		}
		raw, e := json.Marshal(observation)
		if e != nil {
			return nil, e
		}
		if e = writeNew(*output, raw); e != nil {
			return nil, e
		}
		return map[string]any{"format": volume.Format, "probed": true}, nil
	case "volume-enroll":
		if !filepath.IsAbs(*output) || !storage.ID(*nodeID) || *epoch == 0 {
			return nil, errUsage
		}
		if _, e := os.Lstat(*output); !errors.Is(e, os.ErrNotExist) {
			return nil, errUsage
		}
		raw, e := worker.ReadPrivate(*input, 4096)
		if e != nil {
			return nil, e
		}
		var observation volume.Observation
		if worker.DecodeInput(raw, &observation, 4096) != nil {
			return nil, errUsage
		}
		var binding volume.Binding
		if *volumeAuthority == "" {
			if *volumeWorkerDirectory != "" {
				return nil, errUsage
			}
			binding, e = volume.Enroll(ctx, *store, observation, *nodeID, *epoch)
		} else {
			if *epoch != 1 || *volumeWorkerDirectory == "" {
				return nil, errUsage
			}
			owner, keyErr := readRouteOwner(*trustFile)
			if keyErr != nil {
				return nil, keyErr
			}
			binding, e = volume.EnrollFenced(ctx, *store, *volumeWorkerDirectory, observation, *nodeID, *volumeAuthority, owner)
		}
		if e != nil {
			return nil, e
		}
		raw, e = json.Marshal(binding)
		if e != nil {
			return nil, e
		}
		if e = writeNew(*output, raw); e != nil {
			return nil, e
		}
		return map[string]any{"format": binding.Format, "enrolled": true, "scope": binding.Scope, "epoch": binding.Epoch}, nil
	case "worker-volume-transition-sign":
		return signVolumeTransition(*input, *key, *output)
	case "worker-volume-transition":
		return transitionWorkerVolume(ctx, *bootstrap, *input, *output)
	case "owner-epoch-create":
		return createOwnerEpoch(ctx, *input, *key, *output)
	case "owner-epoch-inspect":
		return inspectOwnerEpoch(*input, *trustFile)
	case "recovery-package-inspect", "recovery-package-extract":
		f, e := recoverybundle.Open(*input)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		if args[0] == "recovery-package-extract" {
			return recoverybundle.Extract(ctx, f, *sha256, *output)
		}
		return recoverybundle.Inspect(ctx, f, *sha256)
	case "archive-external-status", "archive-external-request":
		return externalArchive(ctx, *bootstrap, *trustFile, *key, *input, *sha256, *generationID, *version, *maxRequests)
	case "audit-external":
		return auditExternal(ctx, *bootstrap, *trustFile, *generationID, *output)
	case "worker-external-audit-init", "worker-external-audit":
		raw, err := worker.ReadPrivate(*input, 4096)
		if err != nil {
			return nil, err
		}
		var profile worker.ExternalAuditProfile
		if worker.DecodeInput(raw, &profile, 4096) != nil {
			return nil, errUsage
		}
		b, err := worker.LoadBootstrap(*bootstrap)
		if err != nil {
			return nil, err
		}
		w, close, err := b.Open(false)
		if err != nil {
			return nil, err
		}
		defer close()
		proof, err := w.AuditExternal(ctx, *operation, profile, args[0] == "worker-external-audit-init")
		return proof, externalRecoveryError(err)
	case "worker-external-audit-status", "worker-external-transfer-status", "worker-external-pins":
		b, err := worker.LoadBootstrap(*bootstrap)
		if err != nil {
			return nil, err
		}
		w, close, err := b.Open(false)
		if err != nil {
			return nil, err
		}
		defer close()
		if args[0] == "worker-external-pins" {
			return w.ExternalPins(ctx, *domain, externalPinTarget)
		}
		if args[0] == "worker-external-transfer-status" {
			return w.ExternalTransferStatus(ctx, *operation)
		}
		return w.ScheduledExternalAuditStatus(ctx, *operation)
	case "worker-upload-staging-status", "worker-upload-staging-check", "worker-upload-abandon-preview", "worker-upload-abandon":
		if !storage.ID(*domain) || !storage.ID(*operation) {
			return nil, errUsage
		}
		b, e := worker.LoadBootstrap(*bootstrap)
		if e != nil {
			return nil, e
		}
		w, close, e := b.Open(false)
		if e != nil {
			return nil, e
		}
		defer close()
		if args[0] == "worker-upload-staging-status" {
			return w.UploadStagingStatus(ctx, *domain, *operation, *after)
		}
		if args[0] == "worker-upload-staging-check" {
			if *temporary == "" {
				return nil, errUsage
			}
			status, e := w.UploadStagingStatus(ctx, *domain, *operation, *after)
			if e != nil {
				return nil, e
			}
			reader, e := readExternalReader(*input)
			if e != nil {
				return nil, e
			}
			if status.Target != reader.Target || status.State != "RECORDED" {
				return nil, storage.ErrDenied
			}
			backend, e := reader.open(ctx)
			if e != nil {
				return nil, e
			}
			defer backend.Close()
			return upload.ReadStaging(ctx, status, *temporary, backend)
		}
		if args[0] == "worker-upload-abandon-preview" {
			preview, e := w.PreviewUploadAbandonment(ctx, *domain, *operation)
			if e != nil {
				return nil, e
			}
			raw, e := json.Marshal(preview)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return preview.AbandonmentBinding, nil
		}
		raw, e := worker.ReadPrivate(*input, upload.MaxAbandonment)
		if e != nil {
			return nil, e
		}
		return w.AbandonUpload(ctx, *domain, *operation, raw)
	case "upload-plan-build":
		return buildUploadPlan(ctx, *store, *trustFile, *key, *input, *generationID, *output)
	case "replica-loss-assess", "replica-loss-check-external":
		if !replicaLossFlagsAllowed(flags) {
			return nil, errUsage
		}
		if args[0] == "replica-loss-check-external" {
			return assessDeclaredLoss(ctx, *input, *sha256, *trustFile, *generationID, *output, true)
		}
		return assessReplicaLoss(ctx, *input, *sha256, *trustFile, *generationID, *output)
	case "restore-peer", "list-peer", "release-peer-restore":
		b, req, err := loadPeerRecovery(*bootstrap, *input, *generationID)
		if err != nil {
			return nil, err
		}
		if args[0] == "release-peer-restore" {
			return releasePeerRestore(ctx, b, req)
		}
		if *operation == req.Operation {
			return nil, errUsage
		}
		return audit.run(ctx, b.Directory, *output, func() (any, error) {
			return readPeerSelection(ctx, args[0], b, req, *key, *version, *output, restoreObserver)
		})
	case "restore-replica", "verify-replica", "restore-external", "list-replica", "list-external", "export-replica-kit", "export-external-kit":
		return audit.run(ctx, *store, *output, func() (any, error) {
			if args[0] == "verify-replica" && !filepath.IsAbs(*output) {
				return nil, errUsage
			}
			owner, e := filekit.ReadOwner(*key)
			if e != nil {
				return nil, e
			}
			owner.SigningKey = nil
			raw, e := worker.ReadPrivate(*trustFile, 65536)
			if e != nil {
				return nil, e
			}
			var trust generation.Trust
			if worker.DecodeInput(raw, &trust, 65536) != nil {
				return nil, errUsage
			}
			var selection generation.RecoverySelection
			if *input != "" {
				raw, e = worker.ReadPrivate(*input, 1<<20)
				if e != nil {
					return nil, e
				}
				selection, e = decodeRecoverySelection(raw)
				if e != nil {
					return nil, e
				}
			} else if *version != "" {
				selection.Versions = []string{*version}
			}
			if export != nil || args[0] == "list-replica" || args[0] == "list-external" {
				return writeOwnerSelection(ctx, *store, *bootstrap, *generationID, *output, trust, owner, selection, export)
			}
			if args[0] == "restore-external" {
				if scopeDigest != "" {
					return restoreFromScope(ctx, *bootstrap, scopeDigest, *generationID, *output, trust, owner, selection, restoreObserver)
				}
				return restoreExternal(ctx, *bootstrap, *generationID, *output, trust, owner, selection,
					archivePlanInput{file: *archivePlanFile, digest: *archivePlanDigest}, restoreObserver)
			}
			if args[0] == "verify-replica" {
				if selection.Directory != "" {
					return nil, errUsage
				}
				report, verifyErr := generation.VerifyMaterialized(ctx, *store, *generationID, trust, owner, selection.Versions)
				if report.Format != "" {
					encoded, e := json.Marshal(report)
					if e != nil {
						return nil, e
					}
					if e = writeNew(*output, encoded); e != nil {
						return nil, e
					}
				}
				return report, verifyErr
			}
			return generation.RecoverMaterialized(ctx, *store, *generationID, trust, owner, selection, *output)
		})
	case "source-native-release-ticket":
		return exportNativeRelease(ctx, *bootstrap, *operation, *output)
	case "source-native-btrfs-dispose":
		return disposeBtrfs(ctx, *input, *trustFile, *key)
	case "source-native-btrfs-capacity":
		return nativeBtrfsCapacity(ctx, *input)
	case "source-native-btrfs-export":
		return nativeBtrfsExport(ctx, *input, *key, *output)
	case "source-prepared-export-create":
		b, e := sourceagent.Load(*bootstrap)
		if e != nil {
			return nil, e
		}
		private, e := worker.ReadPrivate(*key, 4096)
		if e != nil {
			return nil, e
		}
		var producer struct {
			PrivateKey ed25519.PrivateKey `json:"privateKey"`
		}
		if worker.DecodeInput(private, &producer, 4096) != nil {
			return nil, errUsage
		}
		raw, e := worker.ReadPrivate(*input, 4096)
		if e != nil {
			return nil, e
		}
		var claim capture.PreparedClaim
		if worker.DecodeInput(raw, &claim, 4096) != nil {
			return nil, errUsage
		}
		manifest, e := sourceagent.CreatePreparedManifest(ctx, b, claim, producer.PrivateKey)
		if e != nil {
			return nil, e
		}
		if e = writeNew(*output, manifest); e != nil {
			return nil, e
		}
		return map[string]any{"format": b.Prepared.Trust.ExportFormat(), "operation": storage.Hash(manifest), "attestation": "producer-signed"}, nil
	case "source-receipt-recovery-sign", "source-settlement-sign", "source-unstarted-sign", "config-sign", "command-authority-sign", "management-enrollment-sign", "source-authority-sign", "observation-grant-sign", "upload-delegation-sign", "maintenance-permit-sign", "retention-protection-sign", "upload-abandon-sign", "source-writer-fence-sign":
		private, e := worker.ReadPrivate(*key, 65536)
		if e != nil {
			return nil, e
		}
		var signer struct {
			PrivateKey ed25519.PrivateKey `json:"privateKey"`
		}
		defer clear(private)
		if worker.DecodeInput(private, &signer, 65536) != nil || len(signer.PrivateKey) != ed25519.PrivateKeySize {
			return nil, errUsage
		}
		defer clear(signer.PrivateKey)
		issue := func(document []byte) error {
			return issueSigned(ctx, args[0], *output, document, signer.PrivateKey, nil)
		}
		limit := control.MaxConfig
		if args[0] == "source-receipt-recovery-sign" {
			limit = ingress.MaxReceiptRecoveryAdmission
		}
		if args[0] == "source-settlement-sign" {
			limit = sourceagent.MaxSettlementAdmission
		}
		if args[0] == "source-unstarted-sign" {
			limit = sourceagent.MaxUnstartedRetirement
		}
		if args[0] == "command-authority-sign" {
			limit = command.MaxAuthority
		}
		if args[0] == "management-enrollment-sign" {
			limit = management.MaxEnrollment
		}
		if args[0] == "source-authority-sign" {
			limit = ingress.MaxDocument
		}
		if args[0] == "maintenance-permit-sign" {
			limit = generation.MaxPermit
		}
		if args[0] == "retention-protection-sign" {
			limit = generation.MaxRetentionProtection
		}
		if args[0] == "upload-abandon-sign" {
			limit = upload.MaxAbandonment
		}
		if args[0] == "source-writer-fence-sign" {
			limit = sourceagent.MaxWriterFence
		}
		raw, e := worker.ReadPrivate(*input, limit)
		if e != nil {
			return nil, e
		}
		if args[0] == "source-writer-fence-sign" {
			var fence sourceagent.WriterFence
			if worker.DecodeInput(raw, &fence, limit) != nil {
				return nil, errUsage
			}
			signed, e := sourceagent.SignWriterFence(fence, signer.PrivateKey, time.Now())
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": sourceagent.WriterFenceFormat, "operation": fence.Operation, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "upload-abandon-sign" {
			var grant upload.AbandonmentGrant
			if worker.DecodeInput(raw, &grant, limit) != nil {
				return nil, errUsage
			}
			signed, e := upload.SignAbandonment(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": grant.Format, "operation": grant.Operation, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "retention-protection-sign" {
			var grant generation.RetentionProtection
			if worker.DecodeInput(raw, &grant, limit) != nil {
				return nil, errUsage
			}
			signed, e := generation.SignRetentionProtection(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": grant.Format, "operation": grant.Operation, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "maintenance-permit-sign" {
			var permit generation.Permit
			if worker.DecodeInput(raw, &permit, limit) != nil || len(permit.Signature) != 0 {
				return nil, errUsage
			}
			signed, e := generation.SignPermit(permit, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": permit.Format, "operation": permit.Operation, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "source-unstarted-sign" {
			var grant sourceagent.UnstartedRetirement
			if worker.DecodeInput(raw, &grant, sourceagent.MaxUnstartedRetirement) != nil {
				return nil, errUsage
			}
			signed, e := sourceagent.SignUnstartedRetirement(grant, signer.PrivateKey, time.Now())
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": sourceagent.UnstartedRetirementFormat, "signed": true}, nil
		}
		if args[0] == "source-receipt-recovery-sign" {
			var item ingress.ReceiptRecoveryAdmission
			if worker.DecodeInput(raw, &item, ingress.MaxReceiptRecoveryAdmission) != nil {
				return nil, errUsage
			}
			signed, e := sourceagent.SignReceiptRecoveryAdmission(item, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			encoded, e := json.Marshal(signed)
			if e != nil {
				return nil, e
			}
			if e = issue(encoded); e != nil {
				return nil, e
			}
			return map[string]any{"format": ingress.ReceiptRecoveryFormat, "signed": true}, nil
		}
		if args[0] == "source-settlement-sign" {
			var item control.SettlementAdmission
			if worker.DecodeInput(raw, &item, sourceagent.MaxSettlementAdmission) != nil {
				return nil, errUsage
			}
			signed, e := sourceagent.SignSettlementAdmission(item, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			encoded, e := json.Marshal(signed)
			if e != nil {
				return nil, e
			}
			if e = issue(encoded); e != nil {
				return nil, e
			}
			return map[string]any{"format": ingress.SettlementFormat, "signed": true}, nil
		}
		if args[0] == "management-enrollment-sign" {
			var grant management.Enrollment
			if worker.DecodeInput(raw, &grant, management.MaxEnrollment) != nil {
				return nil, errUsage
			}
			signed, e := management.SignEnrollment(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": management.EnrollmentFormat, "node": grant.Node, "revision": grant.Revision, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "command-authority-sign" {
			var grant command.Authority
			if worker.DecodeInput(raw, &grant, command.MaxAuthority) != nil {
				return nil, errUsage
			}
			signed, e := command.SignAuthority(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": command.AuthorityFormat, "node": grant.Node, "digest": storage.Hash(signed)}, nil
		}
		if args[0] == "observation-grant-sign" {
			var grant observation.Grant
			if worker.DecodeInput(raw, &grant, observation.MaxDocument) != nil {
				return nil, errUsage
			}
			signed, e := observation.SignGrant(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": observation.GrantFormat, "signed": true}, nil
		}
		if args[0] == "upload-delegation-sign" {
			var grant upload.Delegation
			if worker.DecodeInput(raw, &grant, upload.MaxDelegation) != nil {
				return nil, errUsage
			}
			signed, e := upload.SignDelegation(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": upload.DelegationFormat, "signed": true}, nil
		}
		if args[0] == "source-authority-sign" {
			var grant ingress.Authority
			if worker.DecodeInput(raw, &grant, ingress.MaxDocument) != nil {
				return nil, errUsage
			}
			signed, e := ingress.SignAuthority(grant, signer.PrivateKey)
			if e != nil {
				return nil, e
			}
			if e = issue(signed); e != nil {
				return nil, e
			}
			return map[string]any{"format": ingress.AuthorityFormat, "signed": true}, nil
		}
		var config control.Config
		if worker.DecodeInput(raw, &config, control.MaxConfig) != nil {
			return nil, errUsage
		}
		signed, e := control.Sign(config, signer.PrivateKey)
		if e != nil {
			return nil, e
		}
		e = issue(signed)
		return map[string]any{"node": config.Node, "revision": config.Revision, "digest": storage.Hash(signed)}, e
	case "restore-kit", "verify-kit":
		return audit.run(ctx, *store, *output, func() (any, error) {
			owner, e := filekit.ReadOwner(*key)
			if e != nil {
				return nil, e
			}
			owner.SigningKey = nil
			s, e := filekit.OpenStore(*store, owner, false)
			if e != nil {
				return nil, e
			}
			defer s.Close()
			var d filekit.Descriptor
			if args[0] == "verify-kit" {
				d, e = s.VerifyKit(ctx, *version)
			} else {
				d, e = s.Restore(ctx, *version, *output)
			}
			if e != nil {
				return nil, e
			}
			return map[string]any{"version": *version, "file": d.File, "bytes": d.Size, "aliases": len(d.Names), "fileKitFormat": d.Format, "kind": d.Kind}, nil
		})
	case "worker-telemetry-init", "worker-telemetry-renew", "worker-telemetry-status", "worker-telemetry-once", "worker-telemetry-loop", "worker-telemetry-discard":
		return runTelemetry(ctx, args[0], *bootstrap, *input, *operation)
	case "worker-report-init", "worker-report-set", "worker-report-renew", "worker-report-status", "worker-report-loop":
		return runReporting(ctx, args[0], *bootstrap, *input)
	case "worker-command-once", "worker-command-loop":
		return runCommands(ctx, args[0], *bootstrap, *input)
	case "worker-init", "worker-run", "worker-status", "worker-peer-object-transfer-status", "worker-replica-damage-status", "worker-replica-conflict-status", "worker-replica-media-status", "worker-replica-publication-status", "worker-discovery-status", "worker-observation-status", "worker-retry", "config-apply", "worker-ingress-receipt-recover", "worker-ingress-renew", "worker-ingress-journal-enable", "worker-ingress-journal-recover", "replica-migrate", "replica-rollback", "replica-retention-export", "replica-retention-restore", "replica-retention-protect", "replica-index-mirror-enable", "replica-index-recover", "replica-metadata-export", "replica-metadata-restore", "replica-maintenance-plan-export", "replica-maintenance-plan-restore", "replica-maintenance-preview", "worker-controls-migrate", "worker-controls-rollback", "worker-command-apply":
		b, e := worker.LoadBootstrap(*bootstrap)
		if e != nil {
			return nil, e
		}
		w, close, e := b.Open(args[0] == "worker-init")
		if e != nil {
			return nil, e
		}
		defer close()
		switch args[0] {
		case "worker-init":
			return map[string]any{"node": b.Node, "initialized": true}, nil
		case "worker-status":
			status, err := w.LocalStatus(ctx)
			if b.ObserveIngressObjectBodies || len(status.PeerCapacity) > 0 {
				return status, err
			}
			return status.Status, err
		case "worker-peer-object-transfer-status":
			if *peerDirection == "pull" {
				return w.PeerPullObjectTransferStatus(ctx, *domain, *peerID)
			}
			return w.PeerObjectTransferStatus(ctx, *domain, *peerID)
		case "worker-replica-damage-status":
			return w.ReplicaDamageStatus(ctx, *domain, *generationID)
		case "worker-replica-media-status":
			return w.ReplicaMediaStatus(ctx, *domain)
		case "worker-replica-publication-status":
			return w.ReplicaPublicationStatus(ctx, *domain, publicationRevision)
		case "worker-replica-conflict-status":
			return w.ReplicaConflictStatus(ctx, *domain)
		case "worker-controls-migrate", "worker-controls-rollback":
			e = w.MigrateControls(ctx, args[0] == "worker-controls-rollback")
			return map[string]any{"node": b.Node, "action": args[0], "completed": e == nil}, e
		case "worker-command-apply":
			raw, e := worker.ReadPrivate(*input, command.MaxEnvelope)
			if e != nil {
				return nil, e
			}
			ack, e := w.ExecuteCommand(ctx, raw)
			if e != nil {
				return nil, e
			}
			if len(ack) == 0 {
				return map[string]any{"state": "QUEUED", "completed": false}, nil
			}
			return json.RawMessage(ack), nil
		case "worker-discovery-status":
			return w.DiscoveryStatus(ctx)
		case "worker-observation-status":
			return w.ObservationStatus(ctx)
		case "worker-retry":
			e = w.Retry(ctx, *operation)
			return map[string]any{"operation": *operation, "retryRequested": e == nil}, e
		case "config-apply":
			raw, e := worker.ReadPrivate(*input, control.MaxConfig)
			if e != nil {
				return nil, e
			}
			e = w.Accept(ctx, raw)
			return map[string]any{"node": b.Node, "configurationAccepted": e == nil}, e
		case "worker-run":
			if pullFile != "" && enableWorkerReports(ctx, w, pullFile) != nil {
				reportPullWarning()
			}
			return map[string]any{"node": b.Node, "stopped": true}, serveWorker(ctx, b, w)
		case "worker-ingress-receipt-recover":
			raw, e := worker.ReadPrivate(*input, ingress.MaxReceiptRecoveryAdmission)
			if e != nil {
				return nil, e
			}
			var item ingress.ReceiptRecoveryAdmission
			if worker.DecodeInput(raw, &item, ingress.MaxReceiptRecoveryAdmission) != nil {
				return nil, errUsage
			}
			return w.RecoverIngressReceipt(ctx, *domain, item)
		case "worker-ingress-renew":
			previous, e := worker.ReadPrivate(*trustFile, ingress.MaxDocument)
			if e != nil {
				return nil, e
			}
			fresh, e := worker.ReadPrivate(*input, ingress.MaxDocument)
			if e != nil {
				return nil, e
			}
			return w.RenewIngress(ctx, *domain, previous, fresh)
		case "worker-ingress-journal-enable", "worker-ingress-journal-recover":
			authority, e := worker.ReadPrivate(*input, ingress.MaxDocument)
			if e != nil {
				return nil, e
			}
			changed, e := w.IngressJournalCopy(ctx, *domain, authority, args[0] == "worker-ingress-journal-recover")
			return map[string]any{"format": ingress.RegistryJournalFormat, "domain": *domain, "action": args[0], "reconstructed": changed, "completed": e == nil}, e
		case "replica-migrate", "replica-rollback":
			e = w.MigrateDomain(ctx, *domain, args[0] == "replica-rollback")
			return map[string]any{"domain": *domain, "action": args[0], "completed": e == nil}, e
		case "replica-retention-export":
			raw, e := w.RetentionCheckpoint(ctx, *domain)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return map[string]string{"format": generation.RetentionFormat, "node": b.Node, "domain": *domain, "sha256": generation.Hash(raw)}, nil
		case "replica-retention-protect":
			raw, e := worker.ReadPrivate(*input, generation.MaxRetentionProtection)
			if e != nil {
				return nil, e
			}
			return w.ApplyRetentionProtection(ctx, *domain, raw)
		case "replica-retention-restore":
			raw, e := worker.ReadPrivate(*input, generation.MaxState)
			if e != nil {
				return nil, e
			}
			if e = w.RestoreRetentionCheckpoint(ctx, *domain, raw, *sha256); e != nil {
				return nil, e
			}
			return map[string]string{"format": generation.RetentionFormat, "node": b.Node, "domain": *domain, "sha256": *sha256}, nil
		case "replica-index-mirror-enable":
			e = w.EnableReplicaIndexCopy(ctx, *domain)
			return map[string]any{"format": generation.IndexCopyFormat, "node": b.Node, "domain": *domain, "enabled": e == nil}, e
		case "replica-index-recover":
			changed, e := w.RecoverReplicaIndexCopy(ctx, *domain)
			return map[string]any{"format": generation.IndexCopyFormat, "node": b.Node, "domain": *domain, "reconstructed": changed}, e
		case "replica-maintenance-plan-export", "replica-metadata-export":
			var raw []byte
			format := generation.MetadataCheckpointFormat
			if args[0] == "replica-maintenance-plan-export" {
				raw, e = w.MaintenancePlanCheckpoint(ctx, *domain, *operation)
				format = generation.MaintenancePlanFormat
			} else {
				raw, e = w.ReplicaMetadataCheckpoint(ctx, *domain)
			}
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, raw); e != nil {
				return nil, e
			}
			return map[string]string{"format": format, "node": b.Node, "domain": *domain, "operation": *operation, "sha256": generation.Hash(raw)}, nil
		case "replica-metadata-restore":
			raw, e := worker.ReadPrivate(*input, generation.MaxState)
			if e != nil {
				return nil, e
			}
			restored, e := w.RestoreReplicaMetadataCheckpoint(ctx, *domain, raw, *sha256)
			return map[string]any{"format": generation.MetadataCheckpointFormat, "node": b.Node, "domain": *domain, "sha256": *sha256, "restored": restored, "completed": e == nil}, e
		case "replica-maintenance-plan-restore":
			raw, e := worker.ReadPrivate(*input, generation.MaxState)
			if e != nil {
				return nil, e
			}
			restored, e := w.RestoreMaintenancePlanCheckpoint(ctx, *domain, *operation, raw, *sha256)
			return map[string]any{"format": generation.MaintenancePlanFormat, "node": b.Node, "domain": *domain, "operation": *operation, "sha256": *sha256, "restored": restored, "completed": e == nil}, e
		case "replica-maintenance-preview":
			const maxSelection = 4096
			raw, e := worker.ReadPrivate(*input, maxSelection)
			if e != nil {
				return nil, e
			}
			var selection generation.RetentionSelection
			if worker.DecodeInput(raw, &selection, maxSelection) != nil || !filepath.IsAbs(*output) {
				return nil, errUsage
			}
			permit, e := w.PreviewRetention(ctx, *domain, selection)
			if e != nil || permit == nil {
				return map[string]any{"candidates": 0, "draftWritten": false}, e
			}
			draft, e := json.Marshal(permit)
			if e != nil {
				return nil, e
			}
			if e = writeNew(*output, draft); e != nil {
				return nil, e
			}
			return map[string]any{"candidates": len(permit.Retire), "revision": permit.Revision, "draftWritten": true}, nil
		}
	}
	return nil, errUsage
}
func serveWorker(ctx context.Context, b worker.Bootstrap, w *worker.Worker) error {
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	var server *http.Server
	var result chan error
	if b.Listen != "" {
		var e error
		server, e = w.HTTPServer()
		if e != nil {
			return e
		}
		listener, e := net.Listen("tcp", b.Listen)
		if e != nil {
			return e
		}
		result = make(chan error, 1)
		go func() {
			e := server.ServeTLS(listener, "", "")
			if e != nil && !errors.Is(e, http.ErrServerClosed) {
				cancel()
			}
			result <- e
		}()
	}
	e := w.Run(bounded)
	if server != nil {
		shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
		se := server.Shutdown(shutdown)
		done()
		if se != nil {
			_ = server.Close()
		}
		e = errors.Join(e, se)
		if se = <-result; se != nil && !errors.Is(se, http.ErrServerClosed) {
			e = errors.Join(e, se)
		}
	}
	return e
}
func failure(e error) (string, int) {
	switch {
	case errors.Is(e, capture.ErrRequiredMetadata):
		return "REQUIRED_FILE_METADATA", 4
	case errors.Is(e, errAuditUnconfirmed):
		return "AUDIT_UNCONFIRMED", 7
	case errors.Is(e, errPeerReleasePending):
		return "PEER_RELEASE_PENDING", 7
	case errors.Is(e, context.Canceled):
		return "CANCELED", 130
	case errors.Is(e, volume.ErrUnavailable):
		return "VOLUME_UNAVAILABLE", 5
	case errors.Is(e, errUsage):
		return "INVALID_ARGUMENT", 2
	case errors.Is(e, generation.ErrUpgradeRequired):
		return "UPGRADE_REQUIRED", 5
	case errors.Is(e, generation.ErrMigrationRequired):
		return "MIGRATION_REQUIRED", 5
	case errors.Is(e, generation.ErrIndexRecovery):
		return "REPLICA_INDEX_RECOVERY_REQUIRED", 5
	case errors.Is(e, ingress.ErrRegistryRecovery):
		return "INGRESS_REGISTRY_RECOVERY_REQUIRED", 5
	case errors.Is(e, sourceagent.ErrAuthorityChanged):
		return "AUTHORITY_CHANGED", 5
	case errors.Is(e, sourceagent.ErrWriterFenced):
		return "WRITER_FENCED", 5
	case errors.Is(e, sourceagent.ErrPreparedUnchanged):
		return "EXPORT_NOT_ADVANCED", 5
	case errors.Is(e, sourceagent.ErrUnsupported), errors.Is(e, isolation.ErrRequired), errors.Is(e, capture.ErrQuotaUnavailable):
		return "CAPABILITY_UNAVAILABLE", 5
	case errors.Is(e, capture.ErrCopies), errors.Is(e, observation.ErrPending):
		return "COPY_THRESHOLD_PENDING", 5
	case errors.Is(e, management.ErrRegistryJournal):
		return "REGISTRY_REPAIR_REQUIRED", 5
	case errors.Is(e, telemetry.ErrBlocked):
		return "TELEMETRY_BLOCKED", 5
	case errors.Is(e, recoverybundle.ErrDenied), errors.Is(e, worker.ErrDenied), errors.Is(e, management.ErrDenied), errors.Is(e, control.ErrDenied), errors.Is(e, storage.ErrDenied), errors.Is(e, ingress.ErrDenied), errors.Is(e, observation.ErrDenied), errors.Is(e, upload.ErrDenied):
		return "DENIED", 3
	case errors.Is(e, errReplicaLossConfirmed):
		return "UNRECOVERABLE_IN_DECLARED_SCOPE", 4
	case errors.Is(e, recoverybundle.ErrInvalid), errors.Is(e, telemetry.ErrInvalid), errors.Is(e, generation.ErrIncomplete), errors.Is(e, management.ErrInvalid), errors.Is(e, filekit.ErrInvalid), errors.Is(e, storage.ErrIntegrity), errors.Is(e, capture.ErrInvalid), errors.Is(e, sourceagent.ErrInvalid):
		return "INCOMPLETE_OR_CORRUPT", 4
	case errors.Is(e, recoverybundle.ErrConflict), errors.Is(e, telemetry.ErrConflict), errors.Is(e, control.ErrRollback), errors.Is(e, management.ErrConflict), errors.Is(e, generation.ErrConflict), errors.Is(e, storage.ErrConflict), errors.Is(e, ingress.ErrConflict), errors.Is(e, os.ErrExist):
		return "CONFLICT", 5
	case errors.Is(e, recoverybundle.ErrCapacity), errors.Is(e, telemetry.ErrCapacity), errors.Is(e, worker.ErrCapacity), errors.Is(e, management.ErrCapacity), errors.Is(e, storage.ErrCapacity), errors.Is(e, statefile.ErrCapacity):
		return "CAPACITY_BLOCKED", 6
	default:
		return "UNAVAILABLE", 7
	}
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	value, e := run(ctx, os.Args[1:])
	if e != nil {
		code, status := failure(e)
		_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"format": "outpost-cli-1", "error": map[string]any{"code": code, "exitCode": status}})
		os.Exit(status)
	}
	if json.NewEncoder(os.Stdout).Encode(map[string]any{"format": "outpost-cli-1", "revision": revision, "result": value}) != nil {
		fmt.Fprintln(os.Stderr, `{"format":"outpost-cli-1","error":{"code":"OUTPUT_FAILED","exitCode":7}}`)
		os.Exit(7)
	}
}
