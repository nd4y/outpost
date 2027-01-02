import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { validateG1Evidence } from "./g1-evidence.mjs";

const root = path.resolve(import.meta.dirname, "..");
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");
const catalog = JSON.parse(read("docs/requirements.json"));
const languages = ["en", "ru"];
const ids = (text, pattern) => [...text.matchAll(pattern)].map((match) => match[1]).sort();
const requireIds = catalog.requirements.map((item) => item.id).sort();
const testIds = catalog.acceptance.map((item) => item.id).sort();
assert.equal(new Set(requireIds).size, requireIds.length, "Duplicate catalog requirement");
assert.equal(new Set(testIds).size, testIds.length, "Duplicate catalog acceptance");
for (const lang of languages) {
  const spec = read(`docs/${lang}/specification.md`);
  assert.deepEqual(ids(spec, /^\*\*(REQ-\d{2})\./gm), requireIds, `${lang}: requirements differ`);
  assert.deepEqual(ids(spec, /^\|\s*(AT-\d{2})\s*\|/gm), testIds, `${lang}: acceptance differs`);
  assert.equal([...spec.matchAll(/^# \d+ /gm)].length, 26, `${lang}: incomplete sections`);
  assert(spec.includes(catalog.specVersion), `${lang}: version missing`);
}
for (const requirement of catalog.requirements) {
  assert.equal(requirement.level, "MUST");
  assert(requirement.scope && requirement.stage && requirement.milestones.length);
  assert(requirement.acceptance.length || requirement.documentChecks?.length);
  for (const id of requirement.acceptance) assert(testIds.includes(id), `Unknown test ${id}`);
}
for (const id of testIds)
  assert(
    catalog.requirements.some((item) => item.acceptance.includes(id)),
    `Unmapped ${id}`,
  );
// The completion map must retain the entire contract, including unfinished work.
// Existing source symbols establish traceability, never runtime acceptance.
const product = JSON.parse(read("docs/product-status.json"));
assert.equal(product.schemaVersion, 1);
assert.equal(product.specVersion, catalog.specVersion);
assert.deepEqual(product.requirements.map((r) => r.id).sort(), requireIds);
assert.deepEqual(product.acceptance.map((a) => a.id).sort(), testIds);
// These checks exercise the executable, restart boundary or operator workflow.
// A lower-level library symbol alone cannot cover the same scenario.
const consoleWorkflow = read(".github/workflows/distribution.yml");
// The per-architecture budget includes the real expiry waits and packaging.
assert.match(consoleWorkflow, /^    timeout-minutes: 35$/m);
assert.match(read(".github/workflows/prototype.yml"), /^    timeout-minutes: 35$/m);
const externalStep = consoleWorkflow
  .split("- name: Audit, restore and plan external repair")[1]
  .split("- name:")[0];
const scheduledCases = [
  "TestWorkerScheduledExternalAuditDetectsLossAndResumesAfterRestart",
  "TestWorkerScheduledExternalAuditChecksOptedInHistory",
  "TestWorkerScheduledExternalRepairReplaysDurableMissingPart",
];
assert.deepEqual(
  Array.from(
    read("internal/worker/external_schedule_linux_test.go").matchAll(
      /^func (TestWorkerScheduledExternal(?:Audit|Repair)\w+)\(/gm,
    ),
    (item) => item[1],
  ).sort(),
  [...scheduledCases].sort(),
);
assert(externalStep.includes("for audit in " + scheduledCases.slice(0, 2).join(" ")));
assert(externalStep.includes("repair=" + scheduledCases[2]));
assert(externalStep.includes("for target in s3 webdav"));
assert(externalStep.includes("set -o pipefail"));
for (const selector of ["^$audit$", "^$repair$/^$target$"]) {
  assert(
    externalStep.includes(
      'go test -count=1 -timeout=110s -run "' + selector + '" -v ./internal/worker',
    ),
  );
}
for (const pass of ["$audit", "$repair", "$repair/$target"]) {
  assert(
    externalStep
      .split("\n")
      .some((line) => line.includes("grep -q") && line.includes("--- PASS: " + pass + " ")),
  );
}
assert(
  consoleWorkflow.includes(
    "-run '^TestSourceConsoleExtendedWindowProcessRestoresBothGenerations$'",
  ),
);
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourceConsoleExtendedWindowProcessRestoresBothGenerations '",
  ),
);
assert(consoleWorkflow.includes("-run '^TestSourceConsoleExpiredRestartIsLocalOnly$'"));
assert(
  consoleWorkflow.includes("grep -q '^--- PASS: TestSourceConsoleExpiredRestartIsLocalOnly '"),
);
assert(consoleWorkflow.includes("-run '^TestSourceConsoleManualRenewalRestoresBothGenerations$'"));
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourceConsoleManualRenewalRestoresBothGenerations '",
  ),
);
assert(consoleWorkflow.includes("export OUTPOST_SCHEDULE_OUTAGE_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourceConsoleExpiredProposalAfterOutage$'"));
assert(consoleWorkflow.includes("export OUTPOST_SCHEDULE_RENEWAL_FLOW=1"));
assert(
  consoleWorkflow.includes("-run '^TestSourceConsoleScheduleRenewalRestoresBothGenerations$'"),
);
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourceConsoleScheduleRenewalRestoresBothGenerations '",
  ),
);

assert(consoleWorkflow.includes("export OUTPOST_PREPARED_CONSOLE_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourcePreparedConsoleRestoresBothGenerations$'"));
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourcePreparedConsoleRestoresBothGenerations '",
  ),
);
assert(
  consoleWorkflow.includes(
    "grep -q 'SOURCE_PREPARED_CONSOLE_PASS unchanged=true restart=true captures=2 restores=2'",
  ),
);
assert(consoleWorkflow.includes("export OUTPOST_STANDBY_CONSOLE_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourceConsoleStandbyRestoresThreeGenerations$'"));
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourceConsoleStandbyRestoresThreeGenerations '",
  ),
);
assert(
  consoleWorkflow.includes(
    "grep -q 'SOURCE_STANDBY_CONSOLE_PASS copies=1 rejected=true receivers=primary,standby,primary restores=3'",
  ),
);
assert(consoleWorkflow.includes("export OUTPOST_PREPARED_SCHEDULE_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourcePreparedScheduleRestoresAfterStall$'"));
assert(
  consoleWorkflow.includes("grep -q '^--- PASS: TestSourcePreparedScheduleRestoresAfterStall '"),
);
assert(
  consoleWorkflow.includes(
    "grep -q 'SOURCE_PREPARED_SCHEDULE_PASS stalled=true restart=true captures=2 restores=2'",
  ),
);
assert(consoleWorkflow.includes("export OUTPOST_DISPATCH_ADOPT_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourceTransferPausedScheduleToManagement$'"));
assert(
  consoleWorkflow.includes("grep -q '^--- PASS: TestSourceTransferPausedScheduleToManagement '"),
);
assert(
  consoleWorkflow.includes(
    "grep -q 'SOURCE_SCHEDULE_ADOPT_PASS priorCapture=true oldOrderFenced=true newerOrderAcknowledged=true restores=1'",
  ),
);
assert(consoleWorkflow.includes("export OUTPOST_SCHEDULE_CONSOLE_FLOW=1"));
assert(consoleWorkflow.includes('export OUTPOST_PEER_CONSOLE_BINARY="$OUTPOST_FLOW_CURRENT_CLI"'));
assert(consoleWorkflow.includes('export OUTPOST_PEER_CONSOLE_SCRIPTS="$GITHUB_WORKSPACE/scripts"'));
assert(consoleWorkflow.includes("-run '^TestCLIExternalRecoveryConsoleRestoresBothGenerations$'"));
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestCLIExternalRecoveryConsoleRestoresBothGenerations '",
  ),
);
assert(
  consoleWorkflow.includes('export OUTPOST_EXTERNAL_CONSOLE_SCRIPTS="$GITHUB_WORKSPACE/scripts"'),
);
assert(consoleWorkflow.includes('grep -q "EXTERNAL_RECOVERY_CONSOLE_PASS $target$"'));
assert(consoleWorkflow.includes("-run '^TestCLIPeerRecoveryConsoleProcess$'"));
assert(consoleWorkflow.includes("grep -q '^--- PASS: TestCLIPeerRecoveryConsoleProcess '"));
assert(
  consoleWorkflow.includes("-run '^TestSourceConsoleScheduleProcessRestoresBothGenerations$'"),
);
assert(read("scripts/source_schedule_flow.py").includes("console.Server.service_actions(server)"));
assert(consoleWorkflow.includes("export OUTPOST_DISPATCH_NOW_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourceOwnerStartOnAdmissionConsoleProcess$'"));
assert(
  consoleWorkflow.includes("grep -q '^--- PASS: TestSourceOwnerStartOnAdmissionConsoleProcess '"),
);
assert(consoleWorkflow.includes("SOURCE_DISPATCH_NOW_PASS intervalSeconds=900 elapsedMS="));
assert(consoleWorkflow.includes("-run '^TestSourcePausedAssignmentReplaysUnacceptedReceipt$'"));
assert(
  consoleWorkflow.includes(
    "grep -q '^--- PASS: TestSourcePausedAssignmentReplaysUnacceptedReceipt '",
  ),
);
assert(consoleWorkflow.includes("SOURCE_PAUSED_ACK_PASS assignments=1 droppedACKs="));
assert(consoleWorkflow.includes("export OUTPOST_DISPATCH_CONSOLE_FLOW=1"));
assert(consoleWorkflow.includes("-run '^TestSourceAssignmentDispatchConsoleProcess$'"));
assert(consoleWorkflow.includes("-run '^TestSourceAssignmentRefusalConsoleProcess$'"));
assert(
  consoleWorkflow.includes("-run '^TestSourceConsoleExtendedEnrollmentRestoresBothGenerations$'"),
);
assert(read("scripts/source_enrollment_limits_flow.py").includes("console.main()"));
assert(
  read("internal/sourceagent/dispatch_process_linux_test.go").includes(
    "SOURCE_ASSIGNMENT_REFUSAL_CONSOLE_PASS",
  ),
);
assert(read("scripts/source_dispatch_flow.py").includes("send_refusal = app.control.refuse"));
assert(read("scripts/source_dispatch_flow.py").includes("console.application(opts)"));

const requiredFlows = [
  [
    ["REQ-06", "REQ-43", "REQ-48"],
    "cmd/outpost-kit/diagnostics_linux_test.go",
    "TestKitCommandReportsOnlyBoundedDiagnostics",
  ],
  [
    ["REQ-36", "REQ-43"],
    "cmd/outpost-kit/diagnostics_linux_test.go",
    "TestKitCommandRejectsAmbiguousOptionsBeforeEffects",
  ],
  [
    ["REQ-07", "REQ-08", "REQ-09", "REQ-10", "REQ-11", "REQ-46"],
    "cmd/outpost/detached_reader_linux_test.go",
    "TestStandaloneDetachedKitRejectsDamageWithoutOutput",
  ],
  [
    ["REQ-06", "REQ-43", "REQ-48"],
    "cmd/outpost/detached_reader_linux_test.go",
    "TestStandaloneKitRedactsDiagnosticStreams",
  ],
  [
    ["REQ-06", "REQ-14", "REQ-15", "REQ-28", "REQ-36", "REQ-38"],
    "internal/worker/shared_storage_isolation_linux_test.go",
    "TestSharedEndpointSeparatesFullGenerations",
  ],
  [
    ["REQ-38", "REQ-44", "REQ-17"],
    "internal/management/tenant_quota_linux_test.go",
    "TestTenantWorkerBudgetsRemainIndependent",
  ],
  [
    ["REQ-34", "REQ-35", "REQ-48"],
    "internal/generation/external_loss_linux_test.go",
    "TestExternalLossEvidenceRequiresStableCheckpoint",
  ],
  [
    ["REQ-34", "REQ-35", "REQ-48"],
    "cmd/outpost/external_loss_linux_test.go",
    "TestCLIReplicaSurvivorsAcrossExternalTargets",
  ],
  [
    ["REQ-35", "REQ-36", "REQ-48"],
    "cmd/outpost/survivor_recovery_linux_test.go",
    "TestCLIRecoveryFromComplementaryReaders",
  ],
  [
    ["REQ-35", "REQ-36", "REQ-48"],
    "internal/generation/union_recovery_linux_test.go",
    "TestRecoveryFromDeclaredViews",
  ],
  [
    ["REQ-16", "REQ-18", "REQ-19", "REQ-26", "REQ-35"],
    "internal/worker/late_discovery_linux_test.go",
    "TestLateDiscoveryCannotEnqueueAfterWithdrawalOrPause",
  ],
  [
    ["REQ-26", "REQ-35", "REQ-44"],
    "internal/worker/repair_queue_linux_test.go",
    "TestRepairQueueProbeRejectsSupersededSignedView",
  ],
  [
    ["REQ-37", "REQ-48", "REQ-49"],
    "scripts/browser/check.mjs",
    "browser pause reserve preserves unresolved history and replays a lost receipt",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-37"],
    "internal/sourceagent/dispatch_now_process_linux_test.go",
    "TestSourcePausedAssignmentReplaysUnacceptedReceipt",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_interrupted_local_stop_keeps_installation_and_rejects_wrong_revision",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_held_installation_for_a_paused_order_retries_without_an_extra_revision",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_held_installation_rejects_changed_pin_and_ends_at_expiry",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_held_installation_never_acks_a_different_order_or_clears_the_floor",
  ],
  [
    ["REQ-34", "REQ-36", "REQ-53"],
    "internal/generation/recovery_read_cost_linux_test.go",
    "TestRecoveryReadsExistingPayloadOnceBeforePublication",
  ],
  [
    ["REQ-34", "REQ-36", "REQ-53", "REQ-28"],
    "internal/upload/recovery_readback_linux_test.go",
    "TestExternalRecoverReusesVerifiedPayloadAcrossGenerations",
  ],
  [
    ["REQ-05", "REQ-19", "REQ-44"],
    "internal/worker/registry_readiness_linux_test.go",
    "TestReceiverReadinessUsesRegistryStateReservation",
  ],
  [
    ["REQ-42", "REQ-48"],
    "internal/worker/body_observation_pressure_linux_test.go",
    "TestObjectBodyWriterToleratesSlowAdmissionAndStopsWithView",
  ],
  [
    ["REQ-16", "REQ-18", "REQ-19"],
    "internal/peer/request_admission_linux_test.go",
    "TestPeerBeforeRequestRechecksRetryBeforeCountingOrSending",
  ],
  [
    ["REQ-16", "REQ-18"],
    "internal/worker/outgoing_policy_linux_test.go",
    "TestOutgoingPeerRequestsRecheckDurablePolicyBeforeRetry",
  ],
  [
    ["REQ-16", "REQ-18", "REQ-34"],
    "internal/worker/recovery_request_policy_linux_test.go",
    "TestPeerRecoveryRequestRechecksPolicyAfterLeaseStarts",
  ],
  [
    ["REQ-16", "REQ-43"],
    "internal/worker/observation_request_policy_linux_test.go",
    "TestOutboundObservationRechecksPolicyBeforeReusingProof",
  ],
  [
    ["REQ-16", "REQ-18"],
    "internal/worker/observations_linux_test.go",
    "TestObservationRelayOnBusyVolume",
  ],
  [
    ["REQ-16", "REQ-18"],
    "internal/worker/observations_linux_test.go",
    "TestObservationRevocationOnBusyVolume",
  ],
  [
    ["REQ-16", "REQ-18", "REQ-21"],
    "internal/worker/accepted_view_peer_linux_test.go",
    "TestPeerAdmissionUsesDurablePolicyBeforeViewRefresh",
  ],
  [
    ["REQ-16", "REQ-18"],
    "internal/worker/accepted_view_ingress_linux_test.go",
    "TestIngressAdmissionRejectsStaleActiveView",
  ],
  [
    ["REQ-34", "REQ-36", "REQ-46"],
    "internal/recovery/preset_append_restore_linux_test.go",
    "TestAppendPresetsRestoresNewDomainAndRetainsHistoricalReceipt",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_crash_linux_test.go",
    "TestPresetAppendCrashRecovery",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_linux_test.go",
    "TestAppendPresetsRefusesPendingAndUnfinishedRestore",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_linux_test.go",
    "TestAppendPresetsRejectsChangedRootsLimitsAndMappings",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_linux_test.go",
    "TestAppendPresetsRejectsCorruptHistoryAndCancellation",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_linux_test.go",
    "TestAppendPresetsRetainsExactOperationDigests",
  ],
  [
    ["REQ-34", "REQ-36"],
    "cmd/outpost/recovery_append_linux_test.go",
    "TestCLIRecoveryAppendPresetsAndReplay",
  ],
  [
    ["REQ-34", "REQ-36"],
    "cmd/outpost/recovery_append_linux_test.go",
    "TestCLIRecoveryAppendPresetsRejectsAmbiguousInput",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_overlap_linux_test.go",
    "TestPresetAppendOverlapReturnsOriginalReceiptAndRejectsRival",
  ],
  [
    ["REQ-34", "REQ-46"],
    "internal/recovery/preset_append_overlap_linux_test.go",
    "TestPresetAppendDistinguishesStatefileTemporaryFromUnknownEntries",
  ],
  [
    ["REQ-37", "REQ-43"],
    "internal/management/command_delivery_linux_test.go",
    "TestManagementCommandStageHTTPSUsesDurableReceiptAndScope",
  ],
  [
    ["REQ-37", "REQ-43"],
    "internal/worker/command_poll_linux_test.go",
    "TestWorkerCommandRealManagementLostAckAndPersistedPollDeadline",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "operation journal shows command delivery stages in both languages",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_management_socket.py",
    "test_command_stage_forwards_only_exact_operation_receipt",
  ],
  [
    ["REQ-40", "REQ-49"],
    "scripts/test_management_socket.py",
    "test_command_stage_drops_invalid_and_unrelated_metadata",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-45"],
    "internal/management/source_schedule_now_http_linux_test.go",
    "TestSourceScheduleHTTPStartNowSurvivesRestart",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/source_schedule_now_http_linux_test.go",
    "TestSourceScheduleHTTPRejectsInvalidStartNow",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceagent/assignment_now_linux_test.go",
    "TestImmediateAssignmentAppliesOnceAndRetainsIntervalAcrossReopen",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37", "REQ-48"],
    "internal/sourceagent/dispatch_now_process_linux_test.go",
    "TestSourceOwnerStartOnAdmissionConsoleProcess",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_schedule_agent.py",
    "test_start_on_admission_requires_explicit_v2_and_matching_config",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_start_on_admission_replays_receipt_and_keeps_marker_on_hold",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_start_on_admission_config_marker_is_true_and_managed_only",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_older_consent_blocks_start_on_admission_and_preserves_minimum_refusal",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_release_opt_in_only_allows_a_higher_start_on_admission_revision",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_start_on_admission_transaction_recovers_only_with_local_consent",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_delegate_immediate_permission_is_explicit_and_never_preselected",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_only_delegation_and_hold_release_forward_explicit_immediate_permission",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceagent/assignment_now_linux_test.go",
    "TestImmediateAssignmentKeepsFailureRetryAcrossHold",
  ],
  [
    ["REQ-05", "REQ-19", "REQ-43"],
    "internal/ingress/publication_audit_linux_test.go",
    "TestIngressPublicationBindsAuthenticatedSource",
  ],
  [
    ["REQ-05", "REQ-19", "REQ-43"],
    "internal/ingress/publication_audit_linux_test.go",
    "TestIngressPublicationBindsLocalResume",
  ],
  [
    ["REQ-22", "REQ-23", "REQ-25", "REQ-43"],
    "internal/ingress/publication_crash_linux_test.go",
    "TestIngressPublicationRecoversJournalAfterSIGKILL",
  ],
  [
    ["REQ-22", "REQ-43", "REQ-44"],
    "internal/ingress/publication_peak_linux_test.go",
    "TestIngressPublicationRechecksJournalPeakBeforeIndex",
  ],
  [
    ["REQ-05"],
    "internal/sourceagent/split_body_order_linux_test.go",
    "TestSplitIngressBusyOwnerDoesNotSerializeFreshPacks",
  ],
  [
    ["REQ-04", "REQ-05", "REQ-09"],
    "internal/filekit/fresh_pack_linux_test.go",
    "TestFreshPackDispatchExcludesMetadataAndReusedCiphertext",
  ],
  [
    ["REQ-26", "REQ-35", "REQ-44"],
    "internal/worker/repair_linux_test.go",
    "TestAutonomousRepairBusyDiskProfile",
  ],
  [
    ["REQ-22", "REQ-43", "REQ-44"],
    "internal/generation/publication_pending_capacity_linux_test.go",
    "TestPublicationPendingCapacityEstimatesOnlyUnsettledWrites",
  ],
  [
    ["REQ-43", "REQ-44"],
    "internal/generation/publication_pending_capacity_linux_test.go",
    "TestPublicationPendingCapacityRejectsInvalidJournal",
  ],
  [
    ["REQ-22", "REQ-43", "REQ-44"],
    "internal/peer/repair_capacity_linux_test.go",
    "TestPeerRepairCapacityBeforeObjectBodies",
  ],
  [
    ["REQ-19", "REQ-44"],
    "internal/peer/readmit_capacity_linux_test.go",
    "TestPushCatalogReadmissionRevokesStaleTransfer",
  ],
  [
    ["REQ-19", "REQ-43", "REQ-44"],
    "internal/peer/pending_capacity_linux_test.go",
    "TestPeerCapacityRequiresOnlyUnsettledReceiptOnCompleteReplay",
  ],
  [
    ["REQ-44", "REQ-48", "REQ-49"],
    "cmd/outpost/btrfs_capacity_linux_test.go",
    "TestCLINativeBtrfsTrustValidationPrecedesCapacityAndExport",
  ],
  [["REQ-49"], "cmd/outpost/help_linux_test.go", "TestHelpIncludesReadableLocalizedInstructions"],
  [
    ["REQ-05"],
    "internal/sourceagent/asymmetric_overlap_linux_test.go",
    "TestAsymmetricCaptureInitialPUTOverlap",
  ],
  [
    ["REQ-02", "REQ-03"],
    "internal/capture/prepared_attributes_linux_test.go",
    "TestPreparedMetadataExportBindsAttributes",
  ],
  [
    ["REQ-02", "REQ-03"],
    "internal/capture/prepared_attributes_linux_test.go",
    "TestPreparedMetadataExportRejectsVersionAndPolicySubstitution",
  ],
  [
    ["REQ-02", "REQ-03"],
    "internal/capture/prepared_attributes_linux_test.go",
    "TestPreparedMetadataExportRejectsInvalidPolicies",
  ],
  [
    ["REQ-02", "REQ-03"],
    "internal/capture/prepared_enrollment_linux_test.go",
    "TestPreparedMetadataRejectsAmbiguousEnrollment",
  ],
  [
    ["REQ-02", "REQ-03", "REQ-23"],
    "internal/sourceagent/prepared_required_refusal_linux_test.go",
    "TestPreparedSourceScheduleRefusesChangedMetadata",
  ],
  [
    ["REQ-02", "REQ-03"],
    "internal/sourceagent/prepared_required_metadata_linux_test.go",
    "TestPreparedSQLiteRequiredMetadataRestoresBothGenerations",
  ],
  [
    ["REQ-02", "REQ-03"],
    "cmd/outpost/prepared_metadata_linux_test.go",
    "TestCLIPreparedExportRequiredMetadata",
  ],
  [
    ["REQ-02", "REQ-03", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_required_metadata_is_ordered_bounded_and_local",
  ],
  [
    ["REQ-03", "REQ-44", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_metadata_retry_identifies_incomplete_backup_and_retains_previous_export",
  ],
  [
    ["REQ-43", "REQ-19"],
    "internal/generation/publication_process_linux_test.go",
    "TestPublicationAuditProcessRecovery",
  ],
  [
    ["REQ-43"],
    "internal/generation/publication_audit_linux_test.go",
    "TestPublicationAuditSignedReadOnlyHistory",
  ],
  [
    ["REQ-43"],
    "internal/generation/publication_audit_linux_test.go",
    "TestPublicationAuditRefusesAmbiguousActionsAndMetadata",
  ],
  [
    ["REQ-43", "REQ-44"],
    "internal/generation/publication_audit_linux_test.go",
    "TestPublicationAuditAdmissionAndFinalCapacity",
  ],
  [
    ["REQ-43", "REQ-19"],
    "internal/generation/publication_audit_linux_test.go",
    "TestPublicationAuditSettlesBeforeIndependentMutation",
  ],
  [
    ["REQ-43"],
    "internal/generation/publication_audit_linux_test.go",
    "TestPublicationAuditDoesNotBackfillExistingGenerations",
  ],
  [
    ["REQ-43", "REQ-19"],
    "internal/peer/publication_audit_linux_test.go",
    "TestPeerPublicationAuditBindsAuthenticatedInitiator",
  ],
  [
    ["REQ-43", "REQ-19"],
    "internal/peer/publication_audit_linux_test.go",
    "TestPeerPublicationAuditWithholdsACK",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/publication_audit_linux_test.go",
    "TestCLIReplicaPublicationReadsEnrolledHolderReceipt",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/publication_audit_linux_test.go",
    "TestCLIReplicaPublicationStatusStrictFlagsAndHelp",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/publication_audit_linux_test.go",
    "TestCLIReplicaPublicationStatusRequiresLocalHolder",
  ],
  [
    ["REQ-19", "REQ-43"],
    "internal/generation/publication_index_recovery_linux_test.go",
    "TestPublicationAuditRecoversSignedIndexAndFinalizesReceipt",
  ],
  [
    ["REQ-43"],
    "internal/generation/publication_index_recovery_linux_test.go",
    "TestPublicationAuditIndexRecoveryRejectsConflictingAdmission",
  ],
  [
    ["REQ-43", "REQ-44"],
    "internal/generation/publication_reserve_linux_test.go",
    "TestPublicationAuditHoldsFinalReservationsBeforeIndexCommit",
  ],
  [["REQ-43"], "cmd/outpost/issuance_linux_test.go", "TestIssuanceResumesOnlyAnExactPrivateStage"],
  [["REQ-43"], "cmd/outpost/issuance_linux_test.go", "TestIssuanceConcurrentSignersPublishOnce"],
  [
    ["REQ-43"],
    "cmd/outpost/issuance_linux_test.go",
    "TestIssuanceUnconfirmedOutcomeRequiresVerifiedReconciliation",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/issuance_linux_test.go",
    "TestIssuanceRefusesAmbiguousDestinationAndMissingJournal",
  ],
  [
    ["REQ-43", "REQ-19"],
    "cmd/outpost/issuance_process_linux_test.go",
    "TestIssuanceProcessCrashRecovery",
  ],
  [
    ["REQ-43", "REQ-19"],
    "cmd/outpost/issuance_cli_linux_test.go",
    "TestCLIOwnerIssuanceAndVerification",
  ],
  [
    ["REQ-19", "REQ-43"],
    "cmd/outpost/issuance_process_linux_test.go",
    "TestIssuanceCrashDuringStaging",
  ],
  [
    ["REQ-43", "REQ-19"],
    "cmd/outpost/issuance_reconcile_linux_test.go",
    "TestCLIIssuanceReconcileAfterExpiry",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/issuance_reconcile_linux_test.go",
    "TestCLIIssuanceReconcileRejectsUnboundEvidence",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-37", "REQ-48"],
    "internal/sourceagent/dispatch_adopt_process_linux_test.go",
    "TestSourceTransferPausedScheduleToManagement",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_schedule_adoption.py",
    "test_existing_history_survives_transfer_release_and_first_new_order",
  ],
  [
    ["REQ-17", "REQ-37"],
    "scripts/test_source_schedule_adoption.py",
    "test_floor_rollback_or_same_revision_fork_stays_held",
  ],
  [
    ["REQ-18", "REQ-37"],
    "scripts/test_source_schedule_adoption.py",
    "test_still_local_after_crash_before_commit_and_held_after_lost_reply",
  ],
  [
    ["REQ-17", "REQ-48"],
    "scripts/test_source_schedule_adoption_ui.py",
    "test_adoption_is_a_separate_confirmed_choice_with_read_only_terms",
  ],
  [
    ["REQ-37", "REQ-48"],
    "scripts/test_source_schedule_adoption_ui.py",
    "test_adoption_requires_an_explicit_offer_and_an_eligible_local_schedule",
  ],
  [
    ["REQ-02", "REQ-17", "REQ-19", "REQ-49"],
    "internal/sourceagent/prepared_schedule_process_linux_test.go",
    "TestSourcePreparedScheduleRestoresAfterStall",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_schedule_creation_checks_idle_profile_and_confirmed_config",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_restart_authenticates_the_frozen_export_without_live_producer",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_replaced_export_between_observations_cannot_advance_history",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_incomplete_or_unadmitted_head_cannot_create_a_new_receipt",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_local_schedule_rejects_delegation_renewal_and_alternate_policy",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_agent.py",
    "test_repeat_and_restart_do_not_bypass_the_agent_scope",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_explicit_control_binds_one_local_prepared_schedule",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_manual_export_notice_clears_only_after_explicit_schedule_creation",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_control_mismatch_refuses_creation_before_writing_a_schedule",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_manual_only_control_only_and_delegated_flags_do_not_grant_scheduler_ownership",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_alternate_policy_slots_and_multiple_profiles_are_not_local_prepared_installs",
  ],
  [
    ["REQ-02", "REQ-17"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_restart_rejects_a_changed_policy_before_resume_or_history_adoption",
  ],
  [
    ["REQ-02", "REQ-19"],
    "scripts/test_source_prepared_schedule_console.py",
    "test_manual_restart_cannot_take_over_a_prepared_schedule",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_schedule_ui.py",
    "test_retry_keeps_confirmed_backup_and_export_evidence",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_schedule_ui.py",
    "test_retry_before_any_receipt_does_not_claim_success",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_schedule_ui.py",
    "test_requires_exactly_one_selected_direct_prepared_profile",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_schedule_ui.py",
    "test_retry_requires_local_wait_with_matching_error",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_schedule_ui.py",
    "test_enable_describes_export_check_and_running_preserves_previous_export",
  ],
  [
    ["REQ-44", "REQ-45", "REQ-49"],
    "internal/management/latest_logical_browser_linux_test.go",
    "TestManagementLatestLogicalBrowserFixture",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/browser/check.mjs",
    "latest logical bytes use the retained whole restore for the current trusted generation",
  ],
  [
    ["REQ-41", "REQ-48", "REQ-50", "REQ-51"],
    "scripts/check-downloaded-install.py",
    "test_downloaded_candidate_roles",
  ],
  [
    ["REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_role_probe_rejects_mixed_inputs_before_unpacking",
  ],
  [
    ["REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_role_probe_requires_native_selection_and_live_checks",
  ],
  [
    ["REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_role_probe_rejects_legacy_worker_without_staging",
  ],
  [
    ["REQ-41", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_role_probe_rebinds_files_and_receipt_to_selected_download",
  ],
  [
    ["REQ-19", "REQ-45", "REQ-49"],
    "internal/peer/transfer_progress_linux_test.go",
    "TestPeerTransferProgressResumesOnlyMissingBytes",
  ],
  [
    ["REQ-19", "REQ-45", "REQ-49"],
    "internal/peer/transfer_progress_linux_test.go",
    "TestPeerTransferProgressCountsRetriedObjectsOnce",
  ],
  [
    ["REQ-19", "REQ-45", "REQ-49"],
    "internal/peer/transfer_progress_linux_test.go",
    "TestPeerTransferProgressExcludesRepair",
  ],
  [
    ["REQ-19", "REQ-45", "REQ-49"],
    "internal/worker/peer_progress_report_linux_test.go",
    "TestWorkerSignedPeerProgressTracksOnlyRunningTransfer",
  ],
  [
    ["REQ-19", "REQ-45", "REQ-49"],
    "internal/worker/peer_progress_report_linux_test.go",
    "TestWorkerPeerProgressRequiresCurrentAttemptAndControls",
  ],
  [
    ["REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "peer byte counts describe the current attempt without claiming publication",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_only_exact_command_and_session_bypass_three_busy_reads",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_command_reserve_is_single_and_independent",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_large_regular_body_does_not_consume_command_reserve",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_rejects_bad_headers_and_oversize_command_before_body",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_short_body_and_upstream_exception_return_permits",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_reserve.py",
    "test_client_limit_closes_excess_connection_before_http",
  ],
  [["REQ-48", "REQ-49"], "scripts/browser/command-reserve.mjs", "journey"],
  [
    ["REQ-18", "REQ-27", "REQ-28", "REQ-29"],
    "internal/worker/planning_linux_test.go",
    "TestAutonomousExternalPlanningWithSeparateOperationWindow",
  ],
  [
    ["REQ-16", "REQ-19"],
    "internal/worker/receipt_recovery_linux_test.go",
    "TestWorkerReceiptRecoveryWithExtendedPublicationLease",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/control/cache_admission_linux_test.go",
    "TestCacheDomainAdmissionReusesOnlyUnchangedState",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/control/cache_admission_linux_test.go",
    "TestCacheDomainAdmissionChecksClockAndFence",
  ],
  [
    ["REQ-15", "REQ-18", "REQ-19", "REQ-27"],
    "internal/worker/upload_admission_linux_test.go",
    "TestWorkerUploadAdmissionRequiresCurrentPolicy",
  ],
  [
    ["REQ-15", "REQ-18", "REQ-19", "REQ-27"],
    "internal/worker/upload_admission_linux_test.go",
    "TestWorkerUploadWriteRejectsStaleAttemptAndPause",
  ],
  [
    ["REQ-15", "REQ-18", "REQ-19", "REQ-27", "REQ-29"],
    "internal/worker/upload_admission_process_linux_test.go",
    "TestWorkerUploadStopsBeforeStaleMarkerAndResumes",
  ],
  [
    ["REQ-19", "REQ-27", "REQ-28", "REQ-29"],
    "internal/upload/ordinary_write_guard_linux_test.go",
    "TestOrdinaryUploadWriteGuardCoversPhysicalRetries",
  ],
  [
    ["REQ-19", "REQ-27", "REQ-28", "REQ-29"],
    "internal/upload/ordinary_write_guard_linux_test.go",
    "TestOrdinaryUploadWriteGuardStopsMoveAfterStaging",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/control/cache_accept_now_linux_test.go",
    "TestCacheAcceptNowReplacesPolicyAcrossHandles",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/control/cache_accept_now_linux_test.go",
    "TestCacheAcceptSamplesClockAfterWaiting",
  ],
  [
    ["REQ-28", "REQ-29"],
    "internal/upload/cached_map_linux_test.go",
    "TestCachedPublicationRechecksDescriptorBeforeMarker",
  ],
  [
    ["REQ-28", "REQ-29"],
    "internal/upload/cached_map_expiry_linux_test.go",
    "TestDescriptorPreparationRequiresLiveProofAndCurrentEpoch",
  ],
  [
    ["REQ-27", "REQ-28", "REQ-29", "REQ-53"],
    "internal/upload/cached_map_replay_linux_test.go",
    "TestCachedMapReplayUsesOneLessGetWithoutExtendingAge",
  ],
  [
    ["REQ-15", "REQ-19", "REQ-23", "REQ-49"],
    "internal/sourceagent/standby_console_process_linux_test.go",
    "TestSourceConsoleStandbyRestoresThreeGenerations",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_both_target_orders_keep_the_primary_grant",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_standby_requires_exactly_two_targets_and_one_copy",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_standby_requires_distinct_https_origins_and_private_authorities",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_standby_matches_revision_window_and_authority_scope",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_standby_pins_companion_bytes_and_path_after_validation",
  ],
  [
    ["REQ-15", "REQ-19"],
    "scripts/test_source_standby_agent.py",
    "test_standby_excludes_schedule_renewal_and_prepared_exports",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_only_a_reopened_complete_checkpoint_confirms_the_receiver",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_recovering_standby_completion_preserves_the_primary_checkpoint",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_active_standby_readback_keeps_the_previous_primary_receipt",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_unknown_receiver_is_never_an_admitted_operation",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_standby_receipt_copies_and_milestones_must_agree",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_standby_agent.py",
    "test_receiver_cannot_change_during_checkpoint_export",
  ],
  [
    ["REQ-23", "REQ-49"],
    "scripts/test_source_standby_ui.py",
    "test_choice_and_capture_explain_single_copy_and_exact_predecessor",
  ],
  [
    ["REQ-23", "REQ-49"],
    "scripts/test_source_standby_ui.py",
    "test_completed_generation_shows_only_the_confirmed_receiver_role",
  ],
  [
    ["REQ-23", "REQ-49"],
    "scripts/test_source_standby_ui.py",
    "test_unbound_or_malformed_receipt_never_names_a_holder",
  ],
  [
    ["REQ-23", "REQ-49"],
    "scripts/test_source_standby_ui.py",
    "test_resume_keeps_receiver_and_blocked_recheck_cannot_capture",
  ],
  [
    ["REQ-23", "REQ-49"],
    "scripts/test_source_standby_ui.py",
    "test_receiver_head_confirmation_requires_explicit_new_backup",
  ],
  [
    ["REQ-02", "REQ-44", "REQ-49"],
    "internal/sourceagent/prepared_console_process_linux_test.go",
    "TestSourcePreparedConsoleRestoresBothGenerations",
  ],
  [
    ["REQ-02", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_application_and_filesystem_profiles_keep_their_consistency",
  ],
  [
    ["REQ-02", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_trust_rejects_wrong_scope_method_producer_and_unbounded_limits",
  ],
  [
    ["REQ-02", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_prepared_profile_excludes_native_release_selection_schedule_and_renewal",
  ],
  [
    ["REQ-02", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_manifest_location_and_permissions_are_private_and_disjoint",
  ],
  [
    ["REQ-02", "REQ-44"],
    "scripts/test_source_prepared_agent.py",
    "test_manifest_may_rotate_or_disappear_but_prepared_configuration_is_pinned",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_prepared_status_uses_frozen_attestation_through_completion",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_missing_or_unexpected_attestation_fails_for_each_phase",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_active_status_rejects_unbound_or_ambiguous_producer_evidence",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_no_advance_reopens_the_same_frozen_head_without_a_second_operation",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_ambiguous_cli_failure_is_never_an_unchanged_export",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_no_advance_does_not_confirm_a_replaced_or_unverified_head",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_no_advance_rejects_replaced_checkpoint_attestation",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_agent.py",
    "test_no_advance_rejects_completion_after_verification",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_profile_choice_and_capture_explain_existing_export",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_signed_export_dates_and_producer_number_are_separate_from_generation",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_incomplete_or_unbound_export_does_not_claim_confirmation",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_export_not_advanced_preserves_last_confirmed_dates",
  ],
  [
    ["REQ-02", "REQ-49"],
    "scripts/test_source_prepared_ui.py",
    "test_export_head_confirmation_requires_separate_capture",
  ],
  [
    ["REQ-27"],
    "internal/upload/handoff_bound_linux_test.go",
    "TestExecutorSpanBoundsAllWeightedCycles",
  ],
  [
    ["REQ-27"],
    "internal/upload/handoff_bound_linux_test.go",
    "TestExecutorSpanBalancedPublicationAndFallback",
  ],
  [["REQ-27"], "internal/upload/handoff_issue_linux_test.go", "TestHandoffDirectSigningBudget"],
  [["REQ-27"], "internal/upload/handoff_issue_linux_test.go", "TestHandoffDelegationSigningBudget"],
  [
    ["REQ-27"],
    "internal/upload/handoff_issue_linux_test.go",
    "TestHandoffHistoricalSignaturesRemainReadable",
  ],
  [
    ["REQ-31", "REQ-45"],
    "internal/management/retention_policy_linux_test.go",
    "TestManagementDomainPolicyReportsSignedRetirementMinimum",
  ],
  [
    ["REQ-31", "REQ-45", "REQ-38"],
    "internal/management/retention_witness_linux_test.go",
    "TestManagementRetentionWitnessPolicyWindows",
  ],
  [
    ["REQ-31", "REQ-45"],
    "internal/management/retention_witness_linux_test.go",
    "TestManagementRetentionWitnessFreshReportCannotRenewOldVerification",
  ],
  [
    ["REQ-31", "REQ-45", "REQ-38"],
    "internal/management/retention_witness_linux_test.go",
    "TestManagementRetentionWitnessUnsettledPolicyAndRevocation",
  ],
  [
    ["REQ-31", "REQ-45"],
    "internal/management/retention_witness_linux_test.go",
    "TestManagementRetentionWitnessRechecksAfterReads",
  ],
  [
    ["REQ-31", "REQ-37", "REQ-38", "REQ-49"],
    "scripts/browser/check.mjs",
    "owners and operators check remaining pinned copies without authorizing retirement",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewCountsSharedObjectsOnce",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewRequiresExactInventory",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewRejectsConflictingSignedEvidence",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewRequiresExactSignedRoute",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewCatalogBoundaries",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewRejectsAmbiguousInputs",
  ],
  [
    ["REQ-16", "REQ-44"],
    "internal/management/config_retained_volume_linux_test.go",
    "TestManagementRetainedVolumePreviewRejectsWrongParentAcrossGap",
  ],
  [
    ["REQ-16", "REQ-44", "REQ-45"],
    "scripts/browser/check.mjs",
    "owner verifies one retained route against a signed inventory before changing policy",
  ],
  [
    ["REQ-48", "REQ-49"],
    "cmd/outpost/restore_control_linux_test.go",
    "TestCLIRestoreControlSocketScope",
  ],
  [
    ["REQ-48", "REQ-49"],
    "cmd/outpost/restore_control_linux_test.go",
    "TestCLIRestoreControlPauseResume",
  ],
  [
    ["REQ-48", "REQ-49"],
    "cmd/outpost/restore_control_linux_test.go",
    "TestCLIRestoreControlDeadlinesAndDisconnect",
  ],
  [
    ["REQ-48", "REQ-49"],
    "cmd/outpost/restore_control_linux_test.go",
    "TestCLIRestoreControlBoundedInput",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_peer_recovery_console.py",
    "test_pause_resume_bound_to_turn_operation_and_exact_action",
  ],
  [
    ["REQ-49"],
    "scripts/test_peer_recovery_view.py",
    "test_pause_resume_displays_only_confirmed_state_and_keeps_stop",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_legacy_invalid_and_unrequested_controls_never_enable_actions",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_pause_resume_retries_and_confirms_same_block_count",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_backpressure_does_not_authorize_an_unsent_pause",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_stop_supersedes_pending_pause_and_rejects_late_acknowledgment",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_last_block_can_finish_before_pause_takes_effect",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_confirmed_pause_keeps_original_deadline",
  ],
  [
    ["REQ-48", "REQ-50", "REQ-51"],
    "scripts/check-candidate-release.py",
    "test_role_inventory_is_strict_and_bound_to_the_candidate",
  ],
  [
    ["REQ-41", "REQ-48", "REQ-51"],
    "scripts/check-candidate-release.py",
    "test_role_preparation_preserves_inputs_and_rejects_reuse",
  ],
  [
    ["REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_role_candidate_zip_accepts_only_the_selected_archive",
  ],
  [
    ["REQ-41", "REQ-50"],
    "scripts/test_downloaded_install.py",
    "test_worker_materials_require_matching_candidate_formats",
  ],
  [
    ["REQ-48", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_worker_materials_require_exact_role_digests",
  ],
  [
    ["REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_verify_only_reports_role_digests_without_native_execution",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49", "REQ-45"],
    "cmd/outpost/restore_progress_linux_test.go",
    "TestCLIRestoreProgressSocketScope",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49", "REQ-45"],
    "cmd/outpost/restore_progress_linux_test.go",
    "TestCLIRestoreProgressDoesNotBlockOrFailRecovery",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49", "REQ-45"],
    "cmd/outpost/restore_progress_linux_test.go",
    "TestCLIRestoreProgressSelectedTransfers",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49", "REQ-45"],
    "cmd/outpost/restore_progress_linux_test.go",
    "TestCLIRestoreProgressInterruptAuditPrecedence",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_exact_environment_guard_and_bounded_result_without_progress",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_progress_ignores_invalid_regressing_and_oversized_datagrams",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_stop_before_run_is_distinct_and_never_launches",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_stop_once_with_progress_preserves_actual_result_and_ignores_late_samples",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_stop_during_spawn_targets_only_owned_child_without_progress",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_stop_racing_with_exit_never_signals_a_reaped_child",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_recovery_child.py",
    "test_timeout_and_excess_output_reap_and_close_owned_descriptors",
  ],
  [
    ["REQ-49"],
    "scripts/test_peer_recovery_view.py",
    "test_stop_requires_confirmation_and_late_stop_waits_for_reconciliation",
  ],
  [
    ["REQ-49"],
    "scripts/test_peer_recovery_view.py",
    "test_restore_progress_counts_only_checked_blocks_even_at_the_limit",
  ],
  [
    ["REQ-49"],
    "scripts/test_peer_recovery_view.py",
    "test_invalid_progress_never_supplies_a_measurement_or_an_implicit_stop",
  ],
  [
    ["REQ-49"],
    "scripts/test_peer_recovery_view.py",
    "test_confirmed_stop_requires_a_new_list_or_version_review",
  ],
  [
    ["REQ-49"],
    "scripts/test_external_recovery_view.py",
    "test_external_read_progress_stop_and_wait_are_local_only",
  ],
  [
    ["REQ-49"],
    "scripts/test_external_recovery_view.py",
    "test_external_stopped_list_warns_of_cost_and_stopped_restore_requires_choice",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_peer_recovery_console.py",
    "test_confirmed_stop_reopens_without_starting_or_reusing_the_intent",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_peer_recovery_console.py",
    "test_stop_cannot_override_success_or_release_pending",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_peer_recovery_console.py",
    "test_stop_requires_exact_receipt_and_absent_publication",
  ],
  [
    ["REQ-36", "REQ-37", "REQ-49"],
    "scripts/test_external_recovery_console.py",
    "test_stop_requires_cancel_evidence_before_a_new_cloud_request",
  ],
  [
    ["REQ-17", "REQ-45"],
    "cmd/outpost/manual_renewal_linux_test.go",
    "TestCLISourceScheduleRenewalRequiresExactAgreement",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_renewal_linux_test.go",
    "TestSourceScheduleRenewalPreservesCheckpointAndReopens",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_renewal_linux_test.go",
    "TestSourceScheduleRenewalReadbackAfterInterruptedPass",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_renewal_linux_test.go",
    "TestSourceScheduleRenewalExpiredAnchor",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_renewal_linux_test.go",
    "TestSourceScheduleRenewalRejectsPolicyChanges",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_renewal_linux_test.go",
    "TestSourceScheduleRenewalRequiresQuietLocalSchedule",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-44", "REQ-49"],
    "internal/sourceagent/schedule_renewal_process_linux_test.go",
    "TestSourceConsoleScheduleRenewalRestoresBothGenerations",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_check_renewal_is_exact_online_and_read_only",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_binds_review_fields_and_private_paths_before_io",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_rejects_wider_scope_or_different_embedded_grant",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_rechecks_all_files_and_deadline_after_get",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_restore_preserves_interlock_and_offline_deadline",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_active_pair_detects_drift_and_forbids_delegation",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-48"],
    "scripts/test_source_control.py",
    "test_renewal_failed_interlock_does_not_replace_pin",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_scheduled_review_shows_both_policies_and_preserves_receiver_consent",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_scheduled_review_rejects_mixed_modes_and_unbound_policy",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_scheduled_review_requires_a_disabled_local_configuration",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_scheduled_installation_notice_leaves_resume_explicit",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_agent.py",
    "test_schedule_review_pins_both_policies_and_uses_private_request",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_agent.py",
    "test_schedule_review_rejects_replaced_policies_and_invalid_schedule_fields",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_agent.py",
    "test_schedule_reopened_pin_refuses_policy_drift_and_mixed_modes",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_schedule_consent_checks_online_before_any_local_change",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_schedule_lost_reply_needs_the_exact_persisted_successor",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_schedule_rejects_unsolicited_install_and_missing_or_changed_anchor",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_schedule_pending_before_cli_requires_another_confirmation",
  ],
  [
    ["REQ-17", "REQ-44", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_schedule_renewal_cannot_take_a_delegation_or_pass",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_scan_description_tracks_enrollment_limits_in_both_languages",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_expired_unapplied_consent_needs_fresh_signed_predecessor_and_consent",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_expired_applied_consent_can_renew_only_from_exact_approved_successor",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-41", "REQ-49"],
    "internal/sourceagent/schedule_outage_process_linux_test.go",
    "TestSourceConsoleExpiredProposalAfterOutage",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner checks the first scheduled start against exclusive authorization expiry",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/control/external_repair_window_linux_test.go",
    "TestExternalRepairWindowSignedBounds",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/control/external_repair_window_linux_test.go",
    "TestExternalRepairWindowLegacyEncodingAndTamper",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/control/external_repair_window_linux_test.go",
    "TestExternalRepairWindowRequiresIndependentDelegation",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_history_repair_linux_test.go",
    "TestWorkerHistoricalMissingRepairAfterNewGeneration",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_history_withdraw_linux_test.go",
    "TestWorkerHistoricalRepairWithdrawnBeforeReplay",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_repair_race_linux_test.go",
    "TestWorkerExternalRepairStaleViewStopsAdmissionAndStart",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_repair_race_linux_test.go",
    "TestWorkerExternalRepairUnknownWindowPreservesQueue",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_repair_race_linux_test.go",
    "TestWorkerExternalRepairSupersededObservation",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/upload/repair_write_guard_linux_test.go",
    "TestQueueRepairWriteGuardAtEachRemoteWrite",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/storage/write_check_test.go",
    "TestWriteCheckCancellationAfterConditionalGet",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/storage/write_check_test.go",
    "TestWriteCheckRechecksAfterTemporaryFailure",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/storage/write_check_test.go",
    "TestWriteCheckNestedDenialPreservesReads",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/storage/write_check_test.go",
    "TestWriteCheckWebDAVMoveReusesStageAfterDenial",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/upload/repair_yield_linux_test.go",
    "TestQueueMissingRepairYieldsForAnotherPart",
  ],
  [
    ["REQ-29", "REQ-35"],
    "internal/worker/external_multi_repair_linux_test.go",
    "TestWorkerHistoricalRepairsShareSingleSlot",
  ],
  [
    ["REQ-38", "REQ-43", "REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewHTTPSRenewAndRevoke",
  ],
  [
    ["REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewHTTPSRejectsAmbiguousInput",
  ],
  [
    ["REQ-38", "REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewScopeSignatureAndFence",
  ],
  [
    ["REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewExpiredRegistration",
  ],
  [
    ["REQ-43", "REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewCompetingRevisions",
  ],
  [
    ["REQ-38", "REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewDoesNotCompleteLegacyScopeChange",
  ],
  [
    ["REQ-43", "REQ-45"],
    "internal/management/enrollment_review_linux_test.go",
    "TestManagementEnrollmentReviewDurableReplay",
  ],
  [
    ["REQ-37", "REQ-43", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner rechecks abandoned and superseded enrollment requests without resubmitting",
  ],
  [
    ["REQ-37", "REQ-38", "REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner reviews signed enrollment renewal and revocation without repeating a lost reply",
  ],
  [
    ["REQ-26"],
    "internal/worker/current_order_linux_test.go",
    "TestCurrentFirstPeerScopeAndHistoryTurn",
  ],
  [
    ["REQ-26"],
    "internal/worker/current_order_linux_test.go",
    "TestCurrentFirstSkipsUnavailableAndKeepsExistingOrder",
  ],
  [
    ["REQ-26"],
    "internal/worker/current_first_integration_linux_test.go",
    "TestWorkerAutonomousPeerCurrentFirstPushAndPull",
  ],
  [
    ["REQ-26", "REQ-35", "REQ-44"],
    "internal/worker/repair_linux_test.go",
    "TestIntegrityRepairWithSeparateOperationWindow",
  ],
  [
    ["REQ-26", "REQ-35", "REQ-44"],
    "internal/worker/repair_linux_test.go",
    "TestCatalogRepairWithSeparateOperationWindow",
  ],
  [
    ["REQ-26", "REQ-35", "REQ-44"],
    "internal/worker/repair_queue_linux_test.go",
    "TestRepairQueueLastSlotPreservesReceiptAndPausedJobAcrossRestart",
  ],
  [
    ["REQ-26", "REQ-35"],
    "internal/worker/repair_queue_linux_test.go",
    "TestRepairQueueStalledProbeAdmitsOrdinaryThenResumes",
  ],
  [
    ["REQ-35"],
    "internal/worker/repair_queue_linux_test.go",
    "TestRepairQueueConflictAndWithdrawalLeaveBatchIntact",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-45"],
    "internal/sourceagent/assigned_offline_process_linux_test.go",
    "TestSourceAssignedOfflineConsoleProcessRestoresBothGenerations",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_deadline_linux_test.go",
    "TestSourceSchedulePassDeadlineValidation",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_deadline_linux_test.go",
    "TestSourceSchedulePassDeadlineBoundsBothLeases",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/schedule_deadline_linux_test.go",
    "TestSourceSchedulePassDeadlineInterruptsTransferAndResumesSameOperation",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_default_pass_rechecks_cutoff_before_reserving_inflight",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_default_pass_carries_absolute_policy_cutoff_only_in_the_pass",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_expiry_during_progress_handshake_never_starts_either_child",
  ],
  [
    ["REQ-44", "REQ-49"],
    "internal/sourceagent/enrollment_limits_process_linux_test.go",
    "TestSourceConsoleExtendedEnrollmentRestoresBothGenerations",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_limits_require_private_fixed_path_and_enroll",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_limits_bind_scope_shape_and_grant_ceiling",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_form_enforces_canonical_limits_and_small_defaults",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_review_apply_and_reopen_use_only_confirmed_limits",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_changed_inputs_or_expiry_abort_publication",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_enrollment_limits.py",
    "test_legacy_setup_keeps_original_limits",
  ],
  [
    ["REQ-45"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceAssignmentRefusalRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-45"],
    "internal/sourceorder/refusal_test.go",
    "TestSourceAssignmentRefusalWireAndSignature",
  ],
  [
    ["REQ-45"],
    "internal/sourceagent/assignment_refusal_linux_test.go",
    "TestSourceAssignmentRefusalReplaysWithoutInstallation",
  ],
  [
    ["REQ-45"],
    "internal/sourceagent/assignment_refusal_linux_test.go",
    "TestSourceAssignmentRefusalRequiresValidSuccessorAndLock",
  ],
  [
    ["REQ-45", "REQ-49"],
    "internal/sourceagent/dispatch_process_linux_test.go",
    "TestSourceAssignmentRefusalConsoleProcess",
  ],
  [
    ["REQ-45"],
    "internal/management/source_schedule_refusal_linux_test.go",
    "TestSourceScheduleHTTPRefusalAndCorrectedAssignment",
  ],
  [
    ["REQ-45"],
    "internal/management/source_schedule_refusal_linux_test.go",
    "TestSourceScheduleHTTPRefusalRequiresRelayAndBoundDocument",
  ],
  [
    ["REQ-45"],
    "internal/management/source_schedule_refusal_linux_test.go",
    "TestSourceScheduleRefusalDurableReplayAuditAndSnapshot",
  ],
  [
    ["REQ-45"],
    "internal/management/source_schedule_refusal_linux_test.go",
    "TestSourceScheduleRefusalHistoryRejectsDamageAndConflictingResults",
  ],
  [
    ["REQ-45"],
    "internal/management/source_schedule_refusal_linux_test.go",
    "TestSourceScheduleRefusalRequiresCurrentAuthority",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_refusal_uses_private_signer_for_only_a_new_interval_violation",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_refusal_rejects_mismatched_signer_scope_and_drift_before_delivery",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_control.py",
    "test_schedule_refusal_transports_only_the_exact_source_statement",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_refusal_blocks_before_signing_and_survives_lost_reply_and_restart",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_refusal_fails_closed_on_unsupported_signer_and_never_overrides_hold",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_refusal_fences_rollback_empty_and_changed_order_across_restart",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_refusal_fence_survives_hold_until_newer_reviewed_order",
  ],
  [
    ["REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_refusal_fence_requires_consistent_local_state",
  ],
  [
    ["REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner reviews a signed interval refusal before replacing the source schedule",
  ],
  [
    ["REQ-23", "REQ-36", "REQ-37", "REQ-38"],
    "scripts/browser/check.mjs",
    "owner prepares restore from a rechecked trusted generation holder without sending commands",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "cmd/outpost/recovery_audit_linux_test.go",
    "TestExternalMetadataAuditBindsOperationBeforeListing",
  ],
  [
    ["REQ-34", "REQ-36", "REQ-37", "REQ-38"],
    "cmd/outpost/external_recovery_console_linux_test.go",
    "TestCLIExternalRecoveryConsoleRestoresBothGenerations",
  ],
  [["REQ-36", "REQ-37", "REQ-49"], "scripts/browser/external-recovery.mjs", "journey"],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_busy_refresh_cannot_start_a_second_read",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_denial_requires_matching_error_and_failure_record_without_output",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_external_cli_arguments_only_use_bound_inputs",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_loss_of_verified_evidence_disables_readback_and_replay",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_lost_listing_or_audit_blocks_restore_and_preserves_existing_output",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_mismatched_audit_never_confirms_metadata_or_restore",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_only_confirmed_metadata_request_with_no_browser_paths",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_recheck_private_inputs_and_scope_before_restore",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_rejects_malformed_or_wrong_checkpoint_receipts",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_restart_after_cli_effects_before_terminal_commit",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_review_binds_version_and_is_revoked_by_cancel_or_restart",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_select_one_version_restore_aliases_and_reopen_both_readers",
  ],
  [
    ["REQ-36", "REQ-37"],
    "scripts/test_external_recovery_console.py",
    "test_thread_start_failure_does_not_authorize_another_read",
  ],
  [
    ["REQ-36", "REQ-38", "REQ-43"],
    "scripts/test_external_recovery_console.py",
    "test_timeout_after_publication_never_repeats_a_read",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_binding_detects_replacements_same_bytes_and_new_destination",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_executable_identity_and_modification_time_are_pinned",
  ],
  [["REQ-36"], "scripts/test_external_recovery_state.py", "test_rejects_ambiguous_endpoint"],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_rejects_archive_extra_fields_duplicate_keys_and_invalid_paths",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_rejects_inconsistent_webdav_staging",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_rejects_invalid_storage_even_with_recomputed_target",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_rejects_public_files_aliases_and_unsafe_destination_parent",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_rejects_wrong_trust_and_invalid_local_scope",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_s3_binds_scope_without_reading_credentials_or_owner_key",
  ],
  [
    ["REQ-36"],
    "scripts/test_external_recovery_state.py",
    "test_webdav_move_profile_with_system_roots_and_account_scope",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_external_recovery_view.py",
    "test_metadata_consent_and_separate_restore_review",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_external_recovery_view.py",
    "test_no_retry_or_release_for_busy_and_unconfirmed_results",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_external_recovery_view.py",
    "test_reject_invalid_or_mixed_sources",
  ],
  [
    ["REQ-31", "REQ-32"],
    "internal/management/retention_preflight_linux_test.go",
    "TestManagementRetentionPlanPreflightRequiresEnoughHoldsAndTrustedHolders",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "operator distinguishes blocked peer transfers from retries and historical errors",
  ],
  [
    ["REQ-17", "REQ-45"],
    "cmd/outpost/manual_renewal_linux_test.go",
    "TestCLISourceManualRenewalRequiresExactAgreement",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/manual_renewal_linux_test.go",
    "TestManualRenewalBindsJournalAndPreservesCapture",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/manual_renewal_linux_test.go",
    "TestManualRenewalRejectsChangedInputsAndBusySource",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/manual_renewal_linux_test.go",
    "TestManualRenewalExtendsExpiredAnchor",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "internal/sourceagent/manual_renewal_process_linux_test.go",
    "TestSourceConsoleManualRenewalRestoresBothGenerations",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_exact_consent_rechecks_preview_and_readback_without_capture",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_rejects_wrong_authority_scope_files_or_nonmanual_profile_before_preview",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_renewal_rejects_unbound_or_malformed_reviews",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_consent_rejects_candidate_or_current_revision_change_and_expiry",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_lost_apply_reply_reopens_exact_v2_without_second_write",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_readback_and_active_profile_reject_substitution",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_retained_checkpoint_predates_renewal_but_new_generation_cannot",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_renewal_agent.py",
    "test_applied_pending_resume_uses_renewed_deadline_and_checks_revision",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_explicit_renewal_rotates_session_without_starting_capture",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_missing_stale_or_extra_confirmations_never_apply",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_lost_confirmation_reply_reopens_without_applying_twice",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_renewal_requires_unchanged_saved_profile_and_settled_head",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "scripts/test_source_renewal_console.py",
    "test_review_excludes_controlled_installations_even_without_endpoint",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_review_requires_explicit_receiver_confirmation",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_renewal_preserves_full_grant_time_range",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_completed_source_uses_current_grant_and_ignores_stale_controls",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_unverified_or_conflicting_proposal_has_no_actions",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_renewal_ui.py",
    "test_installed_notice_keeps_ordinary_manual_controls",
  ],
  [
    ["REQ-17", "REQ-45"],
    "cmd/outpost/expired_status_linux_test.go",
    "TestCLISourceExpiredStatusRequiresOnlyPrivateBootstrap",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/expired_status_linux_test.go",
    "TestSourceExpiredStatusIsReadOnlyAcrossCapturePhases",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/sourceagent/expired_status_linux_test.go",
    "TestSourceExpiredStatusRejectsChangedOrUnverifiedState",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-49"],
    "internal/sourceagent/expired_process_linux_test.go",
    "TestSourceConsoleExpiredRestartIsLocalOnly",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_expired_agent.py",
    "test_expired_status_reads_only_installed_direct_source_at_exclusive_expiry",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_expired_agent.py",
    "test_expired_status_keeps_schedule_ownership_and_requires_existing_state",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_expired_agent.py",
    "test_expired_status_rejects_live_future_and_malformed_grants_before_cli",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_expired_agent.py",
    "test_expired_status_rejects_mismatched_or_excess_cli_fields",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-45"],
    "scripts/test_source_expired_agent.py",
    "test_expired_status_rechecks_profile_grant_journal_and_time_after_cli",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_expired_ui.py",
    "test_expired_status_explains_each_local_phase_and_next_step",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_expired_ui.py",
    "test_expired_status_ignores_stale_controls_and_private_fields",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_expired_ui.py",
    "test_invalid_expired_status_never_reopens_capture",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-37"],
    "scripts/test_source_console.py",
    "test_expired_cold_start_uses_local_get_without_mutation_or_approval",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-37"],
    "scripts/test_source_console.py",
    "test_expired_verified_head_must_match_saved_history_or_one_admitted_pass",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-37"],
    "scripts/test_source_console.py",
    "test_expired_diagnostic_cannot_initialize_or_mask_a_different_failure",
  ],
  [
    ["REQ-19", "REQ-45"],
    "cmd/outpost/schedule_progress_linux_test.go",
    "TestSourceScheduleProgressSocketScope",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "internal/sourceagent/schedule_progress_linux_test.go",
    "TestSourceScheduleProgressFollowsOnlyTheAdmittedCapture",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_legacy_cli_falls_back_before_capture_but_unknown_schemas_refuse",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_schedule_pass_progress_is_filtered_and_private_to_each_child",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_schedule_pass_progress_preserves_timeout_without_manual_stop",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_schedule_pass_complete_sample_cannot_replace_durable_status",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_progress_has_no_effect_on_pause_or_durable_history",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_progress_never_survives_restart_or_binds_to_readback",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_schedule_progress_localizes_live_counters_without_private_data",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_schedule_progress_never_confirms_the_current_backup",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_schedule_progress_resets_between_attempts_and_during_readback",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_schedule_progress_rejects_inconsistent_measurements",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_window_is_per_confirmation_and_never_derived_from_request_size",
  ],
  [
    ["REQ-44", "REQ-49"],
    "scripts/test_source_console.py",
    "test_small_profile_does_not_accept_an_attempt_time_override",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_local_window_persists_across_enable_pause_and_restart",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_extended_window_keeps_receiver_deadline_on_scheduled_capture",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_delegated_window_is_locally_selected_before_any_order",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_lost_reply_cannot_adopt_an_increased_local_window",
  ],
  [
    ["REQ-44", "REQ-18"],
    "scripts/test_source_manual_agent.py",
    "test_manual_attempt_rejects_small_profile_or_invalid_window_before_intent",
  ],
  [
    ["REQ-44", "REQ-18"],
    "scripts/test_source_manual_agent.py",
    "test_extended_capture_clamps_to_policy_intent_and_grant_only_with_progress",
  ],
  [
    ["REQ-44", "REQ-18"],
    "scripts/test_source_manual_agent.py",
    "test_observed_run_monotonic_window_clock_changes_and_stop_grace",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_schedule_agent.py",
    "test_extended_attempt_requires_large_profile_and_whole_minutes",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_schedule_agent.py",
    "test_extended_pass_uses_verified_attempt_and_earliest_deadline",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_schedule_agent.py",
    "test_assignment_and_policy_replay_preserve_local_attempt",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_capture_and_resume_offer_attempt_limit_only_above_64_mib",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_attempt_limit_is_read_only_while_running",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_schedule_attempt_choice_only_for_large_selected_profile_at_creation",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_existing_schedule_attempt_limit_is_read_only",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-44"],
    "internal/sourceagent/assignment_window_linux_test.go",
    "TestSourceAssignmentAttemptWindowBoundaries",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-44"],
    "internal/sourceagent/assignment_window_linux_test.go",
    "TestSourceAssignmentPreservesLocalAttemptWindow",
  ],
  [
    ["REQ-18", "REQ-19", "REQ-49"],
    "internal/sourceagent/console_process_linux_test.go",
    "TestSourceConsoleExtendedWindowProcessRestoresBothGenerations",
  ],
  [
    ["REQ-17", "REQ-19"],
    "internal/sourceagent/paused_checkpoint_linux_test.go",
    "TestSourceSchedulePausedReconcilesCommittedHeadBeforePolicyReview",
  ],
  [
    ["REQ-17", "REQ-19"],
    "internal/sourceagent/paused_checkpoint_linux_test.go",
    "TestSourceSchedulePausedRejectsUnrelatedCheckpoint",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/sourceagent/paused_checkpoint_linux_test.go",
    "TestSourceSchedulePausedReconcilesExpiredAssignmentLocally",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/sourceagent/paused_checkpoint_linux_test.go",
    "TestSourceSchedulePausedRejectsFencedWriter",
  ],
  [
    ["REQ-17", "REQ-19"],
    "internal/sourceagent/paused_checkpoint_linux_test.go",
    "TestSourceSchedulePausedReviewWaitsForLocalCheckpoint",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_paused_pass_only_reconciles_matching_signed_operation",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_hold_reconciles_only_accepted_checkpoint_before_policy_review",
  ],
  [
    ["REQ-19", "REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_hold_cannot_reconcile_foreign_ticket_missing_binding_or_active_job",
  ],
  [
    ["REQ-17", "REQ-19"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewPreservesHistoryAndReplaysDurableReceipt",
  ],
  [
    ["REQ-17", "REQ-45"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewRejectsChangedPolicyAndScope",
  ],
  [
    ["REQ-17", "REQ-45"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewRechecksFilesOrderAndApproval",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewRequiresPausedCurrentSchedule",
  ],
  [
    ["REQ-17", "REQ-19"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewBlocksBusyAndUnreconciledCapture",
  ],
  [
    ["REQ-45", "REQ-48"],
    "internal/sourceagent/policy_review_linux_test.go",
    "TestSourcePolicyReviewInputStrictFields",
  ],
  [
    ["REQ-45", "REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourcePolicyReviewRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_control.py",
    "test_candidate_reads_paused_successor_without_unblocking_or_ack",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_control.py",
    "test_candidate_rejects_replaced_grant_wrong_scope_and_non_successor",
  ],
  [
    ["REQ-37", "REQ-45"],
    "scripts/test_source_control.py",
    "test_candidate_transport_is_bounded_and_fails_closed",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_control.py",
    "test_candidate_rechecks_local_files_and_expiry_during_download",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_control.py",
    "test_select_reviewed_requires_match_before_offline_restart",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_control.py",
    "test_reviewed_policy_is_private_pinned_and_rechecked",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_control.py",
    "test_expired_reviewed_pin_can_only_be_restored_for_review",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_policy_review_private_input_and_paused_apply_replay",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_policy_review_refuses_wrong_binding_or_unpaused_order_before_preview",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_schedule_agent.py",
    "test_policy_review_rechecks_preview_fields_files_and_status",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_policy_apply_checks_receipt_and_durable_readback",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_rotates_two_slots_and_never_arms_capture",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_rejects_replaced_proposal_unknown_fields_and_stale_consent",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_needs_a_settled_checkpoint_and_exact_signed_pause",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_interrupted_slot_preserves_prior_unacknowledged_receipt",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_interruption_before_commit_requires_fresh_review",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_lost_reply_recovers_once_without_fetching_an_order",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_expired_lost_reply_cannot_replay_or_arm",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_spare_and_installed_slots_fail_closed_on_drift",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_dispatch.py",
    "test_policy_change_unrelated_schedule_cannot_finish_local_transaction",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_policy_review_requires_separate_confirmation_on_hold",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_policy_apply_shows_only_reviewed_fields_and_submits_approval",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_policy_pending_hides_release_review_and_apply",
  ],
  [
    ["REQ-17", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_policy_review_rejects_stale_context_and_invalid_preview",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-38", "REQ-40"],
    "internal/management/source_schedule_pairs_linux_test.go",
    "TestSourceScheduleHTTPIndependentPairs",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "source schedule dispatch isolates two receivers sharing one source profile",
  ],
  [
    ["REQ-25", "REQ-26", "REQ-44"],
    "internal/peer/journal_history_linux_test.go",
    "TestPeerJournalServeHistoryAcrossSixPeers",
  ],
  [
    ["REQ-26", "REQ-44"],
    "internal/peer/journal_history_linux_test.go",
    "TestPeerJournalActiveCapacityResumesAfterRelease",
  ],
  [
    ["REQ-25", "REQ-26", "REQ-33", "REQ-34"],
    "internal/peer/journal_history_linux_test.go",
    "TestPeerJournalPagedPullRetainsReceiptAndReleasesPin",
  ],
  [
    ["REQ-25", "REQ-26", "REQ-40", "REQ-44"],
    "internal/peer/journal_history_linux_test.go",
    "TestPeerJournalFullHTTPReplayPreservesReleasedLeaseAndReceipt",
  ],
  [
    ["REQ-26", "REQ-41", "REQ-50"],
    "internal/peer/journal_pages_linux_test.go",
    "TestPeerJournalSplitCommitKeepsLegacyOnInterruption",
  ],
  [
    ["REQ-26", "REQ-44"],
    "internal/peer/journal_pages_linux_test.go",
    "TestPeerJournalAtomicSpoolAndFenceAtSplit",
  ],
  [
    ["REQ-41", "REQ-48", "REQ-50"],
    "internal/peer/journal_pages_linux_test.go",
    "TestPeerJournalIndexAndPageIntegrity",
  ],
  [
    ["REQ-39", "REQ-48"],
    "internal/peer/journal_pages_linux_test.go",
    "TestPeerJournalRefusesForeignStagingFiles",
  ],
  [
    ["REQ-26", "REQ-44"],
    "internal/peer/journal_pages_linux_test.go",
    "TestPeerJournalSecondSplitAndPermanentCapacity",
  ],
  [
    ["REQ-44", "REQ-50"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveJournalRequiresRepeatHeadroom",
  ],
  [
    ["REQ-44"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveJournalExistingPageGrowthAndUncertainWrite",
  ],
  [["REQ-44", "REQ-48"], "internal/diskbudget/batch_linux_test.go", "TestReserveJournalBounds"],
  [
    ["REQ-44"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchRejectsIndexShortfallAtomically",
  ],
  [
    ["REQ-44", "REQ-48"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchValidationAndBusyPath",
  ],
  [
    ["REQ-44"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchSingleWriterSettlesOnce",
  ],
  [
    ["REQ-44"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchSharedLeaseAndMeasuredReplacements",
  ],
  [
    ["REQ-44", "REQ-50"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchInterruptedPrefix",
  ],
  [
    ["REQ-44", "REQ-48"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchInvalidCompletionConservativelyCharged",
  ],
  [
    ["REQ-44", "REQ-50"],
    "internal/diskbudget/batch_linux_test.go",
    "TestReserveBatchRestartReconcilesPartialPublication",
  ],
  [
    ["REQ-39", "REQ-44"],
    "internal/worker/peer_journal_budget_linux_test.go",
    "TestWorkerPeerJournalBatchBindsPrefixAndSettlesFailedWrite",
  ],
  [
    ["REQ-39", "REQ-44"],
    "internal/worker/peer_journal_budget_linux_test.go",
    "TestWorkerPeerJournalBatchRefusalsAndCancellation",
  ],
  [
    ["REQ-41", "REQ-50", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_rejects_incompatible_peer_journal_readers_even_when_both_notes_agree",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-45"],
    "internal/management/external_history_linux_test.go",
    "TestExternalHistoryReportExactSignedBounds",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/external_history_linux_test.go",
    "TestExternalHistoryReportReplayAndPages",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-49"],
    "internal/management/external_history_linux_test.go",
    "TestExternalHistoryGenerationCoverage",
  ],
  [
    ["REQ-37", "REQ-49"],
    "internal/management/external_history_linux_test.go",
    "TestExternalHistoryReportRestoreScope",
  ],
  [
    ["REQ-23", "REQ-37"],
    "internal/worker/external_history_report_linux_test.go",
    "TestWorkerExternalHistoryReportSignedWindow",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-45"],
    "internal/worker/external_history_report_linux_test.go",
    "TestWorkerExternalHistoryReportBindsScheduledOperation",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-45", "REQ-51"],
    "internal/worker/external_history_upgrade_linux_test.go",
    "TestWorkerExternalHistoryReportUpgradeActualCLI",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-44", "REQ-49"],
    "scripts/browser/check.mjs",
    "external audit history separates missing and verified generations per target",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/sourceorder/observation_test.go",
    "TestSourceObservationWireAndSignature",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceorder/observation_test.go",
    "TestSourceObservationInstallationAndLocalPause",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/sourceorder/observation_test.go",
    "TestSourceObservationBoundsAndCodes",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-49"],
    "internal/management/source_observation_linux_test.go",
    "TestSourceObservationClockReplayAndLocalHold",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-45"],
    "internal/management/source_observation_linux_test.go",
    "TestSourceObservationBoundToActiveInstallation",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/source_observation_linux_test.go",
    "TestSourceObservationRejectsDamagedOrUnboundEvidence",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-45"],
    "internal/management/source_observation_http_linux_test.go",
    "TestSourceObservationHTTPAppliedAndReplay",
  ],
  [
    ["REQ-17", "REQ-45"],
    "internal/management/source_observation_http_linux_test.go",
    "TestSourceObservationHTTPRequiresOwnerAndExactRelay",
  ],
  [
    ["REQ-45"],
    "internal/management/source_observation_http_linux_test.go",
    "TestSourceObservationHTTPRejectsInvalidUpload",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceagent/observation_linux_test.go",
    "TestSourceObservationHoldReleaseWithoutOrder",
  ],
  [
    ["REQ-17", "REQ-45"],
    "internal/sourceagent/observation_linux_test.go",
    "TestSourceObservationRequiresCurrentAuthority",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/sourceagent/observation_linux_test.go",
    "TestSourceObservationExpiredInstallation",
  ],
  [
    ["REQ-45", "REQ-48"],
    "internal/sourceagent/observation_linux_test.go",
    "TestSourceObservationInputStrictFields",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceObservationRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-17", "REQ-37"],
    "scripts/test_source_schedule_agent.py",
    "test_observe_assignment_is_private_and_bound_to_the_paused_schedule",
  ],
  [
    ["REQ-37", "REQ-45"],
    "scripts/test_source_control.py",
    "test_schedule_observation_put_requires_exact_scope_and_signed_echo",
  ],
  [
    ["REQ-17", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_observation_waits_for_receipt_and_does_not_change_admission",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_dispatch.py",
    "test_hold_observation_drops_late_reply_and_never_fetches_an_order",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_dispatch.py",
    "test_observation_stops_before_put_after_console_close",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_observation_delivery_is_separate_from_installation_and_local_state",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_observation_delivery_handles_legacy_and_invalid_snapshots",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-44", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner reads installed source observations without replacing intent or accepting late replies",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/peer_capacity_report_linux_test.go",
    "TestPeerCapacityReportExactSignedBounds",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "internal/management/peer_capacity_report_linux_test.go",
    "TestPeerCapacityHTTPSPagesAndRevisionChange",
  ],
  [
    ["REQ-37", "REQ-49"],
    "internal/management/peer_capacity_report_linux_test.go",
    "TestPeerCapacityReportPermitsOnlyObservedRestore",
  ],
  [
    ["REQ-37", "REQ-44"],
    "internal/worker/peer_capacity_report_linux_test.go",
    "TestWorkerPeerCapacityReportExactLimits",
  ],
  [
    ["REQ-37", "REQ-44", "REQ-49"],
    "internal/worker/peer_capacity_report_linux_test.go",
    "TestWorkerPeerCapacityReportReceiverQuotaAndRetry",
  ],
  [
    ["REQ-37", "REQ-44", "REQ-49"],
    "internal/worker/peer_capacity_report_linux_test.go",
    "TestWorkerPeerCapacityReportRequiresCurrentAttemptAndPolicy",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-51"],
    "internal/worker/peer_capacity_upgrade_linux_test.go",
    "TestWorkerPeerCapacityReportUpgradeActualCLI",
  ],
  [
    ["REQ-37", "REQ-44", "REQ-49"],
    "scripts/browser/check.mjs",
    "peer capacity shortfalls stay exact and scoped to the visible queue page",
  ],
  [
    ["REQ-37", "REQ-49"],
    "internal/worker/queue_reporting_linux_test.go",
    "TestWorkerPullReportsQueuedAndWithdrawnBeforeFirstAttempt",
  ],
  [
    ["REQ-26", "REQ-37"],
    "internal/worker/queue_reporting_linux_test.go",
    "TestWorkerDiscoveryDatesQueuedJobsAndReinstatement",
  ],
  [
    ["REQ-18", "REQ-37"],
    "internal/worker/queue_reporting_linux_test.go",
    "TestWorkerLegacyAdmissionTimeUsesDurableObservationOnly",
  ],
  [
    ["REQ-37", "REQ-49"],
    "internal/worker/queue_pause_reporting_linux_test.go",
    "TestWorkerQueuePauseReportSurvivesReopenAndDomainResume",
  ],
  [
    ["REQ-37", "REQ-49"],
    "internal/worker/queue_pause_reporting_linux_test.go",
    "TestObservedJobProjectsOnlyAppliedWaitingHolds",
  ],
  [
    ["REQ-22", "REQ-08", "REQ-10"],
    "internal/filekit/descriptor_budget_linux_test.go",
    "TestDescriptorBudgetSealAndRecoveryAgree",
  ],
  [
    ["REQ-22", "REQ-08"],
    "internal/filekit/descriptor_budget_linux_test.go",
    "TestDescriptorBudgetRejectsRootBeforeObjectRead",
  ],
  [
    ["REQ-22"],
    "internal/filekit/descriptor_budget_linux_test.go",
    "TestDescriptorBudgetMaxDescriptorInclusive",
  ],
  [
    ["REQ-08", "REQ-20", "REQ-22"],
    "internal/generation/catalog_budget_linux_test.go",
    "TestCatalogBudgetRejectsBeforeSigningAndPreservesPreviousCheckpoint",
  ],
  [
    ["REQ-06", "REQ-08", "REQ-18"],
    "internal/generation/recovery_destination_linux_test.go",
    "TestRecoverMaterializedDestinationBoundary",
  ],
  [
    ["REQ-03", "REQ-08", "REQ-20", "REQ-22"],
    "internal/generation/catalog_budget_linux_test.go",
    "TestSnapshotCatalogRejectsAmbiguousNamesAndUnboundedAncestors",
  ],
  [
    ["REQ-03", "REQ-08", "REQ-22"],
    "internal/filekit/descriptor_budget_linux_test.go",
    "TestRecoveryNamesCountEveryAliasAndLateParent",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/command/restore_control_test.go",
    "TestRestoreControlEnvelopeBindsOneTarget",
  ],
  [
    ["REQ-19"],
    "internal/control/cache_clock_linux_test.go",
    "TestCacheLiveAdmissionChecksClockUnderLock",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/management/restore_control_http_linux_test.go",
    "TestRestoreControlHTTPNeverWidensSelectors",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-45"],
    "internal/management/restore_control_http_linux_test.go",
    "TestRestoreControlHTTPSRequiresCurrentMatchingEvidence",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/management/restore_control_http_linux_test.go",
    "TestRestoreControlReconcilesDurableIntentOnly",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/restore_control_report_linux_test.go",
    "TestRestoreControlReportPhasesAndSignature",
  ],
  [
    ["REQ-45", "REQ-50"],
    "internal/management/restore_control_report_linux_test.go",
    "TestRestoreControlReportPendingReplayAndFallback",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-50"],
    "internal/management/restore_control_report_linux_test.go",
    "TestRestoreControlReportOptionalDiscovery",
  ],
  [
    ["REQ-19"],
    "internal/recovery/attempts_linux_test.go",
    "TestRecoveryFinalStageReconcilesBeforeAttemptLimit",
  ],
  [
    ["REQ-19", "REQ-49"],
    "internal/worker/restore_attempt_limit_linux_test.go",
    "TestWorkerRestoreControlExhaustionIsTerminal",
  ],
  [
    ["REQ-19", "REQ-37"],
    "internal/worker/restore_cleanup_control_linux_test.go",
    "TestWorkerRestoreControlPauseWhileCleanupWaitsForExecutor",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-50"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlScopeLegacyAndDomain",
  ],
  [
    ["REQ-19", "REQ-37", "REQ-49"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlWaitsForAttemptAndPreservesSibling",
  ],
  [
    ["REQ-19", "REQ-37"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlSIGKILLPublicationFence",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlReplayRechecksAuthority",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlIntentDeadlineAtCommit",
  ],
  [
    ["REQ-19", "REQ-45"],
    "internal/worker/restore_control_linux_test.go",
    "TestWorkerRestoreControlRejectsContradictorySignedState",
  ],
  [
    ["REQ-41", "REQ-45", "REQ-50", "REQ-51"],
    "internal/worker/report_upgrade_linux_test.go",
    "TestWorkerRestoreReportUpgradeActualCLI",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "individual restore controls bind the observed command and never fall back to a domain",
  ],
  [
    ["REQ-42", "REQ-15"],
    "internal/worker/telemetry_discovery_linux_test.go",
    "TestWorkerTelemetryDiscoveryRequiresCompleteScope",
  ],
  [
    ["REQ-42", "REQ-52"],
    "internal/worker/telemetry_discovery_linux_test.go",
    "TestWorkerTelemetryDiscoveryEmptyQueueRecoversWithoutRepoll",
  ],
  [
    ["REQ-42", "REQ-50"],
    "internal/worker/telemetry_discovery_linux_test.go",
    "TestWorkerTelemetryDiscoveryProfilePreservesPendingFrame",
  ],
  [
    ["REQ-42"],
    "internal/worker/telemetry_discovery_linux_test.go",
    "TestWorkerTelemetryDiscoveryFrameBounds",
  ],
  [["REQ-42"], "internal/telemetry/discovery_test.go", "TestPeerDiscoveryMetricValidation"],
  [["REQ-50", "REQ-42"], "internal/telemetry/discovery_test.go", "TestPeerDiscoveryLegacyFrame"],
  [["REQ-42"], "internal/telemetry/discovery_test.go", "TestPeerDiscoveryOTLPUnknownAndZero"],
  [["REQ-42"], "internal/telemetry/discovery_test.go", "TestPeerDiscoveryOTLPFrameBounds"],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO unknown covers missing mixed and duplicate snapshot evidence",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO unknown requires an observed positive count from the same report",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO unknown requires fresh original telemetry and one positive RPO",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Peer discovery fails with an empty queue and recovers after a fresh scan",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Peer discovery unknown rejects missing stale and mixed observations",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Peer discovery rejects duplicate evidence mixed collectors and invalid counts",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Peer discovery requires owner opt in and suppresses alerts during telemetry loss",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_local_rpo_unknown_and_discovery_delivery_samples",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_local_rpo_unknown_and_discovery_reject_invalid_delivery",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_local_rpo_unknown_and_discovery_require_evaluator_evidence",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_peer_discovery_failure_requires_pending_quiet_and_fresh_recovery",
  ],
  [
    ["REQ-36", "REQ-18", "REQ-43", "REQ-37"],
    "cmd/outpost/peer_recovery_console_linux_test.go",
    "TestCLIPeerRecoveryConsoleProcess",
  ],
  [["REQ-36", "REQ-37"], "scripts/browser/peer-recovery.mjs", "journey"],
  [
    ["REQ-36", "REQ-18", "REQ-43"],
    "scripts/test_peer_recovery_console.py",
    "test_list_page_review_restore_and_reopen",
  ],
  [
    ["REQ-19", "REQ-36"],
    "scripts/test_peer_recovery_console.py",
    "test_restart_finishes_local_preparation_without_starting_a_read",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_peer_recovery_console.py",
    "test_thread_start_failure_leaves_no_fictitious_running_action",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_peer_recovery_console.py",
    "test_terminal_read_and_idle_become_visible_together",
  ],
  [
    ["REQ-48"],
    "scripts/test_peer_recovery_console.py",
    "test_strict_form_and_no_writes_on_refusal",
  ],
  [
    ["REQ-36", "REQ-48"],
    "scripts/test_peer_recovery_console.py",
    "test_review_token_binds_choice_and_is_revoked_on_get_change_or_restart",
  ],
  [
    ["REQ-19"],
    "scripts/test_peer_recovery_console.py",
    "test_duplicate_post_while_in_progress_and_after_lost_http_response",
  ],
  [
    ["REQ-36", "REQ-19"],
    "scripts/test_peer_recovery_console.py",
    "test_release_is_separate_and_preserves_a_verified_restore",
  ],
  [
    ["REQ-19", "REQ-36"],
    "scripts/test_peer_recovery_console.py",
    "test_failed_or_missing_cli_response_never_repeats_a_restore",
  ],
  [
    ["REQ-19"],
    "scripts/test_peer_recovery_console.py",
    "test_reopen_durable_inflight_intent_does_not_rerun_cli",
  ],
  [
    ["REQ-19"],
    "scripts/test_peer_recovery_console.py",
    "test_release_remains_available_after_losing_local_evidence",
  ],
  [
    ["REQ-07", "REQ-48"],
    "scripts/test_peer_recovery_console.py",
    "test_private_input_and_destination_rechecked_before_mutation",
  ],
  [
    ["REQ-43", "REQ-48"],
    "scripts/test_peer_recovery_console.py",
    "test_malformed_list_and_receipt_do_not_confirm_a_result",
  ],
  [
    ["REQ-43"],
    "scripts/test_peer_recovery_console.py",
    "test_failed_cli_code_must_match_local_audit_and_exit_status",
  ],
  [
    ["REQ-48"],
    "scripts/test_peer_recovery_console.py",
    "test_list_bounds_name_collisions_and_invalid_paths",
  ],
  [
    ["REQ-36", "REQ-43"],
    "scripts/test_peer_recovery_view.py",
    "test_ready_requires_explicit_consent_and_reason",
  ],
  [
    ["REQ-36"],
    "scripts/test_peer_recovery_view.py",
    "test_listing_uses_zero_based_page_and_exact_versions",
  ],
  [
    ["REQ-36", "REQ-48"],
    "scripts/test_peer_recovery_view.py",
    "test_review_exposes_all_aliases_and_visible_control_escapes",
  ],
  [
    ["REQ-19"],
    "scripts/test_peer_recovery_view.py",
    "test_pending_release_blocks_selection_and_repeat_reads",
  ],
  [["REQ-19"], "scripts/test_peer_recovery_view.py", "test_busy_or_failed_never_offers_a_retry"],
  [
    ["REQ-37", "REQ-43"],
    "scripts/test_peer_recovery_view.py",
    "test_verified_shows_original_audit_time_and_zero_bytes",
  ],
  [
    ["REQ-48"],
    "scripts/test_peer_recovery_view.py",
    "test_validation_is_not_removed_by_python_optimization",
  ],
  [
    ["REQ-36", "REQ-06", "REQ-43"],
    "cmd/outpost/peer_recovery_linux_test.go",
    "TestCLIPeerRecoveryPrivateList",
  ],
  [
    ["REQ-36", "REQ-07", "REQ-43", "REQ-18"],
    "cmd/outpost/peer_recovery_linux_test.go",
    "TestCLIPeerRecoverySelectedVersionAndAudit",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/peer_recovery_linux_test.go",
    "TestCLIPeerRecoveryRejectsAmbiguousFlags",
  ],
  [
    ["REQ-07", "REQ-36", "REQ-40"],
    "internal/worker/peer_recovery_linux_test.go",
    "TestWorkerPeerRecoverySelectedVersion",
  ],
  [
    ["REQ-38", "REQ-40", "REQ-18"],
    "internal/worker/peer_recovery_linux_test.go",
    "TestWorkerPeerRecoveryRejectsInvalidScope",
  ],
  [
    ["REQ-19", "REQ-07"],
    "internal/worker/peer_recovery_linux_test.go",
    "TestWorkerPeerRecoveryReaderSurvivesRestart",
  ],
  [
    ["REQ-19"],
    "internal/worker/peer_recovery_linux_test.go",
    "TestWorkerPeerRecoveryWaitingRunRechecksRole",
  ],
  [
    ["REQ-36", "REQ-40"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadSelectedVersionAndReplay",
  ],
  [
    ["REQ-40", "REQ-48"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadRejectsUnboundObjectsAndReleasesOnError",
  ],
  [
    ["REQ-40"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadRequiresExplicitPull",
  ],
  [
    ["REQ-19"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadRetriesUndeliveredLeasePOST",
  ],
  [
    ["REQ-19"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadRequiresDurableTransferBeforeGet",
  ],
  [
    ["REQ-19", "REQ-36"],
    "internal/peer/recovery_read_linux_test.go",
    "TestPeerRecoveryReadLostDeleteRetryOnlyReleasesBoundLease",
  ],
  [
    ["REQ-19", "REQ-40"],
    "internal/peer/recovery_lease_linux_test.go",
    "TestPeerRecoveryLeaseInterruptedPostReleasesExactPin",
  ],
  [
    ["REQ-19"],
    "internal/peer/recovery_lease_linux_test.go",
    "TestPeerRecoveryLeaseSerializesInterruptedReply",
  ],
  [
    ["REQ-04", "REQ-05"],
    "internal/sourceagent/asymmetric_put_linux_test.go",
    "TestAsymmetricDirectPutScope",
  ],
  [
    ["REQ-04", "REQ-05"],
    "internal/sourceagent/asymmetric_put_linux_test.go",
    "TestAsymmetricDirectPutTiming",
  ],
  [
    ["REQ-04", "REQ-05"],
    "internal/sourceagent/asymmetric_put_linux_test.go",
    "TestAsymmetricDirectPutUTC",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Expected external audit moves between unknown failure and recovery",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "External audit rejects fields from another observation or collector",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "External audit rejects duplicate evidence and collapses expected targets",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "External audit unknown requires an expected target and a fresh report",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_external_audit_unknown_requires_observed_missing_then_fresh_success",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_external_audit_unknown_rejects_wrong_target_stale_or_replayed_report",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_external_audit_unknown_rejects_false_recovery",
  ],
  [
    ["REQ-48", "REQ-49"],
    "cmd/outpost/source_progress_linux_test.go",
    "TestSourceProgressSocketScope",
  ],
  [
    ["REQ-49"],
    "cmd/outpost/source_progress_linux_test.go",
    "TestSourceProgressSocketDoesNotBlockTheWriter",
  ],
  [
    ["REQ-49"],
    "internal/capture/progress_linux_test.go",
    "TestCaptureProgressRequiresCommittedState",
  ],
  [
    ["REQ-48", "REQ-49"],
    "internal/capture/progress_linux_test.go",
    "TestCaptureProgressRejectsCorruptResumePlan",
  ],
  [
    ["REQ-49"],
    "internal/capture/progress_linux_test.go",
    "TestCaptureReadProgressBoundsAndFinalSample",
  ],
  [
    ["REQ-49"],
    "internal/capture/progress_linux_test.go",
    "TestCaptureReadProgressClearsAfterReceipt",
  ],
  [
    ["REQ-49"],
    "internal/filekit/source_read_linux_test.go",
    "TestSourceReadObserverCountsOnlyThisBackup",
  ],
  [
    ["REQ-49"],
    "internal/sourceagent/capture_progress_linux_test.go",
    "TestRunWithCaptureProgressResumesOnlySavedCounts",
  ],
  [
    ["REQ-49"],
    "internal/sourceagent/manual_console_process_linux_test.go",
    "TestSourceConsoleManualProcessPausesAndRestoresOneGeneration",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_recheck_after_transient_read_failure_never_starts_a_capture",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_restart_rechecks_only_a_blocked_bound_operation",
  ],
  [
    ["REQ-49", "REQ-50"],
    "scripts/test_source_console.py",
    "test_manual_older_cli_refused_before_any_intent",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_restart_after_verified_head_records_only_one_generation",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_resume_must_match_the_bound_operation",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_console.py",
    "test_manual_progress_is_private_and_pause_is_one_local_action",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_progress_sample_accepts_only_bounded_capture_measurements",
  ],
  [
    ["REQ-49", "REQ-50"],
    "scripts/test_source_manual_agent.py",
    "test_manual_cli_requires_the_correct_progress_protocol",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_progress_sample_rejects_extra_duplicate_oversized_and_inconsistent_fields",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_manual_active_verifies_the_previous_generation_without_advancing",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_manual_lost_result_recovers_exact_completion_once_and_preserves_export",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_manual_recovery_refuses_replaced_operation_gap_and_stale_or_missing_head",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_manual_recovery_rechecks_operation_during_checkpoint_export",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_agent.py",
    "test_observed_run_separates_datagrams_from_stdout_and_stops_only_its_child",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_progress_localizes_each_stage_without_claiming_success",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_missing_measurements_are_distinct_from_zero",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_current_file_read_is_separate_from_entries_and_delivery",
  ],
  [
    ["REQ-48", "REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_current_file_requires_a_bounded_pair_during_capture",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_pause_requires_only_confirmed_current_action",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_pause_pending_and_unavailable_prevent_repeat",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_manual_ui.py",
    "test_manual_pause_remains_available_when_policy_blocks_new_work",
  ],
  [
    ["REQ-44", "REQ-53"],
    "internal/sourceagent/operational_space_linux_test.go",
    "TestOperationalSpaceDifference",
  ],
  [
    ["REQ-44", "REQ-53"],
    "internal/sourceagent/operational_space_linux_test.go",
    "TestOperationalSpaceHeldDescriptor",
  ],
  [
    ["REQ-03", "REQ-06", "REQ-14"],
    "internal/sourceagent/console_process_linux_test.go",
    "TestSourceConsoleExclusionProcessRestoresBothGenerations",
  ],
  [
    ["REQ-14", "REQ-15"],
    "scripts/test_source_exclusions.py",
    "test_grant_rejects_noncanonical_or_broader_rules",
  ],
  [
    ["REQ-14", "REQ-15"],
    "scripts/test_source_exclusions.py",
    "test_exclusions_leave_receiver_and_domain_checks_in_force",
  ],
  [
    ["REQ-14"],
    "scripts/test_source_exclusions.py",
    "test_agent_binds_exclusions_to_the_reviewed_profile",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_exclusions.py",
    "test_setup_preview_edit_and_publish_only_confirmed_rules",
  ],
  [
    ["REQ-15", "REQ-37"],
    "scripts/test_source_exclusions.py",
    "test_setup_review_loses_authority_and_never_uses_an_old_confirmation",
  ],
  [
    ["REQ-14", "REQ-49"],
    "scripts/test_source_exclusions.py",
    "test_setup_rejects_malformed_encoding_and_accepts_bounded_utf8",
  ],
  [
    ["REQ-14", "REQ-37"],
    "scripts/test_source_exclusions.py",
    "test_empty_choice_keeps_the_legacy_root_only_profile",
  ],
  [
    ["REQ-06", "REQ-37"],
    "scripts/test_source_exclusions.py",
    "test_selected_profile_exclusions_stay_out_of_links_and_history",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_exclusions.py",
    "test_setup_review_posts_only_edit_or_explicit_apply",
  ],
  [
    ["REQ-31", "REQ-32"],
    "internal/management/retention_step_build_linux_test.go",
    "TestBuildRetentionStepExactRequests",
  ],
  [
    ["REQ-31", "REQ-48"],
    "internal/management/retention_step_build_linux_test.go",
    "TestBuildRetentionStepScopeAndSignatures",
  ],
  [
    ["REQ-31", "REQ-48"],
    "internal/management/retention_step_build_linux_test.go",
    "TestBuildRetentionStepSignedAuthority",
  ],
  [
    ["REQ-31", "REQ-32"],
    "internal/management/retention_step_build_linux_test.go",
    "TestBuildRetentionStepWindows",
  ],
  [
    ["REQ-31", "REQ-32"],
    "internal/management/retention_step_build_linux_test.go",
    "TestBuildRetentionStepReleaseEvidence",
  ],
  [
    ["REQ-31", "REQ-37", "REQ-48"],
    "cmd/outpost/retention_step_linux_test.go",
    "TestRetentionStepBuildCLI",
  ],
  [
    ["REQ-31", "REQ-37", "REQ-48"],
    "scripts/browser/check.mjs",
    "owner exports a Go selection and reconciles a real signed hold after response loss",
  ],
  [
    ["REQ-37", "REQ-48"],
    "scripts/browser/check.mjs",
    "startup checks bind one complete node list to each tab",
  ],
  [
    ["REQ-37", "REQ-48"],
    "internal/management/ui_admission_linux_test.go",
    "TestManagementUIParallelModuleAdmission",
  ],
  [
    ["REQ-48"],
    "internal/management/ui_admission_linux_test.go",
    "TestManagementUIWaiterLimitAndCancellation",
  ],
  [["REQ-48"], "internal/management/ui_admission_linux_test.go", "TestManagementUIWaiterDeadlines"],
  [
    ["REQ-37", "REQ-48"],
    "internal/management/ui_admission_linux_test.go",
    "TestManagementUIWaiterEligibility",
  ],
  [
    ["REQ-37", "REQ-48"],
    "scripts/browser/check.mjs",
    "two tabs load authenticated modules in parallel within the request limit",
  ],
  [
    ["REQ-41", "REQ-50", "REQ-51"],
    "internal/worker/report_upgrade_linux_test.go",
    "TestWorkerReportUpgradeActualCLI",
  ],
  [
    ["REQ-41", "REQ-50", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_rejects_incompatible_report_readers_even_when_both_notes_agree",
  ],
  [
    ["REQ-50", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_selected_notes_match_each_other_and_the_manifest",
  ],
  [
    ["REQ-41", "REQ-51"],
    "scripts/test_downloaded_install.py",
    "test_receipt_requires_both_selected_images_and_the_full_native_sequence",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-48"],
    "internal/management/peer_discovery_linux_test.go",
    "TestPeerDiscoveryObservationPhases",
  ],
  [
    ["REQ-37", "REQ-45", "REQ-48"],
    "internal/management/peer_discovery_linux_test.go",
    "TestPeerDiscoveryReportScopeAndBounds",
  ],
  [
    ["REQ-45", "REQ-19"],
    "internal/management/peer_discovery_linux_test.go",
    "TestPeerDiscoveryLegacyPendingReplayAndUpgrade",
  ],
  [
    ["REQ-15", "REQ-37", "REQ-48"],
    "internal/management/peer_discovery_view_linux_test.go",
    "TestManagementPeerDiscoveryHTTPSBindsCompleteRuleSet",
  ],
  [
    ["REQ-25", "REQ-37"],
    "internal/management/peer_discovery_view_linux_test.go",
    "TestManagementPeerDiscoveryDeliveryAcrossPolicyChanges",
  ],
  [
    ["REQ-37", "REQ-48"],
    "internal/management/peer_discovery_view_linux_test.go",
    "TestManagementPeerDiscoveryUnboundReplay",
  ],
  [
    ["REQ-15", "REQ-37", "REQ-48"],
    "internal/management/peer_discovery_view_linux_test.go",
    "TestManagementPeerDiscoveryHidesAllRoutesOnLostAuthority",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/peer_discovery_view_linux_test.go",
    "TestManagementPeerDiscoveryReportPagesAndExternalAudit",
  ],
  [
    ["REQ-15", "REQ-25", "REQ-37"],
    "internal/worker/report_discovery_linux_test.go",
    "TestWorkerPeerDiscoveryScopedRulesAndLegacyReport",
  ],
  [
    ["REQ-25", "REQ-37"],
    "internal/worker/report_discovery_linux_test.go",
    "TestWorkerPeerDiscoveryUnavailableJournalAndRevision",
  ],
  [
    ["REQ-25", "REQ-26", "REQ-37"],
    "internal/worker/report_discovery_linux_test.go",
    "TestWorkerPeerDiscoveryRecoversWithEmptyQueue",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "peer discovery explains empty queues without certifying a copy",
  ],
  [
    ["REQ-31", "REQ-32", "REQ-37", "REQ-48"],
    "internal/management/retention_index_linux_test.go",
    "TestManagementRetentionIndexesHTTPS",
  ],
  [
    ["REQ-37", "REQ-48"],
    "internal/management/retention_index_linux_test.go",
    "TestManagementRetentionIndexesRevisionFence",
  ],
  [
    ["REQ-37", "REQ-48"],
    "internal/management/retention_index_linux_test.go",
    "TestManagementRetentionPlanIndexBoundedOrdering",
  ],
  [
    ["REQ-31", "REQ-32", "REQ-33", "REQ-48"],
    "internal/management/retention_admission_linux_test.go",
    "TestManagementRetentionStepAdmissionRejectsKnownConflicts",
  ],
  [
    ["REQ-31", "REQ-32", "REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner discovers retention plans and reconciles an interrupted step in the same scope",
  ],
  [
    ["REQ-37", "REQ-49", "REQ-48"],
    "scripts/browser/check.mjs",
    "owner selects restore versions locally and confirms whole generation explicitly",
  ],
  [
    ["REQ-37", "REQ-48"],
    "scripts/test_management_socket.py",
    "test_native_routes_and_safe_headers",
  ],
  [
    ["REQ-48"],
    "scripts/test_management_socket.py",
    "test_invalid_paths_origins_and_methods_never_forward",
  ],
  [
    ["REQ-49", "REQ-10"],
    "internal/filekit/recovery_progress_linux_test.go",
    "TestRecoveryBlockProgressIndependentSelection",
  ],
  [
    ["REQ-49"],
    "internal/filekit/recovery_progress_linux_test.go",
    "TestRecoveryBlockProgressRequiresValidSelectionAndFullWrite",
  ],
  [
    ["REQ-49"],
    "internal/recovery/executor_progress_linux_test.go",
    "TestRecoveryExecutorProgressErrorsPreventPublication",
  ],
  [
    ["REQ-49", "REQ-19"],
    "internal/recovery/executor_progress_linux_test.go",
    "TestRecoveryExecutorProgressPreparedAndCompleteReplay",
  ],
  [
    ["REQ-49", "REQ-37"],
    "internal/management/restore_progress_linux_test.go",
    "TestRestoreProgressAttemptBounds",
  ],
  [
    ["REQ-49", "REQ-37"],
    "internal/management/restore_progress_linux_test.go",
    "TestRestoreProgressSignedStatusIsNotCompletion",
  ],
  [
    ["REQ-49", "REQ-37"],
    "internal/worker/restore_progress_linux_test.go",
    "TestWorkerRestoreProgressSignedWhileRunningPauseAndReceipt",
  ],
  [
    ["REQ-49", "REQ-19"],
    "internal/worker/restore_progress_linux_test.go",
    "TestWorkerRestoreProgressRestartRequeuesInterruptedAttempt",
  ],
  [
    ["REQ-49"],
    "internal/worker/restore_progress_linux_test.go",
    "TestWorkerRestoreProgressRejectsInvalidSignedState",
  ],
  [["REQ-48"], "internal/command/history_test.go", "TestEmergencyPauseHistoryBounds"],
  [["REQ-48"], "internal/command/history_test.go", "TestEmergencyPauseHistoryReadback"],
  [
    ["REQ-19", "REQ-48"],
    "internal/management/pause_reserve_linux_test.go",
    "TestManagementPauseReserveJournalRecoveryAndAudit",
  ],
  [
    ["REQ-48"],
    "internal/management/pause_reserve_linux_test.go",
    "TestManagementPauseReserveHistoryBounds",
  ],
  [
    ["REQ-19", "REQ-48"],
    "internal/management/pause_reserve_linux_test.go",
    "TestManagementPauseReserveSnapshotRejectsRelabeledResume",
  ],
  [
    ["REQ-19", "REQ-48"],
    "internal/worker/pause_reserve_linux_test.go",
    "TestWorkerPauseReserveExpiredThenCurrentAcrossRestart",
  ],
  [
    ["REQ-48"],
    "internal/worker/pause_reserve_linux_test.go",
    "TestWorkerPauseReserveLastSlotAndSignedHistoryBounds",
  ],
  [
    ["REQ-18", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_emergency_stop_survives_local_policy_drift_but_release_is_refused",
  ],
  [
    ["REQ-17", "REQ-45", "REQ-48"],
    "internal/sourceorder/order_test.go",
    "TestSourceOrderWireAndDomainSeparation",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-37"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceScheduleDurableReplayAuditAndSnapshot",
  ],
  [
    ["REQ-19", "REQ-37"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceScheduleConflictingRevisionAndDelayedReceipt",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceScheduleReissuedEnrollmentAndPolicyInvalidateOrder",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceScheduleDeadlineRejectsLateDeliveryAndAck",
  ],
  [
    ["REQ-19", "REQ-48"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceScheduleHistoryChecksSignaturesAndBound",
  ],
  [
    ["REQ-17", "REQ-21"],
    "internal/management/source_schedule_linux_test.go",
    "TestSourceSchedulePendingEnrollmentAndWriterFenceBlockAccess",
  ],
  [
    ["REQ-17", "REQ-37", "REQ-45"],
    "internal/management/source_schedule_http_linux_test.go",
    "TestSourceScheduleHTTPDirectAssignmentAndReceipt",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/management/source_schedule_http_linux_test.go",
    "TestSourceScheduleHTTPRequiresRelayExactActorAndOwner",
  ],
  [
    ["REQ-45", "REQ-48"],
    "internal/management/source_schedule_http_linux_test.go",
    "TestSourceScheduleHTTPRejectsMissingNullDuplicateAndUnknownFields",
  ],
  [
    ["REQ-19", "REQ-37"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentDurableReceiptReplayWhileCaptureLeaseHeld",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentRequiresPauseAndPreservesLocalStop",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentRejectsChangedAuthorityScopeAndDeadline",
  ],
  [
    ["REQ-18"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentExpiredPassAndLoopLeaveScheduleUntouched",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentReconcileKeepsReplacementStart",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentClockRollbackPreservesSignedSchedule",
  ],
  [
    ["REQ-17", "REQ-37"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentReviewPausedOrderAndSuccessorWithoutMutation",
  ],
  [
    ["REQ-19", "REQ-48"],
    "internal/sourceagent/assignment_linux_test.go",
    "TestSourceAssignmentMetadataIsAllOrNothing",
  ],
  [
    ["REQ-17", "REQ-19", "REQ-37", "REQ-45"],
    "internal/sourceagent/dispatch_process_linux_test.go",
    "TestSourceAssignmentDispatchConsoleProcess",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceAssignmentRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceAssignmentReviewRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceAssignmentRejectsAmbiguousInputBeforeOpeningRuntime",
  ],
  [
    ["REQ-48"],
    "cmd/outpost/assignment_linux_test.go",
    "TestCLISourceAssignmentReviewRejectsAmbiguousInputBeforeOpeningRuntime",
  ],
  [
    ["REQ-17", "REQ-45"],
    "scripts/test_source_control.py",
    "test_schedule_assignment_and_ack_use_exact_relay_scope_and_tls",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_control.py",
    "test_schedule_offline_is_distinct_from_rejection_and_tls_errors",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_control.py",
    "test_schedule_rechecks_local_authority_and_deadline_even_after_timeout",
  ],
  [
    ["REQ-45", "REQ-48"],
    "scripts/test_source_control.py",
    "test_schedule_rejects_noncanonical_base64_and_bad_envelopes",
  ],
  [["REQ-48"], "scripts/test_source_control.py", "test_schedule_limits_framing_body_and_encoding"],
  [
    ["REQ-17", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_explicit_opt_in_and_pin_are_required_even_after_restart",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_ordinary_local_profile_never_polls_or_accepts_dispatch",
  ],
  [
    ["REQ-17", "REQ-18"],
    "scripts/test_source_dispatch.py",
    "test_conflict_and_local_minimum_block_cached_work_until_corrected",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_delivery_lost_after_commit_replays_identical_receipt",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_interrupted_before_install_refetches_and_newer_order_supersedes",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_hold_survives_unknown_install_and_release_waits_past_seen_revision",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_dispatch.py",
    "test_offline_execution_stops_at_exact_expiration",
  ],
  [
    ["REQ-18", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_missing_order_and_receipt_conflict_cannot_be_cleared_by_outage",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_source_dispatch.py",
    "test_remote_pause_during_active_pass_uses_only_short_control_path",
  ],
  [
    ["REQ-17", "REQ-19"],
    "scripts/test_source_dispatch.py",
    "test_release_cannot_record_an_unverified_revision",
  ],
  [["REQ-48"], "scripts/test_source_dispatch.py", "test_assignment_metadata_is_an_atomic_group"],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_delegate_is_separate_opt_in_with_local_minimum_and_pinned_service",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_schedule_ui.py",
    "test_delegation_requires_authority_and_absent_local_schedule",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_delegated_schedule_has_one_local_hold_or_release_action",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_delegation_offline_and_receipt_do_not_claim_a_backup",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_policy_mismatch_preserves_local_hold_and_escapes_service_id",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner source schedule checks direct grants, stale scope and lost replies",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "source schedule expiry and drafts stay separate from domain controls",
  ],
  [
    ["REQ-37", "REQ-38"],
    "internal/worker/report_pull_linux_test.go",
    "TestReportPullStartupHonorsQueueLockDeadlineAndPreservesPending",
  ],
  [
    ["REQ-19", "REQ-36"],
    "internal/worker/recovery_linux_test.go",
    "TestWorkerRecoveryRetriesAfterDurablePreparationDeadline",
  ],
  [
    ["REQ-37", "REQ-38"],
    "scripts/test_report_setup.py",
    "test_prior_report_or_uncertain_history_blocks_new_counter",
  ],
  [
    ["REQ-37", "REQ-38"],
    "internal/managementservice/report_pull_linux_test.go",
    "TestReportPullBrokenJournalLeavesOnlyTheReportChannelOffline",
  ],
  [
    ["REQ-37", "REQ-38"],
    "scripts/test_report_setup.py",
    "test_owner_get_is_read_only_and_identical_post_preserves_both_files",
  ],
  [
    ["REQ-38", "REQ-45"],
    "scripts/test_report_setup.py",
    "test_live_owner_scope_and_policy_are_rechecked_before_creation",
  ],
  [
    ["REQ-38"],
    "scripts/test_report_setup.py",
    "test_review_binds_staged_inputs_even_if_new_policy_is_published",
  ],
  [
    ["REQ-38"],
    "scripts/test_management_socket.py",
    "test_report_setup_listener_rejects_all_unrelated_routes",
  ],
  [
    ["REQ-31"],
    "internal/generation/retention_preview_linux_test.go",
    "TestRetentionPreviewRejectsClosedAndUsedOperations",
  ],
  [
    ["REQ-37", "REQ-38", "REQ-45"],
    "internal/worker/report_pull_linux_test.go",
    "TestReportPullRequiresInitializedPausedProfileAndCollectorMTLS",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/report_pull_client_linux_test.go",
    "TestCollectReportLostAcknowledgementReplaysDurableObservation",
  ],
  [
    ["REQ-38", "REQ-45"],
    "internal/management/report_pull_client_linux_test.go",
    "TestCollectReportRechecksEnrollmentBeforePublication",
  ],
  [
    ["REQ-37", "REQ-45"],
    "internal/management/report_pull_http_linux_test.go",
    "TestReportPullHTTPReadAndRevisionBoundControl",
  ],
  [
    ["REQ-38"],
    "internal/management/report_pull_http_linux_test.go",
    "TestReportPullHTTPOwnerScopeAndOptionalRoute",
  ],
  [
    ["REQ-45"],
    "internal/management/report_pull_http_linux_test.go",
    "TestReportPullHTTPStrictControlDocument",
  ],
  [
    ["REQ-37"],
    "internal/managementservice/report_pull_linux_test.go",
    "TestReportPullServiceOwnerControlsAndDurableReplay",
  ],
  [
    ["REQ-37"],
    "internal/managementservice/report_pull_linux_test.go",
    "TestReportPullScheduleRestartsAndSerializesWithOwner",
  ],
  [
    ["REQ-38"],
    "internal/managementservice/report_pull_linux_test.go",
    "TestReportPullBindingRejectsRedirectionAndRecoversInterruptedIntent",
  ],
  [
    ["REQ-38"],
    "internal/managementservice/report_pull_linux_test.go",
    "TestReportPullProfileIsolation",
  ],
  [
    ["REQ-19", "REQ-33", "REQ-38"],
    "internal/management/maintenance_admission_linux_test.go",
    "TestManagementDirectMaintenanceAdmissionAndReplay",
  ],
  [
    ["REQ-19", "REQ-33"],
    "internal/management/maintenance_admission_linux_test.go",
    "TestManagementDirectMaintenanceWindowDuringPublication",
  ],
  [
    ["REQ-19", "REQ-49"],
    "scripts/browser/check.mjs",
    "signed maintenance keeps one request across tabs and journal upgrades",
  ],
  [
    ["REQ-19", "REQ-40", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner reviews a signed permit and reconciles a lost maintenance reply",
  ],

  [
    ["REQ-13", "REQ-22", "REQ-28", "REQ-29"],
    "internal/storage/http_test.go",
    "TestPublicationRechecksSealedPartsBeforeMarker",
  ],
  [
    ["REQ-28", "REQ-48"],
    "internal/storage/http_test.go",
    "TestBoundedResponsePreservesReadErrorsAndLimits",
  ],
  [
    ["REQ-13", "REQ-19", "REQ-23"],
    "internal/upload/hash_progress_linux_test.go",
    "TestInitialSealRechecksEvidenceEpochDuringRead",
  ],
  [["REQ-19"], "internal/upload/readback_linux_test.go", "TestInitialSealCheckpointLimits"],
  [
    ["REQ-13", "REQ-19", "REQ-23"],
    "internal/upload/readback_linux_test.go",
    "TestInitialSealRetriesOnlyFromDurablePrefix",
  ],
  [
    ["REQ-27"],
    "internal/upload/progress_linux_test.go",
    "TestWorkerScanStaggersWithoutChangingAssignments",
  ],
  [
    ["REQ-18", "REQ-19", "REQ-44"],
    "internal/upload/queue_linux_test.go",
    "TestDuplicateEnqueuePreservesDurableRevision",
  ],
  [
    ["REQ-19", "REQ-44", "REQ-48"],
    "internal/upload/journal_coalesce_linux_test.go",
    "TestPreparedPartAdmissionMatchesCanonicalSize",
  ],
  [
    ["REQ-36", "REQ-48"],
    "internal/filekit/filekit_linux_test.go",
    "TestRestoreRejectsOutputInsideStore",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local replica corruption follows current known inventory with stable alert labels",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Expected local complete copies require fresh observed inventory",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Original observation times distinguish current failures and missing telemetry",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Free space requires a known marker from the same report",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "The independent watchdog ages the receiver heartbeat even without primary metrics",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO tracks the latest complete snapshot across scrubs and fresh reports",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO requires one complete observation and a positive owner threshold",
  ],
  [
    ["REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Local RPO excludes duplicate series and cannot join different collectors",
  ],
  [["REQ-52"], "scripts/check-monitoring-delivery.py", "test_delivery"],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_primary_unknown_inputs_and_replica_delivery",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_primary_delivery_rejects_wrong_scope_and_target",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_primary_delivery_requires_fresh_observations",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_watchdog_delivery_requires_observed_heartbeat_age",
  ],
  [
    ["REQ-52"],
    "scripts/test_monitoring_delivery.py",
    "test_watchdog_stays_quiet_until_fresh_recovery",
  ],
  [
    ["REQ-43", "REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "Replica verification requires a known marker from the same report and target",
  ],
  [
    ["REQ-43", "REQ-52"],
    "packaging/monitoring/rules.test.yml",
    "External audit failures require current result and expiry markers for the same target",
  ],
  [
    ["REQ-13", "REQ-22", "REQ-34", "REQ-53"],
    "internal/generation/batch_work_linux_test.go",
    "TestOrdinaryIngressBatchPinnedParent",
  ],
  [
    ["REQ-22", "REQ-23", "REQ-45"],
    "internal/ingress/catalog_continuation_linux_test.go",
    "TestHTTPCatalogDeltaProgress",
  ],
  [["REQ-27"], "internal/upload/slot_budget_linux_test.go", "TestPartSlotBudget"],
  [
    ["REQ-18", "REQ-27"],
    "internal/upload/intent_failure_linux_test.go",
    "TestLocalIntentFailureDoesNotAuthorizeUpload",
  ],
  [["REQ-27", "REQ-28"], "internal/storage/binding_test.go", "TestEnsureBindingConditional"],
  [["REQ-28"], "internal/storage/binding_test.go", "TestEnsureBindingMoveRequiresBook"],
  [
    ["REQ-29"],
    "internal/upload/publication_retry_linux_test.go",
    "TestPublicationHintRechecksMissingTail",
  ],

  [
    ["REQ-10", "REQ-11", "REQ-46"],
    "cmd/outpost/detached_negative_linux_test.go",
    "TestCLIDetachedKitRejectsDamageWithoutOutput",
  ],
  [
    ["REQ-44", "REQ-50"],
    "internal/generation/index_migration_linux_test.go",
    "TestIndexMigrationSIGKILLAfterSwitchRechecksCompleteHistory",
  ],
  [
    ["REQ-37", "REQ-38", "REQ-45", "REQ-49"],
    "scripts/browser/check.mjs",
    "operator and recovery certificates limit keyboard previews to the permitted domain and actions",
  ],
  [
    ["REQ-19", "REQ-49"],
    "scripts/browser/check.mjs",
    "operator tabs preserve one pause receipt after a lost response",
  ],
  [
    ["REQ-49"],
    "scripts/browser/check.mjs",
    "audit cursors and keyboard focus in English and Russian",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "localized table names and keyboard access at 200 percent text",
  ],
  [
    ["REQ-49"],
    "scripts/browser/check.mjs",
    "open preview keeps focus and page in English and Russian",
  ],
  [
    ["REQ-49"],
    "scripts/check-candidate-release.py",
    "test_browser_publication_allowlist_excludes_private_fixture_files",
  ],
  [
    ["REQ-49"],
    "scripts/check-candidate-release.py",
    "test_browser_publication_refuses_failed_stale_and_linked_inputs",
  ],
  [
    ["REQ-49", "REQ-51"],
    "scripts/check-candidate-release.py",
    "test_browser_publication_requires_exact_keyboard_measurements",
  ],
  [
    ["REQ-48"],
    "internal/management/emergency_load_linux_test.go",
    "TestManagementEmergencyPauseUnderMTLSLoad",
  ],
  [["REQ-49"], "cmd/outpost/interrupt_linux_test.go", "TestCLIInterruptOneShotReplicaStatus"],
  [
    ["REQ-48", "REQ-50"],
    "internal/management/unseen_linux_test.go",
    "TestManagementUnseenPreviousReaderRefusesWithoutChangingState",
  ],
  [
    ["REQ-48", "REQ-50"],
    "internal/management/unseen_linux_test.go",
    "TestManagementUnseenPredecessorRequiresExecutionProof",
  ],
  [
    ["REQ-50"],
    "internal/management/http_linux_test.go",
    "TestManagementHTTPSConsumerEnrollmentPreviewReportsAndRoles",
  ],
  [["REQ-50", "REQ-51"], "scripts/check-container.py", "test_explicit_installation"],
  [["REQ-50"], "scripts/check-container.py", "test_cached_start_upgrade_stop_and_rollback"],
  [
    ["REQ-27", "REQ-29", "REQ-53"],
    "internal/upload/scale_linux_test.go",
    "TestExternalScaleCountsConcurrentWritersPerPhase",
  ],
  [
    ["REQ-19", "REQ-44"],
    "internal/peer/peer_linux_test.go",
    "TestPeerCompleteJournalNoSpaceReopensWithoutFalseAck",
  ],
  [
    ["REQ-19", "REQ-44", "REQ-53"],
    "internal/peer/ack_capacity_linux_test.go",
    "TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck",
  ],
  [
    ["REQ-44", "REQ-48"],
    "internal/peer/ack_capacity_linux_test.go",
    "TestPeerCapacityResponsesKeepProtocolAndDenialDistinct",
  ],
  [
    ["REQ-19", "REQ-27", "REQ-29"],
    "internal/upload/queue_handoff_linux_test.go",
    "TestQueueSIGKILLHandoffAndReplay",
  ],
  [
    ["REQ-49"],
    "scripts/browser/check.mjs",
    "operation journal keeps keyboard focus across receipt and tab updates in both languages",
  ],
  [
    ["REQ-15", "REQ-24", "REQ-25", "REQ-40"],
    "internal/peer/peer_linux_test.go",
    "TestAsynchronousBridgeOnlyTransferAndRestore",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-24", "REQ-40"],
    "internal/worker/offline_resume_linux_test.go",
    "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/control/offline_window_linux_test.go",
    "TestSignedDomainOfflineWindow",
  ],
  [
    ["REQ-17", "REQ-18"],
    "internal/control/offline_window_linux_test.go",
    "TestDomainOfflineWindowCacheAndRenewal",
  ],
  [
    ["REQ-18", "REQ-50"],
    "internal/control/offline_window_linux_test.go",
    "TestDomainOfflineWindowPreservesLegacyEncoding",
  ],
  [
    ["REQ-18"],
    "internal/control/offline_window_linux_test.go",
    "TestDomainOfflineWindowRestrictsCommands",
  ],
  [
    ["REQ-18"],
    "internal/control/offline_window_linux_test.go",
    "TestDomainOfflineWindowStillRequiresFullIngressGrant",
  ],
  [
    ["REQ-18", "REQ-37"],
    "internal/management/domain_offline_linux_test.go",
    "TestManagementDomainPolicyShowsIndependentOfflineWindow",
  ],
  [
    ["REQ-18", "REQ-45"],
    "internal/management/domain_offline_linux_test.go",
    "TestManagementDomainDeadlineBoundsCommandsAndPreservesAcks",
  ],
  [
    ["REQ-18", "REQ-19", "REQ-45"],
    "internal/management/domain_offline_linux_test.go",
    "TestManagementDomainDeadlineDuringCommandPublication",
  ],
  [
    ["REQ-18"],
    "internal/management/domain_offline_linux_test.go",
    "TestManagementRetentionPlanObeysTargetDomainDeadline",
  ],
  [
    ["REQ-18", "REQ-19"],
    "internal/worker/domain_jobs_linux_test.go",
    "TestDomainExpiryPreservesDiscoveryAndAttempts",
  ],
  [
    ["REQ-18", "REQ-24"],
    "internal/worker/domain_jobs_linux_test.go",
    "TestExpiredDomainDiscoveryKeepsUnknownScopeDenied",
  ],
  [
    ["REQ-18", "REQ-27"],
    "internal/worker/domain_jobs_linux_test.go",
    "TestDomainExpiryPreservesUploadPlanAndPin",
  ],
  [
    ["REQ-18", "REQ-27"],
    "internal/worker/domain_jobs_linux_test.go",
    "TestDomainExpiryBoundsExternalAuditEvidence",
  ],
  [
    ["REQ-18"],
    "internal/worker/domain_transfer_linux_test.go",
    "TestPeerAndAttemptDeadlinesUseTheSelectedDomain",
  ],
  [
    ["REQ-18", "REQ-24"],
    "internal/worker/domain_transfer_linux_test.go",
    "TestReceiverDomainRenewalLetsTheOriginalPushRetry",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19"],
    "internal/worker/offline_domains_linux_test.go",
    "TestWorkerOfflineDomainExpiryKeepsQueuedPushAndIndependentRestore",
  ],
  [
    ["REQ-45", "REQ-48"],
    "internal/worker/command_pressure_linux_test.go",
    "TestWorkerPauseCompletesThroughBusyManagementAPI",
  ],
  [
    ["REQ-11", "REQ-22", "REQ-31", "REQ-32", "REQ-33"],
    "internal/generation/maintenance_restore_linux_test.go",
    "TestMaintenancePreservesSharedPayloadDuringActiveRestore",
  ],
  [
    ["REQ-34", "REQ-35"],
    "cmd/outpost/loss_scope_linux_test.go",
    "TestCLIReplicaLossAcrossMaterializedHolders",
  ],
  [
    ["REQ-42", "REQ-43"],
    "internal/telemetry/outbox_space_linux_test.go",
    "TestTelemetryFullTmpfsReopensWithoutFalseAck",
  ],
  [
    ["REQ-05", "REQ-09", "REQ-53"],
    "internal/sourceagent/asymmetric_linux_test.go",
    "TestAsymmetricTargetBodyAccounting",
  ],
  [
    ["REQ-05", "REQ-09", "REQ-53"],
    "internal/sourceagent/asymmetric_scale_linux_test.go",
    "TestAsymmetricTargetBodyLimits",
  ],
  [
    ["REQ-09", "REQ-53"],
    "internal/sourceagent/ingress_at03_linux_test.go",
    "TestIngressAT03RecoveryProgress",
  ],
  [
    ["REQ-35"],
    "internal/generation/recorded_media_linux_test.go",
    "TestRecordedMediaSurvivesRepairGCAndIndexRecovery",
  ],
  [
    ["REQ-35"],
    "internal/generation/recorded_media_linux_test.go",
    "TestRecordedMediaCombinesHistoryByDetectionTime",
  ],
  [
    ["REQ-15", "REQ-35"],
    "internal/worker/recorded_damage_linux_test.go",
    "TestWorkerReplicaMediaStatusIsScopedAndReadOnly",
  ],
  [
    ["REQ-35", "REQ-37", "REQ-49"],
    "cmd/outpost/replica_conflict_linux_test.go",
    "TestCLIReplicaMediaStatusRestrictsScopeAndOutput",
  ],
  [
    ["REQ-06", "REQ-14", "REQ-15", "REQ-16", "REQ-25", "REQ-29"],
    "internal/worker/placement_recording_linux_test.go",
    "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement",
  ],
  [
    ["REQ-17", "REQ-18", "REQ-19", "REQ-40"],
    "internal/worker/offline_process_linux_test.go",
    "TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore",
  ],
  [
    ["REQ-32", "REQ-33"],
    "internal/generation/receiving_retention_linux_test.go",
    "TestMaintenanceProtectsActiveReceiveAcrossRestart",
  ],
  [
    ["REQ-15", "REQ-29", "REQ-33"],
    "internal/worker/external_pins_linux_test.go",
    "TestExternalPinsRetainIndependentTargetsAfterRestart",
  ],
  [
    ["REQ-15", "REQ-33", "REQ-37"],
    "cmd/outpost/external_pins_linux_test.go",
    "TestCLIExternalPinsRequiresSpecificPermittedTarget",
  ],
  [
    ["REQ-44"],
    "internal/capture/btrfs_budget_linux_test.go",
    "TestNativeBtrfsCapacityLegacyProfile",
  ],
  [
    ["REQ-04", "REQ-44"],
    "internal/capture/btrfs_budget_linux_test.go",
    "TestNativeBtrfsCapacityMeasuredThresholds",
  ],
  [
    ["REQ-44"],
    "internal/capture/btrfs_budget_linux_test.go",
    "TestNativeBtrfsCapacityOverflowFailsClosed",
  ],
  [
    ["REQ-44", "REQ-48"],
    "internal/capture/btrfs_budget_linux_test.go",
    "TestNativeBtrfsCapacityRejectsInvalidUsage",
  ],
  [
    ["REQ-44", "REQ-49"],
    "internal/capture/btrfs_qgroup_linux_test.go",
    "TestNativeQuotaAccountingUnavailable",
  ],
  [["REQ-44"], "internal/capture/btrfs_qgroup_linux_test.go", "TestNativeQuotaTreeRequest"],
  [
    ["REQ-44", "REQ-48"],
    "internal/capture/btrfs_qgroup_linux_test.go",
    "TestNativeQuotaTreeResponse",
  ],
  [
    ["REQ-02", "REQ-04", "REQ-44"],
    "internal/capture/btrfs_measured_integration_linux_test.go",
    "TestNativeBtrfsMeasuredBudgetAndReplay",
  ],
  [
    ["REQ-44", "REQ-48", "REQ-49"],
    "cmd/outpost/btrfs_capacity_linux_test.go",
    "TestCLINativeBtrfsCapacityRejectsAmbiguousAndInvalidRequests",
  ],
  [
    ["REQ-39"],
    "internal/volume/transition_linux_test.go",
    "TestColdVolumeCopyRecoversBothCheckpoints",
  ],
  [
    ["REQ-39"],
    "internal/volume/tmpfs_linux_test.go",
    "TestFencedVolumeRejectsTmpfsBeforeEnrollment",
  ],
  [
    ["REQ-39"],
    "internal/volume/transition_linux_test.go",
    "TestFencedVolumeRetiresBeforeActivationAndPreservesCopy",
  ],
  [["REQ-39", "REQ-51"], "internal/worker/vm_unlock_linux_test.go", "TestVMUnlockFixture"],
  [
    ["REQ-35"],
    "internal/upload/planning_cache_linux_test.go",
    "TestMultipartPlanningResumesAfterDurableObjectWithoutRereadingIt",
  ],
  [
    ["REQ-35"],
    "internal/generation/read_damage_linux_test.go",
    "TestReadObjectRevokesSharedPublications",
  ],
  [
    ["REQ-35"],
    "internal/generation/read_damage_linux_test.go",
    "TestReadObjectIgnoresUnconfirmedDamage",
  ],
  [
    ["REQ-35"],
    "internal/generation/maintenance_damage_linux_test.go",
    "TestMaintenanceRevokesSharedPublications",
  ],
  [["REQ-49"], "cmd/outpost/help_linux_test.go", "TestHelpExplainsFirstStep"],
  [["REQ-49"], "cmd/outpost-kit/help_linux_test.go", "TestKitHelpExplainsFirstStep"],
  [
    ["REQ-05", "REQ-22", "REQ-25"],
    "internal/ingress/coverage_base_linux_test.go",
    "TestIngressCoverageRequiresIntactPinnedBase",
  ],
  [["REQ-36"], "cmd/outpost-kit/main_linux_test.go", "TestKitRejectsRepeatedVersion"],
  [["REQ-44"], "internal/diskbudget/budget_linux_test.go", "TestBudgetFreeSpaceBtrfs"],
  [
    ["REQ-23", "REQ-24", "REQ-34"],
    "internal/worker/observation_window_linux_test.go",
    "TestObservationPollingCreditsOnlyLocalProgressPerGrant",
  ],
  [
    ["REQ-22"],
    "internal/generation/batch_linux_test.go",
    "TestBatchedReceptionReusesOnlyWrittenCheckpointBytes",
  ],
  [
    ["REQ-22"],
    "internal/generation/batch_linux_test.go",
    "TestBatchedReceptionDiscardsUnusableCheckpoint",
  ],
  [
    ["REQ-22", "REQ-44"],
    "internal/generation/batch_linux_test.go",
    "TestVerificationCacheOwnershipAndBounds",
  ],
  [
    ["REQ-36", "REQ-44"],
    "internal/recovery/admission_linux_test.go",
    "TestRecoveryAdmissionInodeMode",
  ],
  [
    ["REQ-36", "REQ-44"],
    "internal/recovery/admission_linux_test.go",
    "TestRecoveryAdmissionBtrfsSpace",
  ],
  [
    ["REQ-02"],
    "internal/capture/prepared_linux_test.go",
    "TestPreparedExportBindsBtrfsMethodToSnapshotOrigin",
  ],
  [["REQ-05"], "internal/storage/body_budget_test.go", "TestHTTPBodyBudgetPrioritizesReadyIngress"],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_console.py",
    "test_setup_accepts_only_the_reviewed_source_and_receiver",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_console.py",
    "test_setup_bounds_labels_and_requires_canonical_mib",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_console.py",
    "test_setup_escapes_tree_and_includes_form_fields",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_console.py",
    "test_only_selected_profile_runs_and_each_capture_needs_fresh_confirmation",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_console.py",
    "test_changed_bootstrap_cannot_reuse_a_reviewed_profile",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_console.py",
    "test_reopening_never_resumes_without_confirmation",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_console.py",
    "test_resume_rejects_same_sequence_with_different_generation",
  ],
  [["REQ-37"], "scripts/test_source_console.py", "test_resume_rejects_unexpected_next_sequence"],
  [
    ["REQ-37"],
    "scripts/test_source_console.py",
    "test_unconfirmed_completion_does_not_create_history_on_restart",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_console.py",
    "test_http_renders_escaped_choices_and_only_accepts_same_origin_current_form",
  ],
  [
    ["REQ-19", "REQ-36", "REQ-37"],
    "internal/sourceagent/console_process_linux_test.go",
    "TestSourceConsoleScheduleProcessRestoresBothGenerations",
  ],
  [
    ["REQ-19"],
    "cmd/outpost/schedule_pass_linux_test.go",
    "TestCLISourceSchedulePassRequiresPrivateInputsOnly",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassRejectsManualIntentAndHead",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassFailureBeforeIntentAndLoopOwnership",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_pass_requires_an_explicit_identifier_before_cli_access",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_no_progress_preserves_previous_pass_but_new_progress_must_match",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_successor_requires_explicit_approval_even_for_pass_preflight",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_checkpoint_publish_sync_failure_leaves_one_link_and_retry_syncs_again",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_checkpoint_requires_atomic_noreplace_support",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_paused_after_commit_offers_only_reconciliation_before_new_work",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_crash_before_admission_never_adopts_another_pass_or_completed_head",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassRejectsStaleInputsAndReplayedHead",
  ],
  [
    ["REQ-05", "REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassResumesOnlyReviewedPendingOperation",
  ],
  [
    ["REQ-05", "REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassPreservesReplacementAndReconcilesCommittedHead",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/schedule_pass_linux_test.go",
    "TestSourceSchedulePassWaitsForCaptureLeaseWithoutRecordingRetry",
  ],
  [
    ["REQ-15", "REQ-18"],
    "scripts/test_source_control.py",
    "test_changed_bytes_block_across_restart_and_outage_until_exact_match",
  ],
  [
    ["REQ-15"],
    "scripts/test_source_control.py",
    "test_rejects_redirect_denial_tls_failure_and_local_policy_drift",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_control.py",
    "test_backup_rechecks_after_page_load_and_outage_preserves_autonomy",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_control.py",
    "test_domain_deadline_is_exclusive_online_and_offline",
  ],
  [
    ["REQ-18"],
    "scripts/test_source_control.py",
    "test_rejects_bad_domain_windows_and_ambiguous_trust",
  ],
  [
    ["REQ-37"],
    "scripts/test_source_schedule_agent.py",
    "test_schedule_owned_is_explicit_and_never_part_of_manual_capture",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_schedule_absence_is_distinct_from_an_invalid_or_unreadable_schedule",
  ],
  [
    ["REQ-15"],
    "scripts/test_source_schedule_agent.py",
    "test_validate_config_and_reject_relay_or_foreign_state",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_initial_pass_and_set_use_private_inputs_and_explicit_zero",
  ],
  [
    ["REQ-19", "REQ-49"],
    "scripts/test_source_schedule_agent.py",
    "test_pause_uses_only_schedule_control_and_accepts_a_late_commit",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_pause_rejects_another_profile_or_a_different_committed_plan",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_pending_requires_resumable_direct_operation_and_matches_the_pass",
  ],
  [
    ["REQ-19", "REQ-23"],
    "scripts/test_source_schedule_agent.py",
    "test_checkpoint_recovery_preserves_original_readback_and_refuses_replacement",
  ],
  [
    ["REQ-23"],
    "scripts/test_source_schedule_agent.py",
    "test_bad_checkpoint_scope_copy_or_gap_cannot_create_history",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_lagging_schedule_requires_a_reconciliation_only_pass",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_agent.py",
    "test_pass_rechecks_result_and_cleans_up_temporary_input_on_failure",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_schedule_review_is_explicit_paused_and_replay_safe",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_first_capture_now_is_optional_and_only_valid_on_explicit_enable",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_delayed_enable_after_crash_does_not_claim_foreign_progress",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_source_schedule_console.py",
    "test_unknown_configuration_reply_uses_signed_readback_on_restart",
  ],
  [
    ["REQ-15", "REQ-18", "REQ-37"],
    "scripts/test_source_schedule_console.py",
    "test_due_pass_requires_matching_policy_and_local_ownership",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_source_schedule_console.py",
    "test_durable_head_before_schedule_reconciles_without_a_new_capture",
  ],
  [
    ["REQ-19", "REQ-23", "REQ-37"],
    "scripts/test_source_schedule_console.py",
    "test_committed_schedule_survives_lost_reply_and_preserves_receipt_time",
  ],
  [
    ["REQ-19", "REQ-49"],
    "scripts/test_source_schedule_console.py",
    "test_pause_joins_before_resuming_the_same_operation",
  ],
  [
    ["REQ-19", "REQ-37"],
    "scripts/test_source_schedule_console.py",
    "test_absent_or_foreign_scheduler_and_unobserved_successors_block",
  ],
  [
    ["REQ-19"],
    "scripts/test_source_schedule_console.py",
    "test_child_failure_without_durable_attempt_cannot_busy_loop",
  ],
  [["REQ-49"], "scripts/test_source_schedule_ui.py", "test_manual_without_schedule_module"],
  [
    ["REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_create_off_by_default_keeps_manual_start",
  ],
  [
    ["REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_paused_requires_separate_enable_and_explains_pending_job",
  ],
  [["REQ-49"], "scripts/test_source_schedule_ui.py", "test_immediate_first_backup_requires_opt_in"],
  [
    ["REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_no_immediate_start_for_pending_job_or_other_phases",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_active_only_pauses_and_shows_utc_times",
  ],
  [
    ["REQ-37", "REQ-49"],
    "scripts/test_source_schedule_ui.py",
    "test_stopping_and_blocked_have_no_actions",
  ],
  [["REQ-49"], "scripts/test_source_schedule_ui.py", "test_policy_mismatch_disables_all_but_pause"],
  [
    ["REQ-36", "REQ-49"],
    "internal/filekit/cancel_publication_linux_test.go",
    "TestRestoreCancellationBeforePublication",
  ],
  [
    ["REQ-50", "REQ-51"],
    "cmd/outpost/preindex_resume_linux_test.go",
    "TestSelectedCLIResumesHistoricalMigration",
  ],
  [
    ["REQ-25"],
    "internal/worker/ingress_linux_test.go",
    "TestWorkerFinishesRelayedCaptureOfflineAfterRestart",
  ],
  [
    ["REQ-47", "REQ-51"],
    "scripts/check-downloaded-install.py",
    "test_downloaded_candidate_verification",
  ],
  [
    ["REQ-05", "REQ-25"],
    "internal/sourceagent/asymmetric_pull_linux_test.go",
    "TestAsymmetricFollowerRequestTiming",
  ],
  [["REQ-43"], "cmd/outpost-kit/audit_linux_test.go", "TestKitRestoreAuditKeepsRecoveryContract"],
  [["REQ-43"], "cmd/outpost-kit/audit_linux_test.go", "TestKitRestoreAuditBeforeOwnerAndReplay"],
  [["REQ-43"], "cmd/outpost-kit/audit_linux_test.go", "TestKitRestoreAuditRequiresCompleteFlags"],
  [["REQ-43"], "cmd/outpost-kit/audit_linux_test.go", "TestKitRestoreAuditDisjointBeforeEffects"],
  [["REQ-43"], "cmd/outpost-kit/audit_linux_test.go", "TestKitRestoreAuditExitCodes"],
  [
    ["REQ-43"],
    "internal/recoveryaudit/journal_linux_test.go",
    "TestJournalAdmitsOnlyDefinedRecoveryRecords",
  ],
  [
    ["REQ-05"],
    "internal/storage/body_priority_test.go",
    "TestHTTPBodyBudgetIngressResponseSharesSchedule",
  ],
  [
    ["REQ-05"],
    "internal/storage/body_priority_test.go",
    "TestHTTPBodyBudgetIngressResponseCancellation",
  ],
  [
    ["REQ-05"],
    "internal/ingress/capture_priority_linux_test.go",
    "TestAdmittedCaptureBodyPrecedesWaitingReplication",
  ],
  [
    ["REQ-05"],
    "internal/ingress/capture_priority_linux_test.go",
    "TestCaptureReceivePriorityRequiresCurrentSlot",
  ],
  [["REQ-26"], "internal/worker/peer_resume_linux_test.go", "TestPeerJobRetryDelay"],
  [
    ["REQ-18", "REQ-19", "REQ-26", "REQ-40"],
    "internal/worker/peer_resume_linux_test.go",
    "TestWorkerPeerPushResumesAfterReceiverPause",
  ],
  [
    ["REQ-25", "REQ-40"],
    "internal/worker/discovery_pause_linux_test.go",
    "TestWorkerDiscoveryPauseRetainsOnlyAuthorizedRoutes",
  ],
  [
    ["REQ-19", "REQ-23", "REQ-37", "REQ-45"],
    "internal/worker/retry_linux_test.go",
    "TestWorkerUploadBlockedCauseFollowsCurrentAttempt",
  ],
  [
    ["REQ-37"],
    "internal/worker/retry_linux_test.go",
    "TestWorkerLocalRetryRecoversQueueCommitAndDoesNotRepeat",
  ],
  [
    ["REQ-37"],
    "scripts/browser/check.mjs",
    "bounded table pages preserve measured unknown progress",
  ],
  [
    ["REQ-26", "REQ-37"],
    "scripts/browser/check.mjs",
    "authenticated coverage retains original report age and unknown space",
  ],
  [
    ["REQ-19", "REQ-33", "REQ-40", "REQ-48"],
    "internal/peer/cleanup_linux_test.go",
    "TestRetryCleanupPull",
  ],
  [["REQ-19", "REQ-33"], "internal/peer/cleanup_linux_test.go", "TestRetryCleanupPush"],
  [
    ["REQ-18", "REQ-19", "REQ-40"],
    "internal/worker/peer_cleanup_linux_test.go",
    "TestWorkerPullRetriesOnlyPendingLeaseAfterRestart",
  ],
  [
    ["REQ-19", "REQ-53"],
    "internal/sourceagent/operational_follower_linux_test.go",
    "TestFollowerCompletionWaitsForLeaseRelease",
  ],
  [
    ["REQ-05", "REQ-53"],
    "internal/sourceagent/asymmetric_linux_test.go",
    "TestAsymmetricProviderReleaseTiming",
  ],
  [
    ["REQ-04", "REQ-05", "REQ-42"],
    "internal/sourceagent/asymmetric_linux_test.go",
    "TestAsymmetricReplicaPublicationTimes",
  ],
  [
    ["REQ-22", "REQ-25"],
    "internal/generation/publication_observer_linux_test.go",
    "TestReplicaPublicationObserver",
  ],
  [
    ["REQ-22", "REQ-25", "REQ-31"],
    "internal/generation/crash_linux_test.go",
    "TestReplicaSIGKILLMissingDependencyBlocksPublication",
  ],
  [
    ["REQ-05"],
    "internal/sourceagent/parallel_check_linux_test.go",
    "TestParallelCheckWaitsForBothReceivers",
  ],
  [
    ["REQ-05"],
    "internal/sourceagent/parallel_receipt_linux_test.go",
    "TestParallelIngressRetainsPrimaryReceiptWhileCompanionPublishes",
  ],
  [
    ["REQ-05", "REQ-25"],
    "internal/sourceagent/parallel_linux_test.go",
    "TestSourcePairedReusesCompanionAfterInterruptedForwarding",
  ],
  [
    ["REQ-25"],
    "internal/sourceagent/sealed_replacement_linux_test.go",
    "TestSourceSealedReceiverReplacementAndReclaimsSlot",
  ],
  [
    ["REQ-19", "REQ-27"],
    "internal/storage/traffic_linux_test.go",
    "TestConditionalAdmissionSeparatesReadAndWriteTimeouts",
  ],
  [["REQ-19"], "internal/storage/http_test.go", "TestProtocolRetriesAndLostReply"],
  [
    ["REQ-19"],
    "internal/storage/move_http_linux_test.go",
    "TestWebDAVMoveLostRepliesResumeOwnedStage",
  ],
  [
    ["REQ-19", "REQ-28"],
    "internal/storage/http_test.go",
    "TestUncertainCreateRefusesUnverifiedReadback",
  ],
  [
    ["REQ-19", "REQ-42", "REQ-53"],
    "internal/storage/traffic_linux_test.go",
    "TestHTTPMeterCountsOnlyVerifiedMissRetries",
  ],
  [["REQ-01", "REQ-51"], "scripts/test_sbom.py", "test_native_and_cross_generated_inventories"],
  [["REQ-51"], "scripts/test_sbom.py", "test_build_identity_and_settings"],
  [["REQ-01", "REQ-51"], "scripts/test_sbom.py", "test_no_replaced_empty_or_duplicated_modules"],
  [
    ["REQ-01", "REQ-51"],
    "scripts/test_sbom.py",
    "test_exact_library_and_standard_library_inventory",
  ],
  [["REQ-51"], "scripts/test_sbom.py", "test_application_revision_and_cli"],
  [["REQ-51"], "scripts/test_sbom.py", "test_purls_must_agree_before_architecture_correction"],
  [
    ["REQ-34", "REQ-35"],
    "internal/generation/integrity_linux_test.go",
    "TestRecordedRecheckRequiresPublicationAndClearedDamage",
  ],
  [
    ["REQ-34", "REQ-35"],
    "internal/worker/shared_recheck_linux_test.go",
    "TestScheduledScrubRechecksSharedRepairWithoutOldDonor",
  ],
  [
    ["REQ-19", "REQ-22"],
    "internal/ingress/registry_journal_linux_test.go",
    "TestRegistryJournalRestoresExactIntentAndReceiptAfterLoss",
  ],
  [
    ["REQ-19", "REQ-43", "REQ-49"],
    "internal/management/command_retry_linux_test.go",
    "TestOperatorRetryKeepsSinglePauseReceipt",
  ],
  [
    ["REQ-03", "REQ-53"],
    "internal/sourceagent/operational_metadata_linux_test.go",
    "TestOperationalMetadataRejectsDrift",
  ],
  [
    ["REQ-22", "REQ-33"],
    "internal/generation/maintenance_receiving_replay_linux_test.go",
    "TestMaintenanceReplayPreservesReceivingDependencies",
  ],
  [
    ["REQ-50"],
    "internal/generation/preindex_writer_linux_test.go",
    "TestPreIndexWriterMigrationAndRollback",
  ],
  [
    ["REQ-50"],
    "internal/generation/index_migration_restore_linux_test.go",
    "TestIndexMigrationSIGKILLRestoresBothFileKits",
  ],
  [
    ["REQ-02", "REQ-04", "REQ-05", "REQ-44", "REQ-53"],
    "internal/sourceagent/btrfs_pressure_linux_test.go",
    "TestBtrfsReceiverOutageRetainsMeasuredSnapshot",
  ],
  [
    ["REQ-04", "REQ-39"],
    "internal/sourceagent/btrfs_pressure_linux_test.go",
    "TestPressureBootAndMetadataRequireOneGuestProfile",
  ],
  [
    ["REQ-04", "REQ-53"],
    "scripts/test_guest_evidence.py",
    "test_btrfs_pressure_binds_growth_to_held_snapshot_and_release",
  ],
  [
    ["REQ-04", "REQ-39"],
    "scripts/test_guest_storage.py",
    "test_btrfs_pressure_isolated_profile_and_numeric_transcript",
  ],
  [
    ["REQ-50"],
    "cmd/outpost/main_linux_test.go",
    "TestCLIConfigSigningAndNoOverwriteWithUnicodePaths",
  ],
  [
    ["REQ-50"],
    "internal/generation/index_migration_linux_test.go",
    "TestIndexMigrationSIGKILLBeforeSwitchKeepsOldState",
  ],
  [["REQ-53"], "internal/upload/worker_usage_linux_test.go", "TestUploadWorkerUsage"],
  [
    ["REQ-09", "REQ-53"],
    "internal/sourceagent/ingress_block_history_linux_test.go",
    "TestIngressAT03RetainedBlockMeasurements",
  ],
  [
    ["REQ-09", "REQ-53"],
    "internal/sourceagent/ingress_blocks_fixture_linux_test.go",
    "TestIngressBlockHistoryFollowsSixGenerations",
  ],
  [
    ["REQ-09", "REQ-53"],
    "internal/sourceagent/ingress_blocks_linux_test.go",
    "TestIngressBlockDelta",
  ],
  [
    ["REQ-09"],
    "internal/sourceagent/ingress_descriptor_linux_test.go",
    "TestIngressReadDescriptorVerifiesMetadataWithoutPayload",
  ],
  [
    ["REQ-04", "REQ-39"],
    "scripts/test_guest_storage.py",
    "test_btrfs_lifecycle_requires_the_exact_guest_tools",
  ],
  [
    ["REQ-04", "REQ-39"],
    "scripts/test_guest_evidence.py",
    "test_btrfs_lifecycle_binds_each_result_to_its_step_and_boot",
  ],
  [
    ["REQ-30"],
    "internal/storage/archive_window_linux_test.go",
    "TestArchiveMinimumWindowUsesExactDeadline",
  ],
  [
    ["REQ-04", "REQ-05", "REQ-44"],
    "internal/sourceagent/all_capacity_linux_test.go",
    "TestSourceScheduleAllIngressCapacityBlocked",
  ],
  [
    ["REQ-41", "REQ-50", "REQ-51"],
    "cmd/outpost/prior_holder_linux_test.go",
    "TestPriorOfflineHolderCatchesUpWithSelectedCLI",
  ],
  [["REQ-53"], "internal/upload/scale_capacity_cases_linux_test.go", "TestExternalScaleCapacity"],
  [
    ["REQ-36", "REQ-53"],
    "internal/upload/scale_capacity_linux_test.go",
    "TestExternalScaleRecoverySlots",
  ],
  [
    ["REQ-24", "REQ-29", "REQ-53"],
    "internal/upload/scale_history_linux_test.go",
    "TestExternalScaleHistory",
  ],
  [
    ["REQ-44", "REQ-53"],
    "internal/sourceagent/operational_scale_linux_test.go",
    "TestOperationalHolderAdmission",
  ],
  [
    ["REQ-19"],
    "internal/sourceagent/operational_profile_linux_test.go",
    "TestOperationalRetryScope",
  ],
  [
    [
      "REQ-02",
      "REQ-03",
      "REQ-05",
      "REQ-10",
      "REQ-19",
      "REQ-20",
      "REQ-22",
      "REQ-24",
      "REQ-26",
      "REQ-33",
      "REQ-36",
      "REQ-44",
      "REQ-53",
    ],
    "internal/sourceagent/operational_scale_linux_test.go",
    "TestOperationalMixedPreparedHistory",
  ],
  [
    ["REQ-44", "REQ-53"],
    "internal/sourceagent/operational_scale_linux_test.go",
    "TestOperationalScaleReserve",
  ],
  [
    ["REQ-10", "REQ-20", "REQ-36"],
    "internal/sourceagent/operational_kit_linux_test.go",
    "TestOperationalKitRejectsAmbiguousMixedSelection",
  ],
  [
    ["REQ-33"],
    "internal/sourceagent/operational_retention_linux_test.go",
    "TestOperationalRetirementWindow",
  ],
  [
    ["REQ-02", "REQ-53"],
    "internal/sourceagent/operational_payload_linux_test.go",
    "TestOperationalPayloadPatchAndCancellation",
  ],
  [
    ["REQ-27", "REQ-29", "REQ-53"],
    "internal/upload/upload_linux_test.go",
    "TestThreeIndependentAccountsAndRestrictedHolder",
  ],
  [
    ["REQ-31", "REQ-44"],
    "internal/peer/publication_capacity_linux_test.go",
    "TestPeerPublicationCapacityBeforeObjects",
  ],
  [
    ["REQ-44"],
    "internal/peer/publication_capacity_linux_test.go",
    "TestPeerCatalogCapacityOnBeginFailure",
  ],
  [["REQ-44"], "internal/peer/publication_capacity_linux_test.go", "TestPeerCatalogCapacityWire"],
  [
    ["REQ-31", "REQ-44"],
    "internal/worker/peer_capacity_linux_test.go",
    "TestPeerCapacityShortfallSurvivesReopenAndClearsAfterRetry",
  ],
  [
    ["REQ-44"],
    "internal/worker/peer_capacity_record_linux_test.go",
    "TestPeerCapacityDiagnosticRequiresCurrentSignedAttempt",
  ],
  [
    ["REQ-50", "REQ-51"],
    "cmd/outpost/prior_writer_linux_test.go",
    "TestPriorWriterCompleteReplicaRestoresWithSelectedCLI",
  ],
  [
    ["REQ-35"],
    "internal/generation/maintenance_damage_linux_test.go",
    "TestMaintenanceRejectsUnreadableObjectDirectoryWithoutDamage",
  ],
  [
    ["REQ-42", "REQ-43"],
    "internal/worker/telemetry_snapshot_linux_test.go",
    "TestWorkerTelemetryLatestCompleteSnapshotAge",
  ],
  [
    ["REQ-42"],
    "internal/worker/telemetry_snapshot_linux_test.go",
    "TestWorkerTelemetrySnapshotProfilePreservesQueueOnReopen",
  ],
  [
    ["REQ-42"],
    "internal/worker/telemetry_snapshot_linux_test.go",
    "TestWorkerTelemetrySnapshotFitsFullExternalPage",
  ],
  [
    ["REQ-42"],
    "internal/peer/object_attempt_traffic_linux_test.go",
    "TestPeerObjectTrafficRetriesUnderMTLS",
  ],
  [
    ["REQ-42"],
    "internal/peer/object_attempt_traffic_linux_test.go",
    "TestPeerObjectTrafficReplayAndPartialRead",
  ],
  [
    ["REQ-42"],
    "internal/peer/object_attempt_traffic_linux_test.go",
    "TestPeerObjectTrafficConcurrentCloseAndOverflow",
  ],
  [
    ["REQ-42"],
    "internal/peer/object_attempt_traffic_linux_test.go",
    "TestPeerObjectTrafficExcludesRepair",
  ],
  [["REQ-42"], "internal/telemetry/peer_metrics_test.go", "TestPeerAttemptMetricValidation"],
  [["REQ-42"], "internal/telemetry/peer_metrics_test.go", "TestPeerAttemptOTLPUnknownAndZero"],
  [["REQ-42"], "internal/telemetry/peer_metrics_test.go", "TestPeerAttemptOTLPFrameBounds"],
  [
    ["REQ-43"],
    "cmd/outpost/recovery_audit_cli_linux_test.go",
    "TestCLIRecoveryAuditRequiresCompleteFlags",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/recovery_audit_cli_linux_test.go",
    "TestCLIRecoveryAuditDetachedKitAndReplay",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/recovery_audit_cli_linux_test.go",
    "TestCLIRecoveryAuditWholeAndSelectedReplica",
  ],
  [
    ["REQ-43"],
    "internal/recoveryaudit/root_linux_test.go",
    "TestRecoveryAuditRootRejectsOverlapBeforeWrites",
  ],
  [
    ["REQ-43"],
    "internal/recoveryaudit/root_linux_test.go",
    "TestRecoveryAuditRootAllowsSiblingAndPinsHandle",
  ],
  [
    ["REQ-43"],
    "internal/recoveryaudit/root_linux_test.go",
    "TestRecoveryAuditRootRequiresPrivateDirectory",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/recovery_audit_linux_test.go",
    "TestRecoveryAuditAdmissionCancelAndInterruptedReplay",
  ],
  [
    ["REQ-43"],
    "cmd/outpost/recovery_audit_linux_test.go",
    "TestRecoveryAuditRefusesMissingOrAlteredRecord",
  ],
  [["REQ-42"], "internal/telemetry/publication_metrics_test.go", "TestPublicationMetricValidation"],
  [["REQ-42"], "internal/telemetry/publication_metrics_test.go", "TestPublicationMetricEncoding"],
  [
    ["REQ-42"],
    "internal/telemetry/publication_metrics_test.go",
    "TestPublicationMetricFrameBounds",
  ],
  [
    ["REQ-42"],
    "internal/worker/publication_observer_linux_test.go",
    "TestWorkerPublicationObserverScopeAndPressure",
  ],
  [
    ["REQ-42"],
    "internal/worker/publication_linux_test.go",
    "TestLocalPublicationKeepsFirstObservationAndTelemetryBudget",
  ],
  [
    ["REQ-42"],
    "internal/worker/publication_linux_test.go",
    "TestLocalPublicationRejectsWrongScopeAndAlteredTime",
  ],
  [
    ["REQ-42"],
    "internal/worker/publication_linux_test.go",
    "TestLocalPublicationMatchesExactCompleteGeneration",
  ],
  [
    ["REQ-42"],
    "internal/worker/publication_flow_linux_test.go",
    "TestWorkerLocalPublicationAfterPeerPushAndReopen",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_store_linux_test.go",
    "TestPeerAttemptBoundsAndUnknownTraffic",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_store_linux_test.go",
    "TestPeerAttemptSignedRouteReopen",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_store_linux_test.go",
    "TestPeerAttemptClockRollbackAndAdmission",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_flow_linux_test.go",
    "TestPeerAttemptOTLPAfterPushPullAndRevocation",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_observation_linux_test.go",
    "TestPeerAttemptFullQueueAndRetryIdentity",
  ],
  [
    ["REQ-42"],
    "internal/worker/peer_attempt_observation_linux_test.go",
    "TestPeerAttemptUnknownRateAndWideProduct",
  ],
  [
    [
      "REQ-02",
      "REQ-03",
      "REQ-05",
      "REQ-19",
      "REQ-20",
      "REQ-22",
      "REQ-24",
      "REQ-26",
      "REQ-33",
      "REQ-36",
      "REQ-44",
      "REQ-53",
    ],
    "internal/sourceagent/operational_profile_linux_test.go",
    "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance",
  ],
  [
    ["REQ-53"],
    "internal/sourceagent/operational_process_linux_test.go",
    "TestOperationalProcessUsageRejectsRegressionsAndKeepsLifetimePeaks",
  ],
  [
    ["REQ-53"],
    "internal/sourceagent/operational_storage_linux_test.go",
    "TestOperationalStorageCountsSharedReferencesAndUniqueInodes",
  ],
  [
    ["REQ-44", "REQ-53"],
    "internal/sourceagent/operational_kit_linux_test.go",
    "TestOperationalKitRejectsAliasedOrInvalidAllocation",
  ],
  [
    ["REQ-53"],
    "internal/sourceagent/prepared_application_linux_test.go",
    "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites",
  ],
  [
    ["REQ-53"],
    "internal/peer/offline_history_linux_test.go",
    "TestOfflineHistoryAcrossMaintenanceAndPolicyChange",
  ],
  [
    ["REQ-02", "REQ-04", "REQ-08", "REQ-36"],
    "internal/sourceagent/prepared_application_linux_test.go",
    "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites",
  ],
  [
    ["REQ-20", "REQ-22", "REQ-26", "REQ-33"],
    "internal/peer/offline_history_linux_test.go",
    "TestOfflineHistoryAcrossMaintenanceAndPolicyChange",
  ],
  [
    ["REQ-04", "REQ-05", "REQ-44", "REQ-53"],
    "internal/sourceagent/unavailable_active_linux_test.go",
    "TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable",
  ],
  [
    ["REQ-09", "REQ-11", "REQ-41", "REQ-46", "REQ-51"],
    "scripts/check-container.py",
    "test_independent_recovery_after_source_removal",
  ],
  [
    ["REQ-19", "REQ-22", "REQ-39"],
    "internal/worker/receipt_recovery_linux_test.go",
    "TestWorkerIngressVolumeLossBeforeReceipt",
  ],
  [
    ["REQ-39", "REQ-48"],
    "internal/ingress/http_linux_test.go",
    "TestIngressUnavailableVolumeIsNotAMissingObject",
  ],
  [
    ["REQ-44", "REQ-53"],
    "scripts/test_vm_evidence.py",
    "test_strict_reserve_before_disk_and_each_boot",
  ],
  [["REQ-44"], "scripts/test_vm_evidence.py", "test_gzip_trailer_counts_towards_limit"],
  [["REQ-53"], "scripts/test_vm_evidence.py", "test_writer_refuses_before_append"],
  [
    ["REQ-39", "REQ-53"],
    "scripts/test_vm_evidence.py",
    "test_optimized_controller_refuses_before_reading_host_state",
  ],
  [["REQ-39"], "scripts/test_vm_evidence.py", "test_all_phases_and_every_required_line"],
  [["REQ-39"], "scripts/test_vm_evidence.py", "test_only_exact_guest_diagnostics_before_boot"],
  [
    ["REQ-39"],
    "scripts/test_vm_evidence.py",
    "test_delayed_volume_requires_two_distinct_tests_in_order",
  ],
  [
    ["REQ-11", "REQ-44", "REQ-53"],
    "internal/filekit/maintenance_bytes_linux_test.go",
    "TestMaintenanceMeasuresUniqueObjectBytes",
  ],
  [
    ["REQ-33", "REQ-53"],
    "internal/filekit/maintenance_bytes_linux_test.go",
    "TestMaintenanceBytesRequireDurableGC",
  ],
  [
    ["REQ-04", "REQ-05", "REQ-42"],
    "internal/sourceagent/asymmetric_linux_test.go",
    "TestAsymmetricDeferredTimingScope",
  ],
  [
    ["REQ-13", "REQ-28"],
    "internal/upload/body_timeout_linux_test.go",
    "TestExternalPublicationReadbackTimeoutResumesBothProtocols",
  ],
  [
    ["REQ-10", "REQ-36"],
    "cmd/outpost/main_linux_test.go",
    "TestCLIRestoresMaterializedReplicaWithoutIndexOrSource",
  ],
  [
    ["REQ-10", "REQ-36", "REQ-43"],
    "cmd/outpost/external_recovery_linux_test.go",
    "TestCLIExternalRestoreReadsOnlySelectedCloudDependencies",
  ],
  [
    ["REQ-07"],
    "cmd/outpost/signing_key_linux_test.go",
    "TestCLISigningKeygenIndependentRolesAndNoOverwrite",
  ],
  [
    ["REQ-07"],
    "cmd/outpost/signing_key_linux_test.go",
    "TestCLISigningKeygenRejectsAmbiguousArgumentsAndUnsafeParents",
  ],
  [
    ["REQ-07", "REQ-52"],
    "cmd/outpost/cli_flow_linux_test.go",
    "TestCLIProcessSourceAndOutboundFollowerKeepIndependentHistory",
  ],
  [
    ["REQ-16"],
    "internal/management/config_routes_linux_test.go",
    "TestManagementPreviewRoutePermissions",
  ],
  [["REQ-27"], "internal/worker/cloud_linux_test.go", "TestWorkerPrefersAvailableUploadTarget"],
  [
    ["REQ-23", "REQ-37"],
    "internal/management/generation_coverage_linux_test.go",
    "TestManagementGenerationCoverageDistinguishesLaggingAndUnknownHolders",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-38"],
    "internal/management/generation_coverage_linux_test.go",
    "TestManagementGenerationCoverageHTTPSUsesAssignedScope",
  ],
  [
    ["REQ-23", "REQ-37"],
    "internal/management/generation_coverage_linux_test.go",
    "TestManagementGenerationCoverageBindsAuditToActivePolicy",
  ],
  [
    ["REQ-23"],
    "internal/management/generation_external_coverage_linux_test.go",
    "TestGenerationExternalCoverage",
  ],
  [
    ["REQ-23", "REQ-37", "REQ-49"],
    "scripts/browser/check.mjs",
    "owner checks generation coverage against all policy targets and rejects mismatched replies",
  ],
  [["REQ-39", "REQ-51"], "scripts/check-container.py", "test_current_clean_installation"],
  [
    ["REQ-39", "REQ-51"],
    "cmd/outpost/install_linux_test.go",
    "TestCLIBootstrapRequiresExplicitIsolatedPlan",
  ],
  [
    ["REQ-39"],
    "internal/worker/install_linux_test.go",
    "TestBootstrapPlanRejectsUntrustedInputsBeforeEnrollment",
  ],
  [
    ["REQ-39", "REQ-51"],
    "internal/worker/install_linux_test.go",
    "TestBootstrapEnrollmentRequiresUnchangedApprovedPlan",
  ],
  [
    ["REQ-39"],
    "internal/worker/install_linux_test.go",
    "TestBootstrapActivationPreservesEnrolledState",
  ],
  [
    ["REQ-41"],
    "internal/generation/catalog_upgrade_test.go",
    "TestCatalogUpgradeAuthenticatesFutureEnvelope",
  ],
  [
    ["REQ-41"],
    "internal/generation/catalog_upgrade_test.go",
    "TestCatalogUpgradeRejectsInvalidEnvelopes",
  ],
  [["REQ-41"], "internal/generation/catalog_upgrade_test.go", "TestCatalogUpgradeSizeLimit"],
  [
    ["REQ-41"],
    "internal/generation/disk_upgrade_linux_test.go",
    "TestDiskCatalogUpgradePreservesHistory",
  ],
  [
    ["REQ-41"],
    "internal/generation/disk_upgrade_linux_test.go",
    "TestDiskCatalogUpgradeBeforeDeferredDiagnosis",
  ],
  [
    ["REQ-41"],
    "internal/generation/disk_upgrade_linux_test.go",
    "TestDiskCatalogUpgradeBlocksUnindexedGC",
  ],
  [
    ["REQ-41"],
    "internal/generation/disk_upgrade_linux_test.go",
    "TestDiskInvalidFutureSignatureStillRecordsDamage",
  ],
  [
    ["REQ-41"],
    "internal/peer/upgrade_linux_test.go",
    "TestPeerNewerCatalogRequiresUpgradePreservesComplete",
  ],
  [
    ["REQ-41"],
    "internal/peer/upgrade_linux_test.go",
    "TestPeerUpgradeStatusRequiresExactCatalogResponse",
  ],
  [
    ["REQ-41"],
    "internal/worker/catalog_upgrade_linux_test.go",
    "TestWorkerCatalogUpgradeBlocksUntilExplicitRetry",
  ],
  [
    ["REQ-41"],
    "internal/ingress/catalog_upgrade_linux_test.go",
    "TestIngressFutureCatalogCannotCompleteOrFenceSession",
  ],
  [["REQ-41"], "cmd/outpost/main_linux_test.go", "TestCLIStableErrorsDoNotExposeSensitivePaths"],
  [
    ["REQ-13", "REQ-22", "REQ-34", "REQ-53"],
    "internal/generation/receive_catalog_linux_test.go",
    "TestReceiveBatchCatalogBoundaries",
  ],
  [
    ["REQ-13", "REQ-22"],
    "internal/generation/receive_catalog_linux_test.go",
    "TestReceiveCatalogRequiresExactBinding",
  ],
  [
    ["REQ-53"],
    "internal/sourceagent/ingress_timing_linux_test.go",
    "TestIngressAT03HTTPHandlerTiming",
  ],
  [
    ["REQ-07", "REQ-38"],
    "internal/worker/namespace_credentials_linux_test.go",
    "TestBootstrapSameEndpointSeparatesNamespaceCredentials",
  ],
  [
    ["REQ-20", "REQ-21", "REQ-48"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkFencesDomainAfterReopen",
  ],
  [
    ["REQ-21", "REQ-22"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkBlocksIncompleteReception",
  ],
  [
    ["REQ-21", "REQ-32", "REQ-33"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkBlocksRetirement",
  ],
  [
    ["REQ-21", "REQ-50"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkSurvivesWorkerIndexRecovery",
  ],
  [
    ["REQ-21", "REQ-22"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkDuringBatchFetchRejectsLatePayload",
  ],
  [
    ["REQ-19", "REQ-21"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkLostReplyPreservesWorkerIndex",
  ],
  [["REQ-21", "REQ-32"], "internal/generation/fork_linux_test.go", "TestSignedForkAfterRetirement"],
  [
    ["REQ-21"],
    "internal/generation/fork_linux_test.go",
    "TestSignedForkCapacityFailureDoesNotClaimConflict",
  ],
  [
    ["REQ-21", "REQ-41", "REQ-50"],
    "internal/generation/branch_history_linux_test.go",
    "TestLegacyRetirementBlocksAmbiguousHistoryOnly",
  ],
  [
    ["REQ-21", "REQ-48", "REQ-50"],
    "internal/generation/branch_history_linux_test.go",
    "TestBranchIndexRejectsInconsistentSequenceEvidence",
  ],
  [
    ["REQ-21", "REQ-22"],
    "internal/ingress/reconcile_linux_test.go",
    "TestRegistryRefusesNewCaptureAfterSignedFork",
  ],
  [
    ["REQ-20", "REQ-21", "REQ-22"],
    "internal/ingress/catalog_conflict_linux_test.go",
    "TestIngressCoverageAuthenticatesCatalogForkBeforePublication",
  ],
  [
    ["REQ-21", "REQ-22"],
    "internal/ingress/catalog_conflict_linux_test.go",
    "TestIngressCoverageRejectsForkBeforeReceipt",
  ],
  [
    ["REQ-19", "REQ-21", "REQ-22"],
    "internal/ingress/catalog_conflict_linux_test.go",
    "TestRegistryCatalogConflictFencesAdmissionAndKeepsReceiptReplay",
  ],
  [
    ["REQ-19", "REQ-21", "REQ-40"],
    "internal/peer/fork_linux_test.go",
    "TestPeerPushBindingConflictFencesSignedForkAfterReopen",
  ],
  [
    ["REQ-21", "REQ-37", "REQ-38"],
    "internal/worker/recorded_conflict_linux_test.go",
    "TestWorkerReplicaConflictStatusIsScopedAndReadOnly",
  ],
  [
    ["REQ-21", "REQ-37"],
    "internal/worker/recorded_conflict_linux_test.go",
    "TestWorkerReplicaConflictReportsUnknownAndPreservesHistory",
  ],
  [
    ["REQ-21", "REQ-37", "REQ-49"],
    "cmd/outpost/replica_conflict_linux_test.go",
    "TestCLIReplicaConflictStatusReadsEnrolledDomain",
  ],
  [
    ["REQ-21", "REQ-50"],
    "internal/generation/branch_history_linux_test.go",
    "TestLegacyRetiredHeadSurvivesForwardAdmission",
  ],
  [
    ["REQ-21", "REQ-50"],
    "internal/generation/branch_history_linux_test.go",
    "TestLegacyRetiredHeadDoesNotResolveOtherRetirements",
  ],
  [
    ["REQ-21", "REQ-40"],
    "internal/peer/fork_linux_test.go",
    "TestHistoryAdmissionConflictResponses",
  ],
  [
    ["REQ-19", "REQ-21"],
    "internal/worker/recorded_conflict_linux_test.go",
    "TestWorkerHistoryAdmissionRetryBoundary",
  ],
  [
    ["REQ-21", "REQ-40", "REQ-50"],
    "internal/worker/recorded_conflict_linux_test.go",
    "TestWorkerLegacyHistoryBlocksWithoutRecordingFork",
  ],
  [
    ["REQ-21", "REQ-50", "REQ-51"],
    "scripts/check-container.py",
    "test_branch_state_requires_current_reader",
  ],
  [
    ["REQ-39", "REQ-47", "REQ-50", "REQ-51"],
    "scripts/check-downloaded-install.py",
    "test_downloaded_candidate_install",
  ],
  [
    ["REQ-51"],
    "scripts/check-candidate-release.py",
    "test_bootstrap_and_both_guides_belong_to_the_selected_candidate",
  ],
  [["REQ-51"], "scripts/check-container.py", "test_image_and_enforced_isolation"],
];
for (const item of product.requirements) {
  for (const [ids, path, name] of requiredFlows) {
    if (ids.includes(item.id)) {
      assert(
        item.checks.some((check) => check.path === path && check.name === name),
        `Missing flow check ${item.id}: ${name}`,
      );
    }
  }
  const requirement = catalog.requirements.find((r) => r.id === item.id);
  assert(
    item.workstream &&
      item.remaining &&
      ["IN_DEVELOPMENT", "SEPARATE_PROFILE"].includes(item.state),
  );
  assert.deepEqual([...item.acceptance].sort(), [...requirement.acceptance].sort());
  if (item.acceptance.includes("AT-03")) {
    assert(
      item.checks.some(
        (check) =>
          check.path === "internal/sourceagent/ingress_scale_linux_test.go" &&
          check.name === "TestSourceIngressAT03RetainsEditedAndRenamedVersions",
      ),
      `Missing retained edit and rename check: ${item.id}`,
    );
  }
  for (const file of item.implementation) {
    assert(!path.isAbsolute(file) && !file.split("/").includes(".."));
    assert(fs.existsSync(path.join(root, file)), `Missing implementation: ${item.id} ${file}`);
  }
  for (const check of item.checks) {
    if (
      [
        "scripts/check-release.py",
        "scripts/check-container.py",
        "scripts/check-candidate-release.py",
        "scripts/check-downloaded-install.py",
      ].includes(check.path)
    ) {
      assert(/^test_[a-z0-9_]{5,160}$/.test(check.name));
      const source = read(check.path);
      const registration = source.match(/^TESTS\s*=\s*\[([\s\S]*?)\]/m);
      assert(registration && /^(?:\s*test_[a-z0-9_]+\s*,?)+\s*$/.test(registration[1]));
      const registered = registration[1].match(/test_[a-z0-9_]+/g);
      assert.equal(new Set(registered).size, registered.length);
      assert(
        registered.includes(check.name),
        `Unregistered artifact check: ${item.id} ${check.name}`,
      );
      assert(
        new RegExp(`^def ${check.name}\\(`, "m").test(source),
        `Stale artifact check: ${item.id} ${check.name}`,
      );
      continue;
    }
    if (
      [
        "scripts/test_vm_evidence.py",
        "scripts/test_guest_storage.py",
        "scripts/test_downloaded_install.py",
        "scripts/test_guest_evidence.py",
        "scripts/test_monitoring_delivery.py",
        "scripts/test_sbom.py",
        "scripts/test_source_console.py",
        "scripts/test_source_control.py",
        "scripts/test_source_dispatch.py",
        "scripts/test_source_exclusions.py",
        "scripts/test_source_manual_agent.py",
        "scripts/test_source_manual_ui.py",
        "scripts/test_source_schedule_agent.py",
        "scripts/test_source_schedule_console.py",
        "scripts/test_source_schedule_ui.py",
        "scripts/test_source_expired_agent.py",
        "scripts/test_source_expired_ui.py",
        "scripts/test_source_renewal_agent.py",
        "scripts/test_source_renewal_console.py",
        "scripts/test_source_renewal_ui.py",
        "scripts/test_source_enrollment_limits.py",
        "scripts/test_external_recovery_state.py",
        "scripts/test_external_recovery_console.py",
        "scripts/test_external_recovery_view.py",
        "scripts/test_source_schedule_adoption.py",
        "scripts/test_source_schedule_adoption_ui.py",
        "scripts/test_source_prepared_schedule_agent.py",
        "scripts/test_source_prepared_schedule_console.py",
        "scripts/test_source_prepared_schedule_ui.py",
        "scripts/test_source_standby_agent.py",
        "scripts/test_source_standby_ui.py",
        "scripts/test_source_prepared_agent.py",
        "scripts/test_source_prepared_ui.py",
        "scripts/test_recovery_child.py",
        "scripts/test_report_setup.py",
        "scripts/test_management_reserve.py",
        "scripts/test_management_socket.py",
        "scripts/test_peer_recovery_console.py",
        "scripts/test_peer_recovery_view.py",
      ].includes(check.path)
    ) {
      const suite = {
        "scripts/test_source_schedule_adoption.py":
          /^class ScheduleAdoptionTests\(unittest\.TestCase\):/u,
        "scripts/test_source_schedule_adoption_ui.py":
          /^class ScheduleAdoptionUITests\(unittest\.TestCase\):/u,
        "scripts/test_source_prepared_schedule_agent.py":
          /^class PreparedScheduleAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_prepared_schedule_console.py":
          /^class PreparedScheduleConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_source_prepared_schedule_ui.py":
          /^class PreparedScheduleUITests\(unittest\.TestCase\):/u,
        "scripts/test_source_standby_agent.py":
          /^class SourceStandbyAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_standby_ui.py": /^class SourceStandbyUITests\(unittest\.TestCase\):/u,
        "scripts/test_source_prepared_agent.py":
          /^class SourcePreparedAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_prepared_ui.py":
          /^class SourcePreparedUITests\(unittest\.TestCase\):/u,
        "scripts/test_recovery_child.py": /^class RecoveryChildTests\(unittest\.TestCase\):/u,
        "scripts/test_source_enrollment_limits.py":
          /^class SourceEnrollmentLimitTests\(unittest\.TestCase\):/u,
        "scripts/test_external_recovery_state.py":
          /^class ExternalRecoveryStateTests\(unittest\.TestCase\):/u,
        "scripts/test_external_recovery_console.py":
          /^class ExternalRecoveryConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_external_recovery_view.py":
          /^class ExternalRecoveryViewTests\(unittest\.TestCase\):/u,
        "scripts/test_source_renewal_agent.py":
          /^class SourceRenewalAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_renewal_console.py":
          /^class SourceRenewalConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_source_renewal_ui.py": /^class SourceRenewalUITests\(unittest\.TestCase\):/u,
        "scripts/test_source_expired_agent.py":
          /^class SourceExpiredAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_expired_ui.py": /^class SourceExpiredUITests\(unittest\.TestCase\):/u,
        "scripts/test_vm_evidence.py":
          /^class (?:VMReserve|VMEvidence)Test\(unittest\.TestCase\):/u,
        "scripts/test_downloaded_install.py":
          /^class DownloadedInstallTests\(unittest\.TestCase\):/u,
        "scripts/test_guest_storage.py": /^class GuestStorageTests\(unittest\.TestCase\):/u,
        "scripts/test_guest_evidence.py": /^class GuestEvidenceTests\(unittest\.TestCase\):/u,
        "scripts/test_report_setup.py": /^class ReportSetupTests\(unittest\.TestCase\):/u,
        "scripts/test_management_reserve.py":
          /^class ManagementReserveTests\(unittest\.TestCase\):/u,
        "scripts/test_management_socket.py": /^class Requests\(unittest\.TestCase\):/u,
        "scripts/test_peer_recovery_console.py":
          /^class PeerRecoveryConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_peer_recovery_view.py":
          /^class PeerRecoveryViewTests\(unittest\.TestCase\):/u,
        "scripts/test_source_console.py": /^class SourceConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_source_control.py": /^class SourceControlTests\(unittest\.TestCase\):/u,
        "scripts/test_source_dispatch.py": /^class SourceDispatchTests\(unittest\.TestCase\):/u,
        "scripts/test_source_manual_agent.py": /^class ManualAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_manual_ui.py": /^class SourceManualUITests\(unittest\.TestCase\):/u,
        "scripts/test_source_exclusions.py": /^class SourceExclusionTests\(unittest\.TestCase\):/u,
        "scripts/test_source_schedule_agent.py":
          /^class SourceScheduleAgentTests\(unittest\.TestCase\):/u,
        "scripts/test_source_schedule_console.py":
          /^class ScheduleConsoleTests\(unittest\.TestCase\):/u,
        "scripts/test_source_schedule_ui.py": /^class ScheduleUITests\(unittest\.TestCase\):/u,
        "scripts/test_sbom.py": /^class SBOMInventoryTests\(unittest\.TestCase\):/u,
        "scripts/test_monitoring_delivery.py":
          /^class MonitoringDeliveryTests\(unittest\.TestCase\):/u,
      }[check.path];
      assert(/^test_[a-z0-9_]{5,160}$/.test(check.name));
      const source = read(check.path);
      const classes = source.split(/(?=^class )/m).filter((part) => suite.test(part));
      const methods = classes.flatMap((part) =>
        Array.from(part.matchAll(/^    def (test_[a-z0-9_]+)\(self\):\r?$/gm), (m) => m[1]),
      );
      assert.equal(
        methods.filter((name) => name === check.name).length,
        1,
        `Stale Python check ${item.id} ${check.name}`,
      );
      assert(/^if __name__ == "__main__":\r?\n    unittest\.main\(\)\s*$/m.test(source));
      const workflow =
        check.path === "scripts/test_monitoring_delivery.py"
          ? ".github/workflows/documentation.yml"
          : ".github/workflows/distribution.yml";
      const lines = read(workflow)
        .split(/\r?\n/)
        .map((s) => s.trim());
      const requiredFlags = [
        "scripts/test_source_schedule_adoption.py",
        "scripts/test_source_schedule_adoption_ui.py",
        "scripts/test_source_prepared_schedule_agent.py",
        "scripts/test_source_prepared_schedule_console.py",
        "scripts/test_source_prepared_schedule_ui.py",
        "scripts/test_source_standby_agent.py",
        "scripts/test_source_standby_ui.py",
        "scripts/test_source_prepared_agent.py",
        "scripts/test_source_prepared_ui.py",
        "scripts/test_recovery_child.py",
        "scripts/test_source_enrollment_limits.py",
        "scripts/test_external_recovery_state.py",
        "scripts/test_external_recovery_console.py",
        "scripts/test_external_recovery_view.py",
        "scripts/test_source_renewal_agent.py",
        "scripts/test_source_renewal_console.py",
        "scripts/test_source_renewal_ui.py",
        "scripts/test_source_expired_agent.py",
        "scripts/test_source_expired_ui.py",
        "scripts/test_peer_recovery_console.py",
        "scripts/test_peer_recovery_view.py",
        "scripts/test_source_dispatch.py",
        "scripts/test_source_control.py",
        "scripts/test_source_exclusions.py",
        "scripts/test_source_manual_agent.py",
        "scripts/test_source_manual_ui.py",
        "scripts/test_management_reserve.py",
        "scripts/test_downloaded_install.py",
        "scripts/test_vm_evidence.py",
        "scripts/test_source_schedule_agent.py",
        "scripts/test_source_schedule_ui.py",
        "scripts/test_source_schedule_console.py",
      ].includes(check.path)
        ? ["-B", "-B -O"]
        : ["-B"];
      for (const flags of requiredFlags) assert(lines.includes(`python3 ${flags} ${check.path}`));
      continue;
    }
    if (check.path === "scripts/browser/external-recovery.mjs") {
      const flow = read(check.path);
      assert.equal(check.name, "journey");
      assert(/async function journey\(browser, lang, kind\)/u.test(flow));
      assert(
        /for \(const locale of \["en",\s*"ru"\]\)\s*for \(const kind of \["s3",\s*"webdav"\]\)\s*await journey\(browser, locale, kind\)/u.test(
          flow,
        ),
      );
      assert(
        read(".github/workflows/browser.yml").includes(
          "run: node scripts/browser/external-recovery.mjs",
        ),
      );
      continue;
    }
    if (check.path === "scripts/browser/command-reserve.mjs") {
      const flow = read(check.path);
      assert.equal(check.name, "journey");
      assert(flow.includes("async function journey(browser, lang)"));
      assert(/for \(const lang of \["en",\s*"ru"\]\)\s*await journey\(browser, lang\)/u.test(flow));
      assert(flow.includes("TestManagementCommandReserveBrowserFixture"));
      assert(
        read(".github/workflows/browser.yml").includes(
          "timeout 115 node scripts/browser/command-reserve.mjs",
        ),
      );
      continue;
    }
    if (check.path === "scripts/browser/peer-recovery.mjs") {
      const flow = read(check.path);
      assert(/^journey$/u.test(check.name));
      assert(/async function journey\(browser, lang\)/u.test(flow));
      assert(
        /for \(const locale of \["en",\s*"ru"\]\)\s*await journey\(browser, locale\)/u.test(flow),
      );
      assert(
        read(".github/workflows/browser.yml").includes(
          "run: node scripts/browser/peer-recovery.mjs",
        ),
      );
      continue;
    }
    if (check.path === "scripts/browser/check.mjs") {
      assert(/^[A-Za-z0-9][A-Za-z0-9 ,%-]{10,160}$/.test(check.name));
      assert(
        new RegExp(`await test\\(\\s*${JSON.stringify(check.name)},`).test(read(check.path)),
        `Stale browser scenario: ${item.id} ${check.name}`,
      );
      continue;
    }
    if (check.path === "packaging/monitoring/rules.test.yml") {
      assert(/^[A-Za-z0-9][A-Za-z0-9 -]{10,160}$/.test(check.name));
      assert(
        read(check.path).split(/\r?\n/).includes(`  - name: ${check.name}`),
        `Stale monitoring scenario: ${item.id} ${check.name}`,
      );
      continue;
    }
    if (check.path === "scripts/check-monitoring-delivery.py") {
      assert.equal(check.name, "test_delivery");
      assert(
        read(check.path).includes(`def ${check.name}(`),
        `Stale delivery scenario: ${item.id}`,
      );
      continue;
    }
    assert(
      /^(?:internal\/[a-z_]+|cmd\/outpost(?:-kit)?)\/[a-z][a-z0-9_]*_test\.go$/.test(check.path),
    );
    assert(/^Test[A-Za-z0-9]+$/.test(check.name));
    assert(
      read(check.path).includes(`func ${check.name}(t *testing.T)`),
      `Stale product check: ${item.id} ${check.name}`,
    );
  }
}
for (const item of product.acceptance) {
  assert.equal(item.state, "NOT_VERIFIED");
  assert.deepEqual(
    [...item.requirements].sort(),
    catalog.requirements
      .filter((r) => r.acceptance.includes(item.id))
      .map((r) => r.id)
      .sort(),
  );
}
// Keep the G1 trace attached to existing checks. Existence is not execution.
const g1Trace = JSON.parse(read("docs/g1-trace.json"));
assert.equal(catalog.gates.G1.scaleEvidence, "docs/g1-scale-evidence.json");
validateG1Evidence(
  JSON.parse(read(catalog.gates.G1.scaleEvidence)),
  JSON.parse(read(catalog.gates.G1.limits)),
  catalog.gates.G1,
);
execFileSync(process.execPath, [path.join(root, "scripts/g1-evidence.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/g3-assignment-evidence.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/full-external-evidence.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/external-scale-admission.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/external-scale-writers.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/external-scale-http.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/external-scale-run.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/worker-usage.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/external-scale-readers.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/browser/session-observation.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/asymmetric-serial-evidence.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/go-test-events.test.mjs")]);
execFileSync(process.execPath, [path.join(root, "scripts/go-test-matrix.test.mjs")]);
assert.equal(g1Trace.schemaVersion, 1);
assert.equal(g1Trace.gate, "G1");
assert.deepEqual(
  g1Trace.requirements.map((item) => item.id).sort(),
  [...catalog.gates.G1.requirements].sort(),
  "G1 trace must cover exactly its requirement set",
);
const fixtureSource = read("experiments/filekit/run.py");
for (const item of g1Trace.requirements) {
  const requirement = catalog.requirements.find((entry) => entry.id === item.id);
  assert(item.tests.length && item.fixturePhases.length && item.acceptanceSubset.length);
  for (const test of item.acceptanceSubset)
    assert(
      requirement.acceptance.includes(test),
      `G1 acceptance link absent: ${item.id} -> ${test}`,
    );
  for (const test of item.tests) {
    assert(/^internal\/filekit\/[a-z_]+_test\.go$/.test(test.path));
    assert(/^Test[A-Za-z0-9]+$/.test(test.name));
    assert(
      read(test.path).includes(`func ${test.name}(t *testing.T)`),
      `Missing G1 executable check: ${item.id} -> ${test.name}`,
    );
  }
  for (const phase of item.fixturePhases)
    assert(fixtureSource.includes(JSON.stringify(phase)), `Missing G1 fixture phase: ${phase}`);
}
const generationTrace = JSON.parse(read("docs/g2-trace.json"));
assert.equal(generationTrace.gate, "G2");
assert.deepEqual(
  generationTrace.requirements.map((item) => item.id).sort(),
  [...catalog.gates.G2.requirements].sort(),
);
for (const item of generationTrace.requirements) {
  const requirement = catalog.requirements.find((entry) => entry.id === item.id);
  assert(
    item.scope && item.remaining && item.tests.length,
    `Missing scoped G2 evidence: ${item.id}`,
  );
  for (const id of item.acceptanceSubset)
    assert(requirement.acceptance.includes(id), `Invalid G2 subset ${item.id} -> ${id}`);
  for (const test of item.tests) {
    assert(
      /^internal\/(?:generation|filekit|peer|worker|sourceagent)\/[a-z_]+_test\.go$/.test(
        test.path,
      ),
    );
    assert(/^Test[A-Za-z0-9]+$/.test(test.name));
    assert(
      read(test.path).includes(`func ${test.name}(t *testing.T)`),
      `Missing G2 check: ${test.name}`,
    );
  }
}
const peerTrace = JSON.parse(read("docs/g3-trace.json"));
assert.equal(peerTrace.schemaVersion, 1);
assert.equal(peerTrace.gate, "G3");
assert.deepEqual(
  peerTrace.requirements.map((item) => item.id).sort(),
  [...catalog.gates.G3.requirements].sort(),
  "G3 trace must cover exactly its requirement set",
);
for (const item of [...peerTrace.requirements, ...peerTrace.supportingRequirements]) {
  const requirement = catalog.requirements.find((entry) => entry.id === item.id);
  assert(
    requirement &&
      item.scope &&
      item.remaining &&
      item.tests.length &&
      item.acceptanceSubset.length,
  );
  for (const id of item.acceptanceSubset)
    assert(requirement.acceptance.includes(id), `Invalid G3 subset ${item.id} -> ${id}`);
  for (const test of item.tests) {
    assert(/^internal\/(peer|storage|upload)\/[a-z_]+_test\.go$/.test(test.path));
    assert(/^Test[A-Za-z0-9]+$/.test(test.name));
    assert(
      read(test.path).includes(`func ${test.name}(t *testing.T)`),
      `Missing G3 check: ${test.name}`,
    );
  }
}
// These failure-mode links are part of the reviewed specification contract.
// Existence of a test elsewhere does not establish a scoped requirement's coverage.
for (const [id, required] of Object.entries({
  "REQ-19": ["AT-22"],
  "REQ-39": ["AT-22", "AT-25", "AT-30"],
  "REQ-44": ["AT-22", "AT-29", "AT-30"],
  "REQ-53": ["AT-22", "AT-25", "AT-29", "AT-30"],
})) {
  const requirement = catalog.requirements.find((item) => item.id === id);
  for (const test of required)
    assert(requirement?.acceptance.includes(test), `Missing failure-mode link ${id} -> ${test}`);
}
const ruleIds = ids(read(".standards/rules.en.md"), /^## ([A-Z]+-\d{3}) /gm);
const audit = JSON.parse(read("docs/standard-review.json"));
assert.equal(audit.specVersion, catalog.specVersion, "Audit/catalog version differs");
for (const lang of languages) {
  const digest = createHash("sha256")
    .update(read(`docs/${lang}/specification.md`))
    .digest("hex");
  assert.equal(audit.specSha256[lang], digest, `${lang}: audit source changed; review it again`);
}
assert.deepEqual(
  audit.rules.map((item) => item.id).sort(),
  ruleIds,
  "Audit must cover pinned rules",
);
for (const rule of audit.rules) {
  assert(rule.expected.en && rule.expected.ru && rule.observation.en && rule.observation.ru);
  assert(rule.references.length, `Evidence reference missing: ${rule.id}`);
  for (const reference of rule.references) {
    const lines = read(reference.path).split("\n");
    assert(reference.line > 0 && reference.line <= lines.length, `Invalid reference: ${rule.id}`);
    if (reference.requirement)
      assert(
        lines[reference.line - 1].startsWith(`**${reference.requirement}.`),
        `Stale requirement reference: ${rule.id}`,
      );
  }
  for (const id of rule.requirements) assert(requireIds.includes(id), `Unknown requirement ${id}`);
}
const pages = languages.map((lang) =>
  fs
    .readdirSync(path.join(root, "docs", lang))
    .filter((name) => name.endsWith(".md"))
    .sort(),
);
assert.deepEqual(pages[0], pages[1], "Documentation language pairs differ");
const files = execFileSync(
  "git",
  ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
  {
    cwd: root,
    encoding: "utf8",
  },
)
  .split("\0")
  .filter(Boolean);
const missing = [];
for (const name of [...new Set(files)]) {
  if (!name.endsWith(".md") || name.startsWith(".standards/")) continue;
  const text = read(name);
  for (const match of text.matchAll(/!?\[[^\]]*\]\(([^)]+)\)/g)) {
    const target = match[1].replace(/^<|>$/g, "").split(/[?#]/)[0];
    if (!target || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) continue;
    const resolved = path.resolve(root, path.dirname(name), decodeURIComponent(target));
    if (!resolved.startsWith(root + path.sep) || !fs.existsSync(resolved))
      missing.push(`${name}: ${target}`);
  }
}
assert.deepEqual(missing, [], "Broken local links");
console.log(
  `PASS: ${requireIds.length} requirements, ${testIds.length} acceptance scenarios, ${ruleIds.length} rules, language pairs and local links`,
);
