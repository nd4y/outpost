// Exercise the actual documentation checker in an owned disposable checkout.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";

const root = path.resolve(import.meta.dirname, "..");
const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-trace-test-"));
const guard = () => {
  assert.equal(path.dirname(fs.realpathSync(fixture)), fs.realpathSync(os.tmpdir()));
  assert(path.basename(fixture).startsWith("outpost-trace-test-"));
};
const cases = [];
try {
  guard();
  const files = [
    ...new Set(
      execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
        cwd: root,
        encoding: "utf8",
      })
        .split("\0")
        .filter(Boolean),
    ),
  ];
  for (const name of files) {
    const source = path.resolve(root, name),
      target = path.resolve(fixture, name);
    assert(source.startsWith(root + path.sep) && target.startsWith(fixture + path.sep));
    assert(fs.lstatSync(source).isFile(), `Only regular repository files: ${name}`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target);
  }
  execFileSync("git", ["init", "--quiet"], { cwd: fixture });
  const file = path.join(fixture, "docs/product-status.json");
  const original = JSON.parse(fs.readFileSync(file, "utf8"));
  const browser = (value) =>
    value.requirements.flatMap((r) => r.checks).find((c) => c.path === "scripts/browser/check.mjs");
  const go = (value) =>
    value.requirements.flatMap((r) => r.checks).find((c) => c.path.endsWith("_test.go"));
  const artifact = (value) =>
    value.requirements.flatMap((r) => r.checks).find((c) => c.path === "scripts/check-release.py");
  const container = (value) =>
    value.requirements
      .flatMap((r) => r.checks)
      .find((c) => c.path === "scripts/check-container.py");
  const monitoring = (value) =>
    value.requirements
      .flatMap((r) => r.checks)
      .find((c) => c.path === "packaging/monitoring/rules.test.yml");
  assert(
    browser(original) &&
      go(original) &&
      artifact(original) &&
      container(original) &&
      monitoring(original),
  );
  for (const [name, accepted, mutate] of [
    ["valid", true, () => {}],
    ...[
      ["REQ-13", "TestPublicationRechecksSealedPartsBeforeMarker"],
      ["REQ-22", "TestPublicationRechecksSealedPartsBeforeMarker"],
      ["REQ-28", "TestPublicationRechecksSealedPartsBeforeMarker"],
      ["REQ-29", "TestPublicationRechecksSealedPartsBeforeMarker"],
      ["REQ-28", "TestBoundedResponsePreservesReadErrorsAndLimits"],
      ["REQ-48", "TestBoundedResponsePreservesReadErrorsAndLimits"],
      ["REQ-13", "TestInitialSealRechecksEvidenceEpochDuringRead"],
      ["REQ-19", "TestInitialSealRechecksEvidenceEpochDuringRead"],
      ["REQ-23", "TestInitialSealRechecksEvidenceEpochDuringRead"],
      ["REQ-19", "TestInitialSealCheckpointLimits"],
      ["REQ-13", "TestInitialSealRetriesOnlyFromDurablePrefix"],
      ["REQ-19", "TestInitialSealRetriesOnlyFromDurablePrefix"],
      ["REQ-23", "TestInitialSealRetriesOnlyFromDurablePrefix"],
      ["REQ-27", "TestWorkerScanStaggersWithoutChangingAssignments"],
      ["REQ-18", "TestDuplicateEnqueuePreservesDurableRevision"],
      ["REQ-19", "TestDuplicateEnqueuePreservesDurableRevision"],
      ["REQ-44", "TestDuplicateEnqueuePreservesDurableRevision"],
      ["REQ-19", "TestPreparedPartAdmissionMatchesCanonicalSize"],
      ["REQ-44", "TestPreparedPartAdmissionMatchesCanonicalSize"],
      ["REQ-48", "TestPreparedPartAdmissionMatchesCanonicalSize"],
      ["REQ-36", "TestRestoreRejectsOutputInsideStore"],
      ["REQ-48", "TestRestoreRejectsOutputInsideStore"],
      ["REQ-43", "Replica verification requires a known marker from the same report and target"],
      [
        "REQ-52",
        "Local replica corruption follows current known inventory with stable alert labels",
      ],
      ["REQ-52", "Expected local complete copies require fresh observed inventory"],
      ["REQ-52", "Original observation times distinguish current failures and missing telemetry"],
      ["REQ-52", "Free space requires a known marker from the same report"],
      [
        "REQ-52",
        "The independent watchdog ages the receiver heartbeat even without primary metrics",
      ],
      ["REQ-52", "Local RPO tracks the latest complete snapshot across scrubs and fresh reports"],
      ["REQ-52", "Local RPO requires one complete observation and a positive owner threshold"],
      ["REQ-52", "Local RPO excludes duplicate series and cannot join different collectors"],
      ["REQ-52", "test_delivery"],
      ["REQ-52", "test_primary_unknown_inputs_and_replica_delivery"],
      ["REQ-52", "test_primary_delivery_rejects_wrong_scope_and_target"],
      ["REQ-52", "test_primary_delivery_requires_fresh_observations"],
      ["REQ-52", "test_watchdog_delivery_requires_observed_heartbeat_age"],
      ["REQ-52", "test_watchdog_stays_quiet_until_fresh_recovery"],
      ["REQ-52", "Replica verification requires a known marker from the same report and target"],
      [
        "REQ-43",
        "External audit failures require current result and expiry markers for the same target",
      ],
      [
        "REQ-52",
        "External audit failures require current result and expiry markers for the same target",
      ],
      ["REQ-13", "TestOrdinaryIngressBatchPinnedParent"],
      ["REQ-22", "TestOrdinaryIngressBatchPinnedParent"],
      ["REQ-34", "TestOrdinaryIngressBatchPinnedParent"],
      ["REQ-53", "TestOrdinaryIngressBatchPinnedParent"],
      ["REQ-22", "TestHTTPCatalogDeltaProgress"],
      ["REQ-23", "TestHTTPCatalogDeltaProgress"],
      ["REQ-45", "TestHTTPCatalogDeltaProgress"],
      ["REQ-27", "TestPartSlotBudget"],
      ["REQ-18", "TestLocalIntentFailureDoesNotAuthorizeUpload"],
      ["REQ-27", "TestLocalIntentFailureDoesNotAuthorizeUpload"],
      ["REQ-27", "TestEnsureBindingConditional"],
      ["REQ-28", "TestEnsureBindingConditional"],
      ["REQ-28", "TestEnsureBindingMoveRequiresBook"],
      ["REQ-29", "TestPublicationHintRechecksMissingTail"],
      ["REQ-10", "TestCLIDetachedKitRejectsDamageWithoutOutput"],
      ["REQ-11", "TestCLIDetachedKitRejectsDamageWithoutOutput"],
      ["REQ-46", "TestCLIDetachedKitRejectsDamageWithoutOutput"],
      ["REQ-44", "TestIndexMigrationSIGKILLAfterSwitchRechecksCompleteHistory"],
      ["REQ-50", "TestIndexMigrationSIGKILLAfterSwitchRechecksCompleteHistory"],
      ["REQ-49", "audit cursors and keyboard focus in English and Russian"],
      ["REQ-49", "localized table names and keyboard access at 200 percent text"],
      ["REQ-49", "open preview keeps focus and page in English and Russian"],
      ["REQ-49", "test_browser_publication_allowlist_excludes_private_fixture_files"],
      ["REQ-49", "test_browser_publication_refuses_failed_stale_and_linked_inputs"],
      ["REQ-49", "test_browser_publication_requires_exact_keyboard_measurements"],
      ["REQ-51", "test_browser_publication_requires_exact_keyboard_measurements"],
      ["REQ-48", "TestManagementEmergencyPauseUnderMTLSLoad"],
      ["REQ-49", "TestCLIInterruptOneShotReplicaStatus"],
      ["REQ-48", "TestManagementUnseenPreviousReaderRefusesWithoutChangingState"],
      ["REQ-50", "TestManagementUnseenPreviousReaderRefusesWithoutChangingState"],
      ["REQ-48", "TestManagementUnseenPredecessorRequiresExecutionProof"],
      ["REQ-50", "TestManagementUnseenPredecessorRequiresExecutionProof"],
      ["REQ-50", "TestManagementHTTPSConsumerEnrollmentPreviewReportsAndRoles"],
      ["REQ-50", "test_explicit_installation"],
      ["REQ-51", "test_explicit_installation"],
      ["REQ-50", "test_cached_start_upgrade_stop_and_rollback"],
      ["REQ-27", "TestExternalScaleCountsConcurrentWritersPerPhase"],
      ["REQ-29", "TestExternalScaleCountsConcurrentWritersPerPhase"],
      ["REQ-53", "TestExternalScaleCountsConcurrentWritersPerPhase"],
      ["REQ-19", "TestPeerCompleteJournalNoSpaceReopensWithoutFalseAck"],
      ["REQ-44", "TestPeerCompleteJournalNoSpaceReopensWithoutFalseAck"],
      ["REQ-19", "TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck"],
      ["REQ-44", "TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck"],
      ["REQ-53", "TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck"],
      ["REQ-44", "TestPeerCapacityResponsesKeepProtocolAndDenialDistinct"],
      ["REQ-48", "TestPeerCapacityResponsesKeepProtocolAndDenialDistinct"],
      ["REQ-19", "TestQueueSIGKILLHandoffAndReplay"],
      ["REQ-27", "TestQueueSIGKILLHandoffAndReplay"],
      ["REQ-29", "TestQueueSIGKILLHandoffAndReplay"],
      [
        "REQ-49",
        "operation journal keeps keyboard focus across receipt and tab updates in both languages",
      ],
      ["REQ-15", "TestAsynchronousBridgeOnlyTransferAndRestore"],
      ["REQ-24", "TestAsynchronousBridgeOnlyTransferAndRestore"],
      ["REQ-25", "TestAsynchronousBridgeOnlyTransferAndRestore"],
      ["REQ-40", "TestAsynchronousBridgeOnlyTransferAndRestore"],
      ["REQ-17", "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally"],
      ["REQ-18", "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally"],
      ["REQ-17", "TestSignedDomainOfflineWindow"],
      ["REQ-18", "TestSignedDomainOfflineWindow"],
      ["REQ-17", "TestDomainOfflineWindowCacheAndRenewal"],
      ["REQ-18", "TestDomainOfflineWindowCacheAndRenewal"],
      ["REQ-18", "TestDomainOfflineWindowPreservesLegacyEncoding"],
      ["REQ-50", "TestDomainOfflineWindowPreservesLegacyEncoding"],
      ["REQ-18", "TestDomainOfflineWindowRestrictsCommands"],
      ["REQ-18", "TestDomainOfflineWindowStillRequiresFullIngressGrant"],
      ["REQ-18", "TestManagementDomainPolicyShowsIndependentOfflineWindow"],
      ["REQ-37", "TestManagementDomainPolicyShowsIndependentOfflineWindow"],
      ["REQ-18", "TestManagementDomainDeadlineBoundsCommandsAndPreservesAcks"],
      ["REQ-45", "TestManagementDomainDeadlineBoundsCommandsAndPreservesAcks"],
      ["REQ-18", "TestManagementDomainDeadlineDuringCommandPublication"],
      ["REQ-19", "TestManagementDomainDeadlineDuringCommandPublication"],
      ["REQ-45", "TestManagementDomainDeadlineDuringCommandPublication"],
      ["REQ-18", "TestManagementRetentionPlanObeysTargetDomainDeadline"],
      ["REQ-18", "TestDomainExpiryPreservesDiscoveryAndAttempts"],
      ["REQ-19", "TestDomainExpiryPreservesDiscoveryAndAttempts"],
      ["REQ-18", "TestExpiredDomainDiscoveryKeepsUnknownScopeDenied"],
      ["REQ-24", "TestExpiredDomainDiscoveryKeepsUnknownScopeDenied"],
      ["REQ-18", "TestDomainExpiryPreservesUploadPlanAndPin"],
      ["REQ-27", "TestDomainExpiryPreservesUploadPlanAndPin"],
      ["REQ-18", "TestDomainExpiryBoundsExternalAuditEvidence"],
      ["REQ-27", "TestDomainExpiryBoundsExternalAuditEvidence"],
      ["REQ-18", "TestPeerAndAttemptDeadlinesUseTheSelectedDomain"],
      ["REQ-18", "TestReceiverDomainRenewalLetsTheOriginalPushRetry"],
      ["REQ-24", "TestReceiverDomainRenewalLetsTheOriginalPushRetry"],
      ["REQ-17", "TestWorkerOfflineDomainExpiryKeepsQueuedPushAndIndependentRestore"],
      ["REQ-18", "TestWorkerOfflineDomainExpiryKeepsQueuedPushAndIndependentRestore"],
      ["REQ-19", "TestWorkerOfflineDomainExpiryKeepsQueuedPushAndIndependentRestore"],
      ["REQ-19", "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally"],
      ["REQ-24", "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally"],
      ["REQ-40", "TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally"],
      ["REQ-45", "TestWorkerPauseCompletesThroughBusyManagementAPI"],
      ["REQ-48", "TestWorkerPauseCompletesThroughBusyManagementAPI"],
      ["REQ-11", "TestMaintenancePreservesSharedPayloadDuringActiveRestore"],
      ["REQ-22", "TestMaintenancePreservesSharedPayloadDuringActiveRestore"],
      ["REQ-31", "TestMaintenancePreservesSharedPayloadDuringActiveRestore"],
      ["REQ-32", "TestMaintenancePreservesSharedPayloadDuringActiveRestore"],
      ["REQ-33", "TestMaintenancePreservesSharedPayloadDuringActiveRestore"],
      ["REQ-34", "TestCLIReplicaLossAcrossMaterializedHolders"],
      ["REQ-35", "TestCLIReplicaLossAcrossMaterializedHolders"],
      ["REQ-42", "TestTelemetryFullTmpfsReopensWithoutFalseAck"],
      ["REQ-43", "TestTelemetryFullTmpfsReopensWithoutFalseAck"],
      ["REQ-05", "TestAsymmetricTargetBodyAccounting"],
      ["REQ-09", "TestAsymmetricTargetBodyAccounting"],
      ["REQ-53", "TestAsymmetricTargetBodyAccounting"],
      ["REQ-05", "TestAsymmetricTargetBodyLimits"],
      ["REQ-09", "TestAsymmetricTargetBodyLimits"],
      ["REQ-53", "TestAsymmetricTargetBodyLimits"],
      ["REQ-09", "TestIngressAT03RecoveryProgress"],
      ["REQ-53", "TestIngressAT03RecoveryProgress"],
      ["REQ-35", "TestRecordedMediaSurvivesRepairGCAndIndexRecovery"],
      ["REQ-35", "TestRecordedMediaCombinesHistoryByDetectionTime"],
      ["REQ-15", "TestWorkerReplicaMediaStatusIsScopedAndReadOnly"],
      ["REQ-35", "TestWorkerReplicaMediaStatusIsScopedAndReadOnly"],
      ["REQ-35", "TestCLIReplicaMediaStatusRestrictsScopeAndOutput"],
      ["REQ-37", "TestCLIReplicaMediaStatusRestrictsScopeAndOutput"],
      ["REQ-49", "TestCLIReplicaMediaStatusRestrictsScopeAndOutput"],
      ["REQ-06", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-14", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-15", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-16", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-25", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-29", "TestWorkerRecordsOnlyPermittedPeerAndCloudPlacement"],
      ["REQ-17", "TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore"],
      ["REQ-18", "TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore"],
      ["REQ-19", "TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore"],
      ["REQ-40", "TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore"],
      ["REQ-32", "TestMaintenanceProtectsActiveReceiveAcrossRestart"],
      ["REQ-33", "TestMaintenanceProtectsActiveReceiveAcrossRestart"],
      ["REQ-15", "TestExternalPinsRetainIndependentTargetsAfterRestart"],
      ["REQ-29", "TestExternalPinsRetainIndependentTargetsAfterRestart"],
      ["REQ-33", "TestExternalPinsRetainIndependentTargetsAfterRestart"],
      ["REQ-15", "TestCLIExternalPinsRequiresSpecificPermittedTarget"],
      ["REQ-33", "TestCLIExternalPinsRequiresSpecificPermittedTarget"],
      ["REQ-37", "TestCLIExternalPinsRequiresSpecificPermittedTarget"],
      ["REQ-44", "TestNativeBtrfsCapacityLegacyProfile"],
      ["REQ-04", "TestNativeBtrfsCapacityMeasuredThresholds"],
      ["REQ-44", "TestNativeBtrfsCapacityMeasuredThresholds"],
      ["REQ-44", "TestNativeBtrfsCapacityOverflowFailsClosed"],
      ["REQ-44", "TestNativeBtrfsCapacityRejectsInvalidUsage"],
      ["REQ-48", "TestNativeBtrfsCapacityRejectsInvalidUsage"],
      ["REQ-44", "TestNativeQuotaAccountingUnavailable"],
      ["REQ-49", "TestNativeQuotaAccountingUnavailable"],
      ["REQ-44", "TestNativeQuotaTreeRequest"],
      ["REQ-44", "TestNativeQuotaTreeResponse"],
      ["REQ-48", "TestNativeQuotaTreeResponse"],
      ["REQ-02", "TestNativeBtrfsMeasuredBudgetAndReplay"],
      ["REQ-04", "TestNativeBtrfsMeasuredBudgetAndReplay"],
      ["REQ-44", "TestNativeBtrfsMeasuredBudgetAndReplay"],
      ["REQ-44", "TestCLINativeBtrfsCapacityRejectsAmbiguousAndInvalidRequests"],
      ["REQ-48", "TestCLINativeBtrfsCapacityRejectsAmbiguousAndInvalidRequests"],
      ["REQ-49", "TestCLINativeBtrfsCapacityRejectsAmbiguousAndInvalidRequests"],
      ["REQ-39", "TestColdVolumeCopyRecoversBothCheckpoints"],
      ["REQ-39", "TestFencedVolumeRejectsTmpfsBeforeEnrollment"],
      ["REQ-39", "TestFencedVolumeRetiresBeforeActivationAndPreservesCopy"],
      ["REQ-39", "TestVMUnlockFixture"],
      ["REQ-35", "TestReadObjectRevokesSharedPublications"],
      ["REQ-35", "TestMultipartPlanningResumesAfterDurableObjectWithoutRereadingIt"],
      ["REQ-35", "TestReadObjectIgnoresUnconfirmedDamage"],
      ["REQ-35", "TestMaintenanceRevokesSharedPublications"],
      ["REQ-03", "TestOperationalMetadataRejectsDrift"],
      ["REQ-53", "TestOperationalMetadataRejectsDrift"],
      ["REQ-22", "TestMaintenanceReplayPreservesReceivingDependencies"],
      ["REQ-33", "TestMaintenanceReplayPreservesReceivingDependencies"],
      ["REQ-50", "TestPreIndexWriterMigrationAndRollback"],
      ["REQ-50", "TestIndexMigrationSIGKILLRestoresBothFileKits"],
      ["REQ-02", "TestBtrfsReceiverOutageRetainsMeasuredSnapshot"],
      ["REQ-04", "TestBtrfsReceiverOutageRetainsMeasuredSnapshot"],
      ["REQ-05", "TestBtrfsReceiverOutageRetainsMeasuredSnapshot"],
      ["REQ-44", "TestBtrfsReceiverOutageRetainsMeasuredSnapshot"],
      ["REQ-53", "TestBtrfsReceiverOutageRetainsMeasuredSnapshot"],
      ["REQ-04", "TestPressureBootAndMetadataRequireOneGuestProfile"],
      ["REQ-39", "TestPressureBootAndMetadataRequireOneGuestProfile"],
      ["REQ-04", "test_btrfs_pressure_binds_growth_to_held_snapshot_and_release"],
      ["REQ-53", "test_btrfs_pressure_binds_growth_to_held_snapshot_and_release"],
      ["REQ-04", "test_btrfs_pressure_isolated_profile_and_numeric_transcript"],
      ["REQ-39", "test_btrfs_pressure_isolated_profile_and_numeric_transcript"],
      ["REQ-50", "TestCLIConfigSigningAndNoOverwriteWithUnicodePaths"],
      ["REQ-50", "TestIndexMigrationSIGKILLBeforeSwitchKeepsOldState"],
      ["REQ-53", "TestUploadWorkerUsage"],
      ["REQ-09", "TestIngressAT03RetainedBlockMeasurements"],
      ["REQ-53", "TestIngressAT03RetainedBlockMeasurements"],
      ["REQ-09", "TestIngressBlockHistoryFollowsSixGenerations"],
      ["REQ-53", "TestIngressBlockHistoryFollowsSixGenerations"],
      ["REQ-09", "TestIngressBlockDelta"],
      ["REQ-53", "TestIngressBlockDelta"],
      ["REQ-09", "TestIngressReadDescriptorVerifiesMetadataWithoutPayload"],
      ["REQ-04", "test_btrfs_lifecycle_requires_the_exact_guest_tools"],
      ["REQ-39", "test_btrfs_lifecycle_requires_the_exact_guest_tools"],
      ["REQ-04", "test_btrfs_lifecycle_binds_each_result_to_its_step_and_boot"],
      ["REQ-39", "test_btrfs_lifecycle_binds_each_result_to_its_step_and_boot"],
      ["REQ-30", "TestArchiveMinimumWindowUsesExactDeadline"],
      ["REQ-04", "TestSourceScheduleAllIngressCapacityBlocked"],
      ["REQ-05", "TestSourceScheduleAllIngressCapacityBlocked"],
      ["REQ-44", "TestSourceScheduleAllIngressCapacityBlocked"],
      ["REQ-41", "TestPriorOfflineHolderCatchesUpWithSelectedCLI"],
      ["REQ-50", "TestPriorOfflineHolderCatchesUpWithSelectedCLI"],
      ["REQ-51", "TestPriorOfflineHolderCatchesUpWithSelectedCLI"],
      ["REQ-53", "TestExternalScaleCapacity"],
      ["REQ-36", "TestExternalScaleRecoverySlots"],
      ["REQ-53", "TestExternalScaleRecoverySlots"],
      ["REQ-24", "TestExternalScaleHistory"],
      ["REQ-29", "TestExternalScaleHistory"],
      ["REQ-53", "TestExternalScaleHistory"],
      ["REQ-44", "TestOperationalHolderAdmission"],
      ["REQ-53", "TestOperationalHolderAdmission"],
      ["REQ-19", "TestOperationalRetryScope"],
      ["REQ-02", "TestOperationalMixedPreparedHistory"],
      ["REQ-03", "TestOperationalMixedPreparedHistory"],
      ["REQ-05", "TestOperationalMixedPreparedHistory"],
      ["REQ-10", "TestOperationalMixedPreparedHistory"],
      ["REQ-19", "TestOperationalMixedPreparedHistory"],
      ["REQ-20", "TestOperationalMixedPreparedHistory"],
      ["REQ-22", "TestOperationalMixedPreparedHistory"],
      ["REQ-24", "TestOperationalMixedPreparedHistory"],
      ["REQ-26", "TestOperationalMixedPreparedHistory"],
      ["REQ-33", "TestOperationalMixedPreparedHistory"],
      ["REQ-36", "TestOperationalMixedPreparedHistory"],
      ["REQ-44", "TestOperationalMixedPreparedHistory"],
      ["REQ-53", "TestOperationalMixedPreparedHistory"],
      ["REQ-44", "TestOperationalScaleReserve"],
      ["REQ-53", "TestOperationalScaleReserve"],
      ["REQ-10", "TestOperationalKitRejectsAmbiguousMixedSelection"],
      ["REQ-20", "TestOperationalKitRejectsAmbiguousMixedSelection"],
      ["REQ-36", "TestOperationalKitRejectsAmbiguousMixedSelection"],
      ["REQ-33", "TestOperationalRetirementWindow"],
      ["REQ-02", "TestOperationalPayloadPatchAndCancellation"],
      ["REQ-53", "TestOperationalPayloadPatchAndCancellation"],
      ["REQ-27", "TestThreeIndependentAccountsAndRestrictedHolder"],
      ["REQ-29", "TestThreeIndependentAccountsAndRestrictedHolder"],
      ["REQ-53", "TestThreeIndependentAccountsAndRestrictedHolder"],
      ["REQ-31", "TestPeerPublicationCapacityBeforeObjects"],
      ["REQ-44", "TestPeerPublicationCapacityBeforeObjects"],
      ["REQ-44", "TestPeerCatalogCapacityOnBeginFailure"],
      ["REQ-44", "TestPeerCatalogCapacityWire"],
      ["REQ-31", "TestPeerCapacityShortfallSurvivesReopenAndClearsAfterRetry"],
      ["REQ-44", "TestPeerCapacityShortfallSurvivesReopenAndClearsAfterRetry"],
      ["REQ-44", "TestPeerCapacityDiagnosticRequiresCurrentSignedAttempt"],
      ["REQ-50", "TestPriorWriterCompleteReplicaRestoresWithSelectedCLI"],
      ["REQ-51", "TestPriorWriterCompleteReplicaRestoresWithSelectedCLI"],
      ["REQ-35", "TestMaintenanceRejectsUnreadableObjectDirectoryWithoutDamage"],
      ["REQ-42", "TestWorkerTelemetryLatestCompleteSnapshotAge"],
      ["REQ-43", "TestWorkerTelemetryLatestCompleteSnapshotAge"],
      ["REQ-42", "TestWorkerTelemetrySnapshotProfilePreservesQueueOnReopen"],
      ["REQ-42", "TestWorkerTelemetrySnapshotFitsFullExternalPage"],
      ["REQ-02", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-03", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-05", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-19", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-20", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-22", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-24", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-26", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-33", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-36", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-44", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-53", "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance"],
      ["REQ-44", "TestOperationalKitRejectsAliasedOrInvalidAllocation"],
      ["REQ-53", "TestOperationalKitRejectsAliasedOrInvalidAllocation"],
      ["REQ-53", "TestOperationalProcessUsageRejectsRegressionsAndKeepsLifetimePeaks"],
      ["REQ-53", "TestOperationalStorageCountsSharedReferencesAndUniqueInodes"],
      ["REQ-53", "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites"],
      ["REQ-53", "TestOfflineHistoryAcrossMaintenanceAndPolicyChange"],
      ["REQ-02", "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites"],
      ["REQ-04", "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites"],
      ["REQ-08", "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites"],
      ["REQ-36", "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites"],
      ["REQ-20", "TestOfflineHistoryAcrossMaintenanceAndPolicyChange"],
      ["REQ-22", "TestOfflineHistoryAcrossMaintenanceAndPolicyChange"],
      ["REQ-26", "TestOfflineHistoryAcrossMaintenanceAndPolicyChange"],
      ["REQ-33", "TestOfflineHistoryAcrossMaintenanceAndPolicyChange"],
      ["REQ-04", "TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable"],
      ["REQ-05", "TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable"],
      ["REQ-44", "TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable"],
      ["REQ-53", "TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable"],
      ["REQ-09", "test_independent_recovery_after_source_removal"],
      ["REQ-11", "test_independent_recovery_after_source_removal"],
      ["REQ-41", "test_independent_recovery_after_source_removal"],
      ["REQ-46", "test_independent_recovery_after_source_removal"],
      ["REQ-51", "test_independent_recovery_after_source_removal"],
      ["REQ-19", "TestWorkerIngressVolumeLossBeforeReceipt"],
      ["REQ-39", "TestWorkerIngressVolumeLossBeforeReceipt"],
      ["REQ-39", "TestIngressUnavailableVolumeIsNotAMissingObject"],
      ["REQ-48", "TestIngressUnavailableVolumeIsNotAMissingObject"],
      ["REQ-44", "test_strict_reserve_before_disk_and_each_boot"],
      ["REQ-53", "test_strict_reserve_before_disk_and_each_boot"],
      ["REQ-44", "test_gzip_trailer_counts_towards_limit"],
      ["REQ-53", "test_writer_refuses_before_append"],
      ["REQ-39", "test_optimized_controller_refuses_before_reading_host_state"],
      ["REQ-53", "test_optimized_controller_refuses_before_reading_host_state"],
      ["REQ-39", "test_all_phases_and_every_required_line"],
      ["REQ-39", "test_only_exact_guest_diagnostics_before_boot"],
      ["REQ-39", "test_delayed_volume_requires_two_distinct_tests_in_order"],
      ["REQ-51", "TestVMUnlockFixture"],
      ["REQ-11", "TestMaintenanceMeasuresUniqueObjectBytes"],
      ["REQ-44", "TestMaintenanceMeasuresUniqueObjectBytes"],
      ["REQ-53", "TestMaintenanceMeasuresUniqueObjectBytes"],
      ["REQ-33", "TestMaintenanceBytesRequireDurableGC"],
      ["REQ-53", "TestMaintenanceBytesRequireDurableGC"],
      ["REQ-04", "TestAsymmetricDeferredTimingScope"],
      ["REQ-05", "TestAsymmetricDeferredTimingScope"],
      ["REQ-42", "TestAsymmetricDeferredTimingScope"],
      ["REQ-13", "TestExternalPublicationReadbackTimeoutResumesBothProtocols"],
      ["REQ-28", "TestExternalPublicationReadbackTimeoutResumesBothProtocols"],
      ["REQ-39", "test_current_clean_installation"],
      ["REQ-39", "TestCLIBootstrapRequiresExplicitIsolatedPlan"],
      ["REQ-51", "TestCLIBootstrapRequiresExplicitIsolatedPlan"],
      ["REQ-39", "TestBootstrapPlanRejectsUntrustedInputsBeforeEnrollment"],
      ["REQ-39", "TestBootstrapEnrollmentRequiresUnchangedApprovedPlan"],
      ["REQ-51", "TestBootstrapEnrollmentRequiresUnchangedApprovedPlan"],
      ["REQ-39", "TestBootstrapActivationPreservesEnrolledState"],
      ["REQ-41", "TestCatalogUpgradeAuthenticatesFutureEnvelope"],
      ["REQ-41", "TestCatalogUpgradeRejectsInvalidEnvelopes"],
      ["REQ-41", "TestCatalogUpgradeSizeLimit"],
      ["REQ-41", "TestDiskCatalogUpgradePreservesHistory"],
      ["REQ-41", "TestDiskCatalogUpgradeBeforeDeferredDiagnosis"],
      ["REQ-41", "TestDiskCatalogUpgradeBlocksUnindexedGC"],
      ["REQ-41", "TestDiskInvalidFutureSignatureStillRecordsDamage"],
      ["REQ-41", "TestPeerNewerCatalogRequiresUpgradePreservesComplete"],
      ["REQ-41", "TestPeerUpgradeStatusRequiresExactCatalogResponse"],
      ["REQ-41", "TestWorkerCatalogUpgradeBlocksUntilExplicitRetry"],
      ["REQ-41", "TestIngressFutureCatalogCannotCompleteOrFenceSession"],
      ["REQ-41", "TestCLIStableErrorsDoNotExposeSensitivePaths"],
      ["REQ-51", "test_current_clean_installation"],
      ["REQ-13", "TestReceiveBatchCatalogBoundaries"],
      ["REQ-22", "TestReceiveBatchCatalogBoundaries"],
      ["REQ-34", "TestReceiveBatchCatalogBoundaries"],
      ["REQ-53", "TestReceiveBatchCatalogBoundaries"],
      ["REQ-13", "TestReceiveCatalogRequiresExactBinding"],
      ["REQ-22", "TestReceiveCatalogRequiresExactBinding"],
      ["REQ-53", "TestIngressAT03HTTPHandlerTiming"],
      ["REQ-07", "TestBootstrapSameEndpointSeparatesNamespaceCredentials"],
      ["REQ-38", "TestBootstrapSameEndpointSeparatesNamespaceCredentials"],
      ["REQ-20", "TestSignedForkFencesDomainAfterReopen"],
      ["REQ-21", "TestSignedForkFencesDomainAfterReopen"],
      ["REQ-48", "TestSignedForkFencesDomainAfterReopen"],
      ["REQ-21", "TestSignedForkBlocksIncompleteReception"],
      ["REQ-22", "TestSignedForkBlocksIncompleteReception"],
      ["REQ-21", "TestSignedForkBlocksRetirement"],
      ["REQ-32", "TestSignedForkBlocksRetirement"],
      ["REQ-33", "TestSignedForkBlocksRetirement"],
      ["REQ-21", "TestSignedForkSurvivesWorkerIndexRecovery"],
      ["REQ-50", "TestSignedForkSurvivesWorkerIndexRecovery"],
      ["REQ-21", "TestSignedForkDuringBatchFetchRejectsLatePayload"],
      ["REQ-22", "TestSignedForkDuringBatchFetchRejectsLatePayload"],
      ["REQ-19", "TestSignedForkLostReplyPreservesWorkerIndex"],
      ["REQ-21", "TestSignedForkLostReplyPreservesWorkerIndex"],
      ["REQ-21", "TestSignedForkAfterRetirement"],
      ["REQ-32", "TestSignedForkAfterRetirement"],
      ["REQ-21", "TestSignedForkCapacityFailureDoesNotClaimConflict"],
      ["REQ-21", "TestLegacyRetirementBlocksAmbiguousHistoryOnly"],
      ["REQ-41", "TestLegacyRetirementBlocksAmbiguousHistoryOnly"],
      ["REQ-50", "TestLegacyRetirementBlocksAmbiguousHistoryOnly"],
      ["REQ-21", "TestBranchIndexRejectsInconsistentSequenceEvidence"],
      ["REQ-48", "TestBranchIndexRejectsInconsistentSequenceEvidence"],
      ["REQ-50", "TestBranchIndexRejectsInconsistentSequenceEvidence"],
      ["REQ-21", "TestRegistryRefusesNewCaptureAfterSignedFork"],
      ["REQ-22", "TestRegistryRefusesNewCaptureAfterSignedFork"],
      ["REQ-20", "TestIngressCoverageAuthenticatesCatalogForkBeforePublication"],
      ["REQ-21", "TestIngressCoverageAuthenticatesCatalogForkBeforePublication"],
      ["REQ-22", "TestIngressCoverageAuthenticatesCatalogForkBeforePublication"],
      ["REQ-21", "TestIngressCoverageRejectsForkBeforeReceipt"],
      ["REQ-22", "TestIngressCoverageRejectsForkBeforeReceipt"],
      ["REQ-21", "TestRegistryCatalogConflictFencesAdmissionAndKeepsReceiptReplay"],
      ["REQ-22", "TestRegistryCatalogConflictFencesAdmissionAndKeepsReceiptReplay"],
      ["REQ-19", "TestPeerPushBindingConflictFencesSignedForkAfterReopen"],
      ["REQ-21", "TestPeerPushBindingConflictFencesSignedForkAfterReopen"],
      ["REQ-40", "TestPeerPushBindingConflictFencesSignedForkAfterReopen"],
      ["REQ-21", "TestWorkerReplicaConflictStatusIsScopedAndReadOnly"],
      ["REQ-37", "TestWorkerReplicaConflictStatusIsScopedAndReadOnly"],
      ["REQ-38", "TestWorkerReplicaConflictStatusIsScopedAndReadOnly"],
      ["REQ-21", "TestWorkerReplicaConflictReportsUnknownAndPreservesHistory"],
      ["REQ-37", "TestWorkerReplicaConflictReportsUnknownAndPreservesHistory"],
      ["REQ-21", "TestCLIReplicaConflictStatusReadsEnrolledDomain"],
      ["REQ-37", "TestCLIReplicaConflictStatusReadsEnrolledDomain"],
      ["REQ-49", "TestCLIReplicaConflictStatusReadsEnrolledDomain"],
      ["REQ-21", "TestLegacyRetiredHeadSurvivesForwardAdmission"],
      ["REQ-50", "TestLegacyRetiredHeadSurvivesForwardAdmission"],
      ["REQ-21", "TestLegacyRetiredHeadDoesNotResolveOtherRetirements"],
      ["REQ-50", "TestLegacyRetiredHeadDoesNotResolveOtherRetirements"],
      ["REQ-21", "TestHistoryAdmissionConflictResponses"],
      ["REQ-40", "TestHistoryAdmissionConflictResponses"],
      ["REQ-19", "TestWorkerHistoryAdmissionRetryBoundary"],
      ["REQ-21", "TestWorkerHistoryAdmissionRetryBoundary"],
      ["REQ-21", "TestWorkerLegacyHistoryBlocksWithoutRecordingFork"],
      ["REQ-40", "TestWorkerLegacyHistoryBlocksWithoutRecordingFork"],
      ["REQ-50", "TestWorkerLegacyHistoryBlocksWithoutRecordingFork"],
      ["REQ-21", "test_branch_state_requires_current_reader"],
      ["REQ-50", "test_branch_state_requires_current_reader"],
      ["REQ-51", "test_branch_state_requires_current_reader"],
      ["REQ-47", "test_downloaded_candidate_install"],
      ["REQ-50", "test_downloaded_candidate_install"],
      ["REQ-51", "test_downloaded_candidate_install"],
      ["REQ-51", "test_bootstrap_and_both_guides_belong_to_the_selected_candidate"],
      ["REQ-51", "test_image_and_enforced_isolation"],
    ].map(([id, name]) => [
      `missing-flow-${id}-${name}`,
      false,
      (v) => {
        const item = v.requirements.find((r) => r.id === id);
        item.checks = item.checks.filter((c) => c.name !== name);
      },
    ]),
    ...["REQ-09", "REQ-44"].map((id) => [
      `missing-retained-edits-${id}`,
      false,
      (v) => {
        const item = v.requirements.find((r) => r.id === id);
        item.checks = item.checks.filter(
          (c) => c.name !== "TestSourceIngressAT03RetainsEditedAndRenamedVersions",
        );
      },
    ]),
    [
      "misattributed-lifecycle-result",
      false,
      (v) => {
        v.requirements
          .find((r) => r.id === "REQ-04")
          .checks.push({
            path: "scripts/test_guest_storage.py",
            name: "test_btrfs_lifecycle_binds_each_result_to_its_step_and_boot",
          });
      },
    ],
    [
      "missing-guest-check",
      false,
      (v) => {
        v.requirements
          .find((r) => r.id === "REQ-39")
          .checks.push({
            path: "scripts/test_vm_evidence.py",
            name: "test_missing_guest_assertion",
          });
      },
    ],
    [
      "missing-container-check",
      false,
      (v) => {
        container(v).name = "test_nonexistent_container_case";
      },
    ],
    [
      "unregistered-container-function",
      false,
      (v) => {
        container(v).name = "test_defined_but_unregistered";
        fs.appendFileSync(
          path.join(fixture, "scripts/check-container.py"),
          "\ndef test_defined_but_unregistered(suite):\n    pass\n",
        );
      },
    ],
    [
      "missing-artifact-check",
      false,
      (v) => {
        artifact(v).name = "test_nonexistent_artifact_case";
      },
    ],
    [
      "unapproved-artifact-path",
      false,
      (v) => {
        artifact(v).path = "scripts/build-release.py";
      },
    ],
    [
      "unregistered-artifact-function",
      false,
      (v) => {
        artifact(v).name = "test_defined_but_unregistered";
        fs.appendFileSync(
          path.join(fixture, "scripts/check-release.py"),
          "\ndef test_defined_but_unregistered(root, digest, work):\n    pass\n",
        );
      },
    ],
    [
      "unknown-browser-scenario",
      false,
      (v) => {
        browser(v).name = "nonexistent browser journey";
      },
    ],
    [
      "unapproved-browser-path",
      false,
      (v) => {
        browser(v).path = "scripts/check-docs.mjs";
      },
    ],
    [
      "missing-go-symbol",
      false,
      (v) => {
        go(v).name = "TestNonexistentTraceabilityScenario";
      },
    ],
    [
      "missing-monitoring-scenario",
      false,
      (v) => {
        monitoring(v).name = "Nonexistent watchdog scenario";
      },
    ],
    [
      "component-proof-is-not-full-acceptance",
      false,
      (v) => {
        v.acceptance[0].state = "PASS";
      },
    ],
  ]) {
    const value = structuredClone(original);
    mutate(value);
    fs.writeFileSync(file, JSON.stringify(value));
    const result = spawnSync(process.execPath, ["scripts/check-docs.mjs"], {
      cwd: fixture,
      encoding: "utf8",
      timeout: 15000,
    });
    assert.equal(result.error, undefined, `${name}: checker did not run`);
    assert.equal(result.status === 0, accepted, `${name}: unexpected checker result`);
    cases.push({ name, outcome: accepted ? "accepted" : "rejected" });
  }
  console.log(
    JSON.stringify({
      checks: cases,
      scope: "actual source traceability checker",
      externalServices: false,
    }),
  );
} finally {
  guard();
  fs.rmSync(fixture, { recursive: true, force: true });
}
