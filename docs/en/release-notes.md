# Development candidate release notes

[Русский](../ru/release-notes.md)

- Offline policy, enrollment and grant signing now requires a writable output directory owned by the operator without group or public write access. Reserve space for the [private issuance journal](worker-install.md#verify-an-issuance-receipt) and one staged document. Grant bytes and command responses keep their previous formats. An older signer cannot finish a pending audit. Keep the matching executable until you reconcile it.

- Candidate v3 binds nine private console modules and the native CLI to one manifest. Verify the archive before staging. The existing worker image and backup formats are unchanged.

- Save an exact file version with `export-replica-kit` or `export-external-kit`. The owner can verify and restore the encrypted kit offline with the recovery key.
- Look up a version by its original name with `list-replica` or `list-external`. Keep the plaintext list on the owner machine. A restore is still necessary to confirm the data.
- For a new worker, use `--prepare-candidate` and the saved data filesystem ID. Review the preparation and enrollment plans separately. The installer leaves existing directories untouched during preparation.
- Run `outpost-kit --help` for the first steps. The [first file backup](worker-install.md#first-file-backup) uses the packaged binary to back up and restore two file versions without a worker, Docker or a network. Choose the worker's receiving role before previewing its installation.

Use the [first installation guide](worker-install.md) and `install/bootstrap-worker.py` from the same verified candidate. The installer leaves the worker stopped. The owner supplies the identity, trust anchor and signed policy separately.

This is an experimental development candidate. It is not an accepted production release. Select the exact source commit, CI run, attempt, native architecture and independently retained candidate digest before downloading or executing its artifacts.

The candidate provides Linux amd64 and arm64 programs for source capture, peer replication, S3-compatible and WebDAV uploads, owner recovery and the management API/interface. Workers hold ciphertext without data decryption keys. Capture encrypts content and original paths before transfer. Retained file versions share unchanged encrypted blocks and remain independently recoverable with the corresponding owner material. Placement and transit permissions apply per domain.

Recent changes add exact continuation of a durably staged catalog, frozen maintenance-plan checkpoint restoration and combined primary-index/retention/pending-plan recovery. Combined metadata recovery requires the current signed index copy, its exact anti-rollback anchor, enrolled node key and immutable dependencies. It does not reconstruct a lost volume or authorize new deletion candidates.

The distribution includes checksums, license notices, packaging inputs and a binary-bound CycloneDX inventory. The CI candidate binds these files and both language versions of these notes to the selected commit and run. Provenance is a CI declaration checked against independently selected Actions metadata, not a release signature or a claim of current backup health.

Compatibility is format-specific. Inspect the selected CLI's `version` result and the source-bound installation documentation. The native CI baseline is the documented previous implementation, not a previously published production image. Keep existing owner kits and independent rollback evidence; never reset a replica format to make an upgrade succeed.

Whole-product acceptance remains open. In particular, full-scale distributed timing, topology and provider admission, the controlled G3 throughput profile, complete-volume loss, installed cold boot and operational RPO/RTO/costs require their own evidence. The live product requirement map retains these gates. CI artifacts expire after their stated retention period; preserve an accepted candidate and its independent selection evidence in owner-controlled storage. No migration, deployment, network change or notification is performed by downloading or verifying the package.

## First use

- Owners can check one generation against every assigned holder and external target, see which copy is older, and distinguish current evidence from a historical upload.

- The owner can review changed routes before publication. Workers give preference to ready targets with spare request capacity. `verify-kit` and `restore-kit` now refuse duplicate flags, including repeated versions.

- Use `outpost signing-keygen` for the [first owner and planner key pairs](worker-install.md#first-signing-keys-and-receiver-policy). The [source walkthrough](worker-install.md#prepare-the-first-source) ends with an offline restore of a sample file.

Run `outpost`, `outpost help` or `outpost --help` for the same JSON response. `result.about.en` and `result.about.ru` explain what Outpost does and how to check the installed build. The first command, `outpost version`, needs no configuration and leaves backups untouched. The full command list remains in `result.commands`.

## Formats this candidate can read

Run `outpost version` from the verified installation. Check `revision` separately against the commit selected for the candidate and recorded in its manifest. Compare the remaining 24 fields with the identical JSON in both editions of these notes.

Each `Read` array lists formats the corresponding reader accepts subject to its normal validation. A single identifier names a base format or profile. For example, `worker` identifies version 2 while `workerRead` includes versions 1 through 4. An older reader may reject data written by this candidate.

`managementReportRead` lists signed node report formats 1 through 10 in order. Upgrade the management service and offline snapshot readers first. Verify their lists with `outpost version` before upgrading workers. Peer discovery can emit v7. A pending restore with [individual controls](trusted-recovery.md#pause-one-restore) requires at least v8. A measured space shortfall on a blocked peer job requires v9 or later. Two scheduled audit results for different generations on one target require v10. Set `enablePeerCapacityReport` and `enableExternalHistoryReport` only after all readers are ready. The worker selects the earliest compatible format. Clearing an option does not convert queued reports. New controls also require a compatible command client and executor.

Before rollback, check that the earlier readers support the reports in worker queues, the management registry and retained snapshots. Acknowledging a pending report can leave a copy in the registry. If compatibility is unknown or a newer format is present that the earlier build cannot read, keep a compatible reader. Preserve the queue, sequence and original signed bytes for retry.

`replicaStateRead` covers index versions 2 through 6. A legacy `state.json` with embedded catalogs and format `outpost-generation-1` requires explicit migration before opening the replica. The same identifier remains valid for a standalone catalog. No support periods or retirement dates have been set for older formats.

Before switching binaries, run `outpost version` on the candidate and check both entries in `peerJournalRead`. Preserve the entire `peer` directory in a consistent snapshot. Existing journals remain readable. The first successful write that takes the journal above 1024 entries turns `jobs.json` into an index of pages. To roll back after that point, keep a compatible reader or restore a consistent pre-upgrade snapshot. Never combine `jobs.json` with pages from another snapshot.

Run the download and installation verifier with Python assertions enabled. Both verification and installation refuse optimized Python before creating a work directory or unpacking the archive.

For paired checks on Linux, set `OUTPOST_PREVIOUS_CLI`, `OUTPOST_PREVIOUS_V7_CLI`, `OUTPOST_PREVIOUS_V8_CLI` and `OUTPOST_CURRENT_CLI` to absolute paths of verified executables with distinct full build revisions. Use readers through v6, v7, v8 and v9 respectively. Run `go test ./internal/worker -run '^TestWorker(Restore|PeerCapacity)?ReportUpgradeActualCLI$' -count=1 -v -timeout=15m` on an isolated test volume. The current reader must replay the earlier pending reports byte for byte after a lost reply. The earlier reader must refuse a newer pending report without changing it. The v7 reader gets a separate compatible copy of the test state to isolate the queue check. The v8 upgrade exercises both PUSH and PULL with a real refusal for insufficient space. A skipped case provides no upgrade evidence.

<!-- outpost-reader-contract-1 -->

```json
{
  "bootstrap": "outpost-bootstrap-2",
  "cli": "outpost-cli-1",
  "config": "outpost-control-1",
  "configRead": ["outpost-control-1", "outpost-control-2"],
  "fileKit": "outpost-filekit-1",
  "fileKitRead": ["outpost-filekit-1", "outpost-filekit-2"],
  "generation": "outpost-generation-1",
  "ingressRegistryRead": ["outpost-ingress-registry-1", "outpost-ingress-registry-2"],
  "managementReportRead": [
    "outpost-management-report-1",
    "outpost-management-report-2",
    "outpost-management-report-3",
    "outpost-management-report-4",
    "outpost-management-report-5",
    "outpost-management-report-6",
    "outpost-management-report-7",
    "outpost-management-report-8",
    "outpost-management-report-9",
    "outpost-management-report-10"
  ],
  "managementService": "outpost-management-service-1",
  "managementSnapshot": "outpost-management-snapshot-1",
  "ownerRecoveryPackage": "outpost-owner-recovery-1",
  "peerJournalRead": ["outpost-peer-1", "outpost-peer-journal-2"],
  "preparedExport": "outpost-prepared-export-1",
  "preparedMetadataExport": "outpost-prepared-export-2",
  "processIsolation": "outpost-process-isolation-1",
  "recovery": "outpost-trusted-recovery-1",
  "replicaState": "outpost-replica-state-2",
  "replicaStateRead": [
    "outpost-replica-state-2",
    "outpost-replica-state-3",
    "outpost-replica-state-4",
    "outpost-replica-state-5",
    "outpost-replica-state-6"
  ],
  "sourcePrepared": "outpost-source-agent-prepared-1",
  "sourceReceiptRecovery": "outpost-source-receipt-recovery-1",
  "sourceSettlement": "outpost-source-settlement-1",
  "worker": "outpost-worker-2",
  "workerRead": ["outpost-worker-1", "outpost-worker-2", "outpost-worker-3", "outpost-worker-4"]
}
```

<!-- /outpost-reader-contract-1 -->
