# Outpost

[Русский](README.ru.md) | [Candidate release notes](docs/en/release-notes.md)

Run `outpost --help` for the first step in English and Russian. Compare `outpost version` with the verified candidate manifest before starting a worker.

[Stage the private consoles](docs/en/worker-install.md#private-role-files) from the same verified candidate as the source CLI. Keep the web bridge, management process and source in separate roles. To check native startup after download, run `--probe-roles` separately in isolation.

Outpost encrypts files at the source so you can restore an earlier version from an exported kit even when the original storage and other nodes are offline.

![Outpost encrypts data before sending copies to permitted nodes and external storage](docs/assets/architecture.svg)

## Back up and restore your first file

Try `outpost-kit` with a test file on one Linux machine. You need no running services. This is a development candidate for amd64 and arm64.

1. **[Verify the download](docs/en/distribution.md#downloadable-ci-candidates).** Use `--verify-only` for the CI ZIP. It checks the commit, architecture and digests against the independent job receipt and artifact metadata, then leaves the verified files in `selected/`.
2. **[Back up two versions](docs/en/worker-install.md#first-file-backup).** Follow the example to create an owner key and encrypt a file. Save the file and version IDs, edit the file and use those IDs with `--file` and `--previous` for the second backup.
3. **[Restore the first version offline](docs/en/file-kit-format.md#standalone-recovery).** Create a recovery key with `recovery-key` and export the first version with `export`. Run `restore` with that kit, the recovery key and the saved first version ID. Compare the restored bytes with the original contents.

Keep both keys separate from the kit. A newly generated key cannot recover an existing backup.

If you have the recovery key and a trusted generation ID but have lost the file version ID, [find it by name](docs/en/owner-recovery-package.md#find-a-version-by-name) on a replica or in online storage. Keep the resulting list private. [Save the selected version as an encrypted kit](docs/en/owner-recovery-package.md#save-one-version-for-offline-recovery) to restore it later without the replica, cloud storage or catalog.

If you interrupt a [restore](docs/en/owner-recovery-package.md#cancel-a-file-restore), check the destination before retrying. An interrupt can arrive after the restored directory becomes visible.

## Connect nodes

A successful empty attribute list is valid even when the filesystem initially reports space for hidden names. Errors reading the list or visible values still stop capture.

After a trusted administrator prepares the source and grants, open the [first-run wizard](docs/en/worker-install.md#first-run-wizard) over SSH. Choose the folder, check the receiver against its signed policy and set the backup limit. You can also use an existing profile. Confirm setup and each manual backup separately, then check the receipt and test recovery.

Each [scheduled source pass](docs/en/source-scheduling.md) observes the local policy deadline, including the default ten-minute attempt. If publication stops, the source keeps the previous checkpoint and can resume the same operation once authorized.

The optional [assigned backup exercise](docs/en/source-scheduling.md) runs through two actual 15-minute intervals. It takes the control service offline, restarts the source and restores both versions from the receiver.

[Transfer progress](docs/en/peer-transfer.md) shows how many of the missing bytes the receiver has confirmed in the current PUSH or PULL attempt. After a retry, the remaining work can be smaller. Check publication separately before counting a replica.

If a command has no result yet, use **Refresh receipt** in the [operation journal](docs/en/management-ui.md). An acknowledgement can be lost even after the receiver has applied the command.

When regular report requests are busy, the [private management console](docs/en/management-ui.md) reserves capacity to refresh the operator session and submit a command. An admission receipt is the first step. Check that the worker has applied the pause.

A worker [checks its upload authority](docs/en/upload-queue.md) just before a write, including a retry or the final publication marker. After a pause or a policy change it leaves the durable queue available for a newly authorized attempt.

The owner can authorize [repair of missing external parts](docs/en/external-upload.md) for a bounded set of retained generations. The latest complete generation remains the default when repair is enabled. Older copies require explicit coverage in both the audit and repair windows.

The [source schedule](docs/en/source-scheduling.md) warns the owner when a new backup cannot start before the current authorization expires. Check the actual capture result separately.

The [policy preview](docs/en/management-ui.md) can total the encrypted objects in every generation of one reported replication route. Shared objects count once. Check space at the recipient separately.

The [owner preview](docs/en/management-api.md) shows which data routes a policy allows or removes. [Uploads](docs/en/external-upload.md#choosing-the-next-upload-target) can start on another target while one is busy. Use exactly one version ID when checking or restoring an offline kit.

The [asymmetric transfer check](docs/en/asymmetric-source.md) counts only successful primary object writes for that capture. Each must finish before the catalog becomes durable. Later replication to the slower holder is measured separately.

With [two full copies](docs/en/asymmetric-source.md#waiting-for-the-second-receiver), the source checks reused blocks on both receivers in parallel. Once the first receiver has confirmed the catalog, the source waits for the second without resending the catalog to the first in the same session.

With split coverage, a receiver checks its assigned blocks again before returning a receipt, including on retries. A lost block or a missing pin on a reused generation prevents that receipt from authorizing snapshot release.

When verifying a large replica, the worker [counts useful local reads toward the polling interval](docs/en/asymmetric-source.md). The receiver can also [reuse a decoded checkpoint](docs/en/source-ingress.md) after rereading the file and checking its exact contents.

On a shared worker link, [a new capture can take priority](docs/en/asymmetric-source.md) over background replication in either direction. When an authorized peer resumes, the sender [retries the same job](docs/en/autonomous-replication.md#resume-after-a-peer-pause) without another command. If a domain's access window expires, inventory and repair queries wait for a new signed configuration. The job list also shows confirmed reasons for blocked external uploads.

[Check one generation](docs/en/management-ui.md#which-destinations-have-this-generation) to see which holders and external targets have a confirmed copy. A recent report alone does not establish that the node has caught up. If the scope or counts do not match, refresh the view before using the result.

For a new test domain, [create independent signing keys and the first receiver policy](docs/en/worker-install.md#first-signing-keys-and-receiver-policy). Then [enroll a source and restore a sample](docs/en/worker-install.md#prepare-the-first-source). If you use central management, [configure the service](docs/en/management-service.md#first-service-profile) and [register the node](docs/en/management-api.md#enroll-the-first-node) separately.

A trusted owner can [select a version from online S3-compatible or WebDAV storage](docs/en/owner-recovery-package.md#choose-an-external-version-in-the-browser). Review all names and the destination before confirming the download. The keys and decrypted file list stay on the recovery workstation.

In the private [recovery panels](docs/en/owner-recovery-package.md), refresh to see verified blocks for a selected version. Pause to keep the current operation and resume before the deadline, or stop and review the outcome. A confirmed stop requires a new selection and starts the next read from the beginning.

To recover one file without staging a full replica, [list versions and restore from one reachable holder](docs/en/owner-recovery-package.md#read-one-version-from-a-holder) on a dedicated trusted reader. Leave decryption keys off the backup agent and management server. The [private owner console](docs/en/owner-recovery-package.md#select-a-version-in-the-owner-browser) lets you review all names and confirm a single version. It shows verified bytes and any outstanding hold separately.

[Management and source on one host](docs/en/worker-install.md#management-and-source-on-one-host) covers the separate registry, private browser gateway and backup agent.

The [preparation step](docs/en/worker-install.md#prepare-the-worker-image-and-directories) checks the selected data disk and previews a local build. Approve the plan to build the image from the verified download and create two empty directories.

[Install a worker](docs/en/worker-install.md) with its own TLS identity and an owner-signed policy. Installation leaves it stopped. Configure [recipients and routes](docs/en/peer-transfer.md#trust-and-routes) and the [source agent](docs/en/source-agent.md) separately. A local restore checks the file kit only. [Full system acceptance](docs/en/roadmap.md) is still open.

Use the web console to [pause or resume one restore](docs/en/trusted-recovery.md#pause-one-restore) without suspending backup of its domain. The [command contract](docs/en/management-api.md#pause-one-restore) binds each action to the original request and signed observation. Check reader compatibility before enabling it.

Once a holder accepts a new policy, the [running worker](docs/en/worker-install.md) checks it before admitting another inbound transfer, even on an existing connection.

Outgoing [peer requests](docs/en/peer-transfer.md) check the holder's accepted policy on each attempt. A stale sender cannot use its next retry to continue through a withdrawn route.

When a receiver is updating its slot registry, a new capture can retry the same intent after the indicated delay. A successful readiness check alone does not reserve a slot.

When rebuilding a replica from [external generations](docs/en/external-upload.md#complete-generations-and-recovery), Outpost downloads missing objects and verifies all content locally before publishing each generation. It can reuse local bytes across versions.

A source can pause locally while its installation receipt is still on the way to management. When connectivity returns it can resend the same receipt and separately report the pause. Neither action starts another backup.

If the [browser's operation journal](docs/en/management-ui.md#pause-while-reports-are-slow) has 16 unresolved entries, it has room for one more pause. Keep the original request when retrying after a lost reply.

For a PUSH repair scan, the worker checks the signed policy on disk before asking the recipient for its repair list. An old view cannot start another scan after the owner withdraws the route.

When a peer replies after a route withdrawal or pause has reached the worker, the worker checks the queue again before scheduling transfers. Earlier jobs and receipts survive.

When no single copy is complete, [check the surviving objects](docs/en/integrity-repair.md) and restore the chosen version from complementary local and external copies. The owner pins the reader list and the signed generation. A failed remote read leaves the loss assessment open.

When sharing an endpoint, [separate the worker directories and budgets](docs/en/worker-install.md) for each tenant. Each domain also needs its own access to the external namespace.

Run `outpost-kit restore --help` for the offline restore options. [Interpret recovery failures](docs/en/worker-install.md) before retrying a restore.

The [management panel](docs/en/management-ui.md) uses IBM Carbon with a section rail on wide displays and compact navigation on smaller screens. Its stylesheet ships with the binary.

## Planned workflows

- Back up a dataset once at the source and distribute complete encrypted replicas across permitted nodes.
- Restore one retained file version independently, including when other nodes and the control plane are unavailable.
- Reconcile and repair replicas after weeks or months offline, using authorized intermediate nodes when direct links are impossible.

The [asymmetric capture check](docs/en/asymmetric-source.md) distinguishes a measured transfer from evidence that both fast receivers accepted different objects concurrently. Each paired baseline needs a positive overlap of successful initial PUTs.

In split coverage, newly encrypted packs can use both receivers even when their final destination is the same holder. The first receiver accepts each pack durably and any required handoff still precedes completion.

## Storage and privacy

Policies distinguish **trusted nodes**, **untrusted nodes** and **external storage** using S3-compatible APIs or WebDAV. Each dataset selects permitted categories, concrete recipients and transit routes. Untrusted workers receive ciphertext without decryption keys. Trusted worker status alone grants no decryption rights. External storage is a backend, not an implicit worker.

Names and file metadata are encrypted at the source. Technical sizes, timing and block-reuse patterns are not hidden. A complete replica covers its assigned datasets and retained versions. Every cloud target must be independently complete for its assignments; eligible workers divide uploads.

## Read and check this repository

```sh
git clone https://github.com/nd4y/outpost.git
cd outpost
npm ci --prefix .standards --ignore-scripts --no-audit --no-fund
node .standards/install-gitleaks.mjs
node .standards/install-hooks.mjs
node .standards/check.mjs structure
node scripts/check-docs.mjs
node scripts/check-format.mjs
```

These commands validate documentation and the standard toolkit. They do not start a backup service. Development requires Git, Node.js 22+, npm, tar and a POSIX shell for hooks; CI pins its exact versions. The G1 CLI targets Linux and reuses the pinned restic chunker with standard Go cryptography. The older restic 0.19.1 experiment remains a comparison; planned workers target Linux amd64/arm64.

## Documentation

- [Project passport and workflows](docs/en/project.md)
- [Technical specification 1.5](docs/en/specification.md)
- [Milestones and open acceptance](docs/en/roadmap.md)
- [Product completion and signed configuration](docs/en/product-development.md)
- [Development standard and commands](docs/en/development-standard.md)
- [Audit against all 45 rules](docs/en/standard-review.md)
- [G1 executable experiment and limits](docs/en/g1-prototype.md)
- [Independent file-kit format and engine decision](docs/en/file-kit-format.md)
- [G1 acceptance, cost bounds and commands](docs/en/g1-acceptance.md)
- [Infrastructure profile contract](docs/en/infrastructure-profile.md)
- [Machine-readable requirement trace](docs/requirements.json)
- [G1 requirements linked to executable checks](docs/g1-trace.json)
- [G2 generation and replica contracts](docs/en/generation-replicas.md)
- [G2 scoped requirement-to-check trace](docs/g2-trace.json)
- [G3 peer protocol, evidence and limits](docs/en/peer-transfer.md) - check `peerJournalRead` before upgrading a node that keeps a long transfer history.
- [Distributed external upload, recovery and limits](docs/en/external-upload.md) - S3-compatible and WebDAV targets with bounded repeated capability checks.
- [Delayed archive recovery](docs/en/archive-recovery.md) - selected S3 retrieval with signed part maps, bounded cost and a temporary availability window.
- [Autonomous external planning](docs/en/delegated-upload.md)
- [Immutable-object readback reuse contract](docs/en/readback-reuse.md)
- [G3 scoped requirement-to-check trace](docs/g3-trace.json)
- [Previous Outpost receiver](https://github.com/nd4y/outpost-legacy)

[Repository checks](https://github.com/nd4y/outpost/actions) assess source/documentation mechanics. Product builds, releases, installation, restore and runtime acceptance remain separate. The pinned toolkit is autonomous and needs no private-repository credentials. CI verifies the unchanged scanner checksum even when using the official release API download route.

## Support and licensing

Track design defects and scoped proposals in [Issues](https://github.com/nd4y/outpost/issues). Use [SECURITY.md](SECURITY.md) for sensitive reports. No runtime compatibility or response-time SLA is promised at this stage. [CONTRIBUTING.md](CONTRIBUTING.md) explains bilingual PRs and owner merges.

Original project material is [MIT licensed](LICENSE). The vendored toolkit retains its [MIT notice](.standards/LICENSE). Restic and other future runtime dependencies retain their own licenses; none is bundled as a product release here.

<details>
<summary>Development notes and verification history</summary>

The [external audit history](docs/en/management-api.md#scheduled-external-audits-across-generations-v10) can show a missing older generation alongside a healthy newer copy on the same target. Upgrade all readers before enabling `enableExternalHistoryReport` on the worker.

Set [an offline deadline per domain](docs/en/management-api.md) to pause one domain while other backups continue.

The [browser evidence archive](docs/en/component-acceptance.md) includes the Chromium version and eight keyboard focus contrast measurements.

The [job report](docs/en/management-api.md) includes work still waiting for its first transfer slot. A confirmed pause remains visible until every applicable hold is released.

The [Go test report](docs/en/component-acceptance.md) lists skipped and partially exercised checks for each tested revision. Use the exact source tree to interpret the result.

[Operational checks](docs/en/component-acceptance.md) sample the free space on the volume holding replica B before maintenance and after reopening. Concurrent writes can reduce free space even if the replica removes objects.

The [maintenance report](docs/en/file-kit-format.md) shows how many encoded bytes the store removed and kept. If the [operator interface](docs/en/management-ui.md) cannot read a node report, it blocks new commands and retries for that selection.

Before signing a new generation, the source checks that its roots and file descriptions fit the [64 MiB recovery limit](docs/en/generation-replicas.md). When restoring a local replica, choose a new directory outside the replica so decrypted files stay separate from the encrypted copy.

After a reconnect, a successful [inventory](docs/en/generation-replicas.md#retained-history-admission) gives the newest available generation a turn ahead of older pending copies on the same route. A separate turn keeps history moving when more changes arrive.

The [history test](docs/en/generation-replicas.md) restores the old version while the next transfer is interrupted. The [operator interface](docs/en/component-acceptance.md) keeps the last report visible when the reporting service is unavailable.

The [retention check](docs/en/generation-replicas.md) protects unfinished transfers even when a signed permit names them. You can [list retained generations by external target](docs/en/external-upload.md) without contacting storage.

When a peer queue is nearly full, [authorized repairs](docs/en/integrity-repair.md#authorized-autonomous-repair) can use the remaining slots before a batch of retained generations. Check the repair receipt and the current condition of the replica separately.

The [local media report](docs/en/integrity-repair.md) distinguishes suspected storage damage from the outcome of an individual repair. The [worker checks](docs/en/autonomous-replication.md) cover restart without the control plane and placement through a bridge.

The [parallel capture check](docs/en/asymmetric-source.md) checks how many bytes reached each holder, including relayed objects. It records when the source releases its snapshot and when each holder publishes the complete generation. The readers then verify recovery separately. [Version recovery](docs/en/source-ingress-scale.md) now reports which file is being restored or verified.

Native CI on amd64 and arm64 also [installs the downloaded candidate](docs/en/distribution.md). The report binds the archive selected by the run to the images and recovered bytes.

If the index migration stops midway, [resume index migration](docs/en/distribution.md#resume-an-interrupted-replica-index-migration) with the worker stopped. When a [retired catalog](docs/en/generation-replicas.md) is still identifiable by the last accepted sequence, an upgrade keeps that binding. The [installation check](docs/en/distribution.md) verifies that an earlier image refuses the new index without changing the replica.

The [receiver](docs/en/catalog-publication.md) checks the stored catalog on each fresh read. Within a batch it can use the same verified dependency list after comparing the bytes. [AT-03](docs/en/source-ingress-scale.md) now reports server processing time by request type.

The [installation checks](docs/en/distribution.md) cover a fresh volume and an upgrade on separate fixtures. For recovery evidence, see [capture timing](docs/en/asymmetric-source.md) and [external readback](docs/en/external-upload.md). A shared endpoint test checks that rotating one namespace credential leaves the second namespace readable.

See how [retention protects a restore](docs/en/generation-replicas.md) and [loss assessment](docs/en/integrity-repair.md) distinguishes an offline copy from a lost version. The [telemetry test](docs/en/telemetry.md) also restores a backup while the queue volume is full. If a writer signs conflicting catalogs at one sequence, the replica blocks new publications and deletion. Check the [local conflict record](docs/en/integrity-repair.md).

Check a holder's [local publication journal](docs/en/peer-transfer.md#local-publication-journal) to see who completed a generation. It distinguishes PUSH, PULL, a direct request from the source and local completion by a holder. Rechecking an existing copy leaves the original record unchanged. Admission includes temporary space for the journal.

When a receiver runs low on space, free capacity and retry the same catalog. [Publication accounting](docs/en/peer-transfer.md#retry-durability-and-resource-limits) includes interrupted receipts and the cost of replacing damaged objects.

To see when a holder finished a copy, enable [local publication timing](docs/en/telemetry.md#local-publication-time). It measures the delay from the signed snapshot time to publication on that holder. Compare the same generation across nodes with synchronized clocks.

Enable [per-attempt peer telemetry](docs/en/telemetry.md#traffic-per-peer-transfer-attempt) to separate actual PUSH and PULL body reads, retries and acknowledged objects. The exporter reports a speed only for completed transfers with a complete measurement.

An empty transfer queue can also mean that discovery never reached a peer. [Monitor the last route checks](docs/en/telemetry.md#peer-discovery-with-an-empty-queue) and use separate alerts for unavailable routes, missing evidence and unknown snapshot age.

During a [bridge outage](docs/en/peer-transfer.md), a recipient with an active capture, the signed catalog and all required objects can finish verification after a restart. The recipient waits for the bridge to fetch missing objects and confirm cleanup. The [worker restart test](docs/en/autonomous-replication.md) checks that the original pin survives and a different node at the same address cannot receive requests. See [upload measurements](docs/en/external-upload.md) and [monitoring recovery](docs/en/telemetry.md).

To pause one job, choose Pause in [Operations](docs/en/management-ui.md) and pick the job from the queue. Check its full identifier before submitting. Leaving the identifier empty pauses the whole domain on the selected node. The results table shows the measured object count, restored bytes or elapsed seconds when the worker provides enough information.

The [operation journal](docs/en/management-ui.md) keeps keyboard focus on the same action when a receipt changes. The [queue test](docs/en/upload-queue.md) checks recovery by another worker after an interrupted upload. The browser suite measures focus outline contrast on both sides of a table page break at 200% text size.

When a [receiving peer](docs/en/peer-transfer.md) cannot save a receipt because storage or quota is exhausted, it returns HTTP 507. Restore space and retry with the same operation ID. The [scale check](docs/en/full-external-scale.md) now measures simultaneous successful writes for each generation.

Cloud workers start at different positions in the [part list](docs/en/upload-checkpoints.md). Each worker still needs its current assignment. The initial seal groups [readback checkpoints](docs/en/verification-windows.md) for a new object. A restart rereads every part after the last durable checkpoint.

On restart, the [upload worker](docs/en/upload-checkpoints.md) rechecks pending parts against the target and avoids rewriting matching bindings. The [audit view](docs/en/management-ui.md) keeps keyboard focus when a delayed response replaces the current rows.

The [upload queue](docs/en/upload-queue.md) can fetch fresh credentials for the same target after local expiry. It preserves server throttling across rotation. HTTP 401 and 403 still block the job. During polling the queue rereads its state under lock. It reuses validation only for identical bytes within the same run.

Workers rescan assignments that change during journal preparation. A single worker can group verified acknowledgements across short slots during an initial audit. It also checkpoints a partial batch near the attempt deadline when the audit is off.

Two [source](docs/en/asymmetric-source.md) and [external upload](docs/en/external-upload.md) checks now distinguish successful recovery from ciphertext verification and measure how long three workers actually overlap on distinct part writes. Existing measurements cover earlier versions of the checks.

For new [multi-worker assignments](docs/en/external-upload.md), the signer checks the longest uninterrupted run of one worker, including across weighted cycles. The run can last up to 110 seconds. A new assignment still needs another eligible worker with the complete encrypted generation and working access to the target.

New [direct upload plans](docs/en/external-upload.md) can use `plan.assignment` set to `balanced-v1` to distribute unique data parts evenly among equal-weight workers. Omit the field to keep the original assignment policy. Workers reuse confirmed batch claims only within the signed slot and recheck their assignments after a slot change. A publication retry can reuse matching descriptors and still checks the full generation. WebDAV MOVE retries also reconcile the local staging journal. Small single-worker MOVE jobs prepare local journal files in batches. If a shared data part disappears, the worker revokes saved checks for every affected object in the plan. An interrupted revocation forces fresh reads within that cache scope.

[Current component acceptance](docs/en/component-acceptance.md) verifies downloaded 8c installation/upgrade/rollback, separately versioned predecessor checks, actual pinned Collector logs/metrics and four matched 128 MiB cases with 24 fresh offline restores. The [100 GiB external fixture](docs/en/full-external-scale.md) records seven independent restores using isolated S3-compatible and WebDAV targets. Live target admission and full asymmetric acceptance remain open.

[Copy verification](docs/en/copy-observations.md) can advance across several bounded batches per attempt after it saves progress. A signed observation retains the time of the oldest supporting read. The [asymmetric test profile](docs/en/asymmetric-source.md) records why the previous one-hour synthetic window could not finish a full-size case and defines the window for a corrected run.

The [capacity view](docs/en/management-ui.md) shows the exact file bytes of the latest complete generation on the selected holder when a full restore confirms that size. The volume’s physical use stays separate.

After a verified restore, the [command results](docs/en/management-ui.md) show how many bytes the worker restored and how long it held the command. Measure application recovery separately.

The [management UI](docs/en/management-ui.md) shows the original verification time and scope of a confirmed restore. A verified whole-generation restore provides a dated measurement of logical bytes. The management API can also show the earliest full restore retained in the node's report. Even after a rotation, the service checks each result against the writer epoch in the original command's grant.

Owners can read the original report time for a complete generation on an assigned trusted holder. Running external upload jobs can show the ciphertext part bytes confirmed by the reporting worker. [Policy preview](docs/en/management-api.md) flags a shortfall supported by a fresh signed volume report and shows declared ciphertext volumes for explicit external plans and for one peer transfer with its exact signed catalog. The [Btrfs producer](docs/en/prepared-exports.md) checks the retained snapshot count and optional free-space floor before each new snapshot attempt.

In the [operation journal](docs/en/management-ui.md#interactive-keyboard-review), an abandonment review starts at its heading. Closing the review returns keyboard focus to Activity when focus was still in the review.

The [report wizard](docs/en/report-pull.md#create-both-profiles-from-the-web-interface) prepares matching private profiles from a published policy. Owners can [collect signed reports](docs/en/report-pull.md) from a receiver that cannot connect back to management. The interface shows delivery attempts separately from the age of the receiver's observations.

The [node picker](docs/en/management-ui.md) keeps the selected node while loading further pages.

Keyboard navigation between table pages moves focus to the new page. The audit view ignores late replies from older requests.

[Source](docs/en/source-agent.md) and [worker](docs/en/peer-transfer.md) HTTP body limits are configured locally. [File-kit repack and export](docs/en/file-kit-format.md) check peak extra allocation before writing and support an optional free-space reserve.

The [owner export correction](docs/en/owner-export-mount.md) accepts the same enrolled source after a mount-namespace restart and pins a fresh observation during export. Its bounded HDD controls also cover all configured ingress receivers being unavailable. The prior 100 GiB run completed three captures but failed before recovery export; the [separate composed recovery workflow](docs/en/source-ingress-scale.md) now verifies both retained versions with four fresh offline restores.

[AT-03](docs/en/source-ingress-scale.md#at-03) measures the cost of edits, a same-domain rename and an unchanged repeat. It checks five versions with the packaged reader. Its test grant and TLS certificates are valid for six days.

The [verification work correction](docs/en/verification-batch.md) removes repeated prefix stamp scans while retaining the final publication sweep. Controlled HDD and race checks pass; the failed 36-hour full-size run remains unaccepted.

[Real source expiry](docs/en/source-agent.md#real-authority-expiry-on-the-hdd) now has a current, explicitly enabled HDD receipt for expired ACTIVE retirement and offline split-coverage publication. The three bounded native cases preserve authority, receipt-time and release thresholds; physical 100 GiB and product acceptance remain separate.

The [actual CLI process flow](docs/en/process-flow.md) runs a selected distribution for source capture and two autonomous receiver processes. Its [bounded HDD receipt](docs/cli-process-flow-evidence.json) records outbound-only catch-up after source/center loss, unchanged restart receipts, four independent materialized restores and rejection of wrong artifact selections. The 2 MiB fixture complements the separate full-size and isolation gates.

Each native CI job has 25 minutes for the full sequence including packaging. Individual test deadlines still apply.

The [native installation checks](docs/en/distribution.md) compare running revisions with the selected artifacts. Separate checks cover [damaged file kits](docs/en/filekit-negative.md) and [migration interrupted after the index switch](docs/en/generation-replicas.md).

When [restoring a file](docs/en/file-kit-format.md), choose a destination outside the source store or detached kit. The reader checks the opened parent before staging plaintext, including when a symlink points back into the store.

[Bounded verification windows](docs/en/verification-windows.md) continue peer generation checks across HTTPS requests and cloud object hashing across physical parts. Receipts preserve original read time. Short tests exercise interrupted progress, fresh operations, legacy peers, corruption and independent recovery; this does not close the full product or large-scale gates.

During [catalog publication](docs/en/source-ingress.md), both ordinary and staging-enabled HTTPS receivers can verify up to eight large objects totaling at most 64 MiB from the pinned parent in a separate read-only step. They hash the local ciphertext through a 64 KiB buffer. [Per-step limits](docs/en/catalog-publication.md) for new data remain 8 MiB across up to 256 objects in ordinary mode or one object with staging.

**Stage: M0; G1 accepted, G2/G3 implementation candidates.** The [G1 file-kit format](docs/en/file-kit-format.md) streams files into encrypted objects and restores a selected version without a global repository index. Typed kits also preserve directory attributes and symbolic links without following their targets; regular files retain the original format. There is no production backup service yet. Start with the [specification](docs/en/specification.md) and [G1-G3 feasibility gates](docs/en/roadmap.md). The previous receiver remains in [outpost-legacy](https://github.com/nd4y/outpost-legacy).

The [source-authority CLI check](docs/en/source-agent.md#renewing-source-authority) verifies renewal through a real selected executable and refusal of the migrated state by a pinned source-built predecessor. Its [HDD receipt](docs/source-renewal-cli-evidence.json) keeps the downloaded current revision, comparator origin and native CI stages distinct.

The [direct requirement facets](docs/en/requirement-facets.md) distinguish component/reader pinning, key capabilities and the explicit 180-update profile from adjacent SDK, delegation and ordinary catch-up checks. Links preserve the original execution and acceptance boundaries.

[Focused kit rejection](docs/en/filekit-negative.md) checks the missing final multipart descriptor part, authenticated equal-size part reordering, trailing descriptor data and absent output after version/ciphertext substitution. Both exported kits are scanned for synthetic private markers; [the scoped receipt](docs/filekit-negative-evidence.json) keeps placement and full-scale admission separate.

The [G1 acceptance record](docs/en/g1-acceptance.md) covers encrypted names, old/new versions, attributes, multipart descriptors, tamper rejection, actual SIGKILL boundaries and concurrent maintenance. Its physical 100 GiB/8 MiB run passed all 23 phases, including independent old/new recovery after repack and retirement. Added ciphertext and metadata for the contiguous change total 31,103,218 bytes, below 128 MiB. The [scoped receipt](docs/g1-scale-evidence.json) identifies the tested source and costs; G2/G3, whole-product acceptance and production deployment remain separate.

The local CLI accepts regular source and owner-key files. It rejects symbolic links and named pipes without waiting for a pipe writer; recovery keys must have private filesystem permissions. Restored names must fit Linux byte limits (255 per component, 4095 per relative path), so unsupported names fail before capture.

The [G2 generation/replica candidate](docs/en/generation-replicas.md) adds signed complete catalogs, keyless reception, restart-safe progress, persistent pins and separately authorized cleanup. Its compact local history index has explicit migration and guarded rollback commands; wire catalogs and existing file kits remain compatible. Small HDD tests cover checkpoint catch-up, source repack, actual process termination and independent old/new restoration. Heavy scale/endurance tests remain deferred; this is not full G2 acceptance or a network service.

The [bounded G2 receipt](docs/g2-history-evidence.json) records180actual64KiB updates with the third holder offline, interrupted direct catch-up and independent old/new recovery. A separate holder check covers real TLS epoch transition, old-branch revocation and persistent rollback fences. These checks do not accept full distributed scale.

When an [approved historical pull](docs/en/peer-transfer.md#retry-durability-and-resource-limits) finds the exact generation already retired locally, it releases its own source lease and keeps the existing replica head.

The [specification 1.5](docs/en/specification.md) requires parallel capture across authorized receivers, forwarding before generation sealing and a policy-defined release threshold. The [two-holder source candidate](docs/en/source-agent.md#parallel-capture-to-two-required-holders) forwards accepted packs before seal, keeps the verified two-full-copy default and offers explicit early release when both holders each cover the whole catalog or their assigned share. Workers can finish publication with the source offline. The candidate renews both grants in one signed source update.

The [asymmetric source method](docs/en/asymmetric-source.md) compares a single initial recipient with the adaptive pair under declared 500/500/100 Mbit/s body caps, separately from wire throughput. For each generation the fixture checks whether C requests the catalog from A within 60 seconds of starting. Equal-rate split writes can use an idle initial receiver while their required owner is occupied. Exact owner delivery, release proofs, retained recovery and the separate physical 100 GiB gate remain explicit.

On an external upload with [bounded readback reuse](docs/en/readback-reuse.md), the publisher can avoid one preliminary request per unchanged object whose part map it already checked. It reads the map again before the completion marker and during final verification. The original observation time still controls expiry.

The [G3 peer candidate](docs/en/peer-transfer.md) adds mutually authenticated HTTPS push/pull, durable operation journals and complete publication through an asynchronous bridge. Bounded fault tests include false acknowledgments, lost replies, cancelled parallel reads and independent restoration after source/bridge loss. Push defaults to full target readback; an explicit [reuse policy](docs/en/readback-reuse.md) retains original evidence age while avoiding unchanged-object downloads. The [external-upload candidate](docs/en/external-upload.md) adds S3-compatible/WebDAV adapters, three independent workers, cached signed plans, resumable multipart planning, failover and independently recoverable target generations. A separate owner policy enables cloud readback reuse with exact descriptor binding and original evidence age. [Bounded signed claims and journal checkpoints](docs/en/upload-checkpoints.md) preserve original assignment expiry and full publication checks while reducing repeated metadata writes. Real endpoint admission, full traffic accounting and heavy G3 acceptance remain open.

The [controlled G3 measurements](docs/g3-latency-evidence.json) retain all earlier failures. Bounded signed claims and journal checkpoints now pass the unchanged150ms threshold on both protocols (1.625/1.602), the500ms/12s rotation/lost-part cases and independent old/new recovery. [Scoped race and previous-reader checks](docs/en/upload-checkpoints.md) pass separately. Full short-deadline HDD regressions and real infrastructure/full G3 admission remain open.

The [idle polling receipt](docs/upload-idle-evidence.json) separates the verified reduction in waiting-worker requests and ordinary offline cloud recovery from an unresolved12s slot regression on the shared busy HDD. Full G3 throughput remains open.

S3-compatible signing now uses pinned SDK/protocol components with explicit credentials and the existing Outpost request limits. Independent signatures and real signed-framing checks are documented in the [storage adapter](docs/en/external-upload.md#request-signing-components); endpoint and full-product acceptance remain separate.

The [durable upload queue](docs/en/upload-queue.md) now admits signed plans, pins sources and runs independent targets with bounded concurrency, automatic delayed retries and process-crash recovery. Expired or permanently blocked jobs remain explicit and protected.

The [source and recovery components](docs/en/product-development.md) include bounded alias-aware scanning, a metadata-only streaming cache and whole-replica/directory recovery without the state index. [Authenticated source ingress](docs/en/source-ingress.md) adds current-policy admission, bounded verification and durable acknowledgement cleanup to workers. `restore-replica` validates an explicit checkpoint and publishes a complete selected result atomically. The [private source agent](docs/en/source-agent.md) now runs restartable best-effort capture over HTTPS and prepares the next signed generation. [Autonomous replication](docs/en/autonomous-replication.md) discovers new complete generations under explicit owner rules. [Signed copy observations](docs/en/copy-observations.md) support two-copy release through an outbound-only relay. The prepared provider accepts read-only Btrfs snapshots with native identity checks. Other filesystem providers and application-specific admission remain in development.

An optional [write-ahead source journal copy](docs/en/source-journal-copy.md) repairs a missing main journal from the exact signed state when the admitted copy and required capture records survive.

On Btrfs, workers use [available bytes](docs/en/runtime-volume.md) when the filesystem reports no fixed inode pool. For [trusted recovery](docs/en/trusted-recovery.md), select `btrfs-dynamic` explicitly on such an output volume. Existing profiles keep their numeric inode reserve.

Use the full producer profile for the Btrfs capacity check. The request needs the enrolled public key even though the check never reads the signing key.

The [native Btrfs producer](docs/en/prepared-exports.md#native-btrfs-producer) creates one read-only snapshot for a durable signed operation. A separate producer action consumes the source's signed release ticket and removes the exact subvolume. Before the next operation, use `source-native-btrfs-capacity` to check retained snapshots and free space. An optional byte budget requires a hard source limit and stable Btrfs quota accounting.

The `source-status` command reports the expiry of pending work and indicates whether the operator can resume it or needs owner action or receiver reconciliation. An expired operation prepared locally can be retired with owner approval until execution reaches the receiver fence.

For active and completed operations, `source-status` reports when the source observed release of its view and when checkpointed replicas verified their ciphertext. Independent decryption has its own restore receipt.

Ask for `--capture-measurements` to see plaintext bytes read and new ciphertext recorded in the current route's verified file receipts. [Source status fields](docs/en/source-agent.md) describe the measurement limits.

[Automatic receiver replacement](docs/en/source-agent.md#automatic-replacement-after-active) supports a standby for one copy and a reserve for two. Paired capture adjusts initial transfers to measured receiver throughput, including split coverage with a direct handoff to the assigned holder. Before full publication the worker estimates additional space from the signed catalog. With a complete surviving closure, the pair replays the signed catalog and reclaims the old slot after catch-up. [Scoped recovery](docs/en/source-settlement.md) lets both holders finish staged publication after expiry and distinguishes an unadmitted source operation from retained receiver work.

An [expired unsealed capture](docs/en/source-settlement.md#retire-an-admitted-capture-before-sealing) can retire with exact owner grants and evidence from every possible receiver. The old slot retains its staging until a fresh attempt is admitted at the same sequence and predecessor.

Worker bootstrap now requires [runtime volume admission](docs/en/runtime-volume.md). Missing markers or replaced paths stop work, while opened descriptors keep writes on the admitted tree. Encrypted per-file progress reuses accepted packs after a crash; the source is still reread. The [source job lifecycle](docs/en/source-jobs.md) defines enforced checkpoint/release ordering and the remaining network copy-threshold integration.

[Trusted content verification](docs/en/trusted-verification.md) decrypts selected retained versions without plaintext output or a replica index. Private reports preserve per-version outcomes and original check times; partial checks return a failure status. Ordinary workers remain keyless.

The [bounded source-ingress receipt](docs/source-ingress-evidence.json) records one full-catalog upload across multiple verification batches, legacy compatibility and actual expiry refusals. A physical 128 MiB source rehearsal and two clean-consumer complete-replica restores prepare the separate 100 GiB stage; they do not establish full-scale acceptance.

The [bounded maintenance-plan receipt](docs/maintenance-plan-evidence.json) covers export and exact restoration of a lost frozen deletion plan, including real process termination, stopped-worker admission and the selected CLI. The current index and signed retention ledger must survive; combined metadata loss remains open.

[Whole-operation windows](docs/en/operation-windows.md) let the owner explicitly admit long generation work while keeping short request, claim and authority deadlines. Omitted settings preserve the prior effective budget and default queue identity.

For a new direct source, the private [setup wizard](docs/en/worker-install.md#larger-source-folders) can offer a larger folder or more entries when the installation provides explicit limits. The default remains 64 MiB or less and 128 entries.

The [source console](docs/en/worker-install.md#manual-backup-progress) shows how many entries the agent has saved and how many bytes it has read from the current file. You can request a pause, check the result after a lost response and resume the same operation. The console records completion only after it verifies the receiver's receipt.

The [source observation contract](docs/en/management-api.md#source-schedule-observations) lets an owner distinguish an installation receipt from a later local hold. It keeps the original observation time and marks old evidence as stale.

A source on local hold can [record an accepted generation after an interrupted schedule update](docs/en/source-scheduling.md#an-accepted-copy-is-ahead-of-the-paused-schedule) without sending the backup again. The schedule remains paused.

For sources prepared with a limit above 64 MiB the local console offers a [time limit per attempt](docs/en/source-scheduling.md) of 10 to 1440 minutes. Signed deadlines still apply.

The local source console shows [progress for the current scheduled attempt](docs/en/source-scheduling.md). Wait for the signed result before treating the generation as complete.

When a previously installed direct source grant expires, reopen the [private console](docs/en/worker-install.md#expired-source-grant) to inspect the last local checkpoint and find the next recovery step.

A paused local schedule with one direct receiver can [renew its signed grant and matching policy](docs/en/receiver-renewal.md) in the source panel. Review both policy fingerprints. The schedule remains paused until you enable it.

For a manual direct source, [review an owner-signed renewal](docs/en/receiver-renewal.md) in the private console after servicing the receiver. Keep the original installation files and the new signed grant.

For an installed direct schedule, you can [review a newer policy on the paused source](docs/en/source-scheduling.md#renew-a-policy-under-local-hold). The operator confirms the exact policy and paused order. Starting new backups requires a separate release and a later order.

To [transfer a paused local schedule](docs/en/source-scheduling.md#transfer-a-paused-local-schedule), keep the same profile and console state. Confirm on the source, release the local hold separately, then issue a new revision in the management console. Earlier orders cannot start this schedule.

To make the first backup eligible when a schedule arrives, allow immediate starts on the source first. In the management panel, select **As soon as the source applies the schedule** and confirm. The default still waits one interval. The local hold and minimum interval remain in force. Check the report and restore the data to verify the result.

The owner can [assign a schedule](docs/en/source-scheduling.md#scheduling-from-the-management-service) to each independent source and receiver pair. Use a separate locally approved profile, source process and private state for each pair. The source pulls a signed order and reports installation or a [signed refusal](docs/en/source-scheduling.md#scheduling-from-the-management-service) if the interval is too short. Check the reported minimum and confirm a new revision, even for a pause. A local hold survives new orders and restarts. An incomplete schedule response leaves a read error visible and the assignment form disabled. A delayed reply cannot change the schedule shown for another domain. The [management API](docs/en/management-api.md#source-schedule-assignment) and console distinguish schedule installation from backup and recovery.

After installation the owner can [check the source schedule](docs/en/management-ui.md#check-the-source-schedule) for a local hold, the next attempt and the last completed run. Check the observation time before relying on these details. If updates are unavailable, check the source console.

In the source wizard, [exclude files and folders](docs/en/worker-install.md#exclude-local-files-and-folders) from a new profile and review the exact paths before activation.

The private source agent supports a [durable interval schedule](docs/en/source-scheduling.md) with pause, restart and unchanged pending-operation recovery. For a direct receiver, the source console can create a paused schedule, start immediately on confirmation and reconcile an interrupted run. Explicit source-authority renewal preserves that history and migrates the signed journal without expanding scope. Initial installation publishes only a complete runtime, keeps interrupted candidates and bounds retries. Full product acceptance remains open.

The [emergency pause reserve](docs/en/management-api.md#emergency-pause-at-the-history-limit) keeps 32 additional history entries available to `pause` when the regular journal is full. Check the actual worker receipt and use the local stop procedure if the worker is unreachable.

Before saving a new retention plan, Outpost checks whether enough other trusted holders and distinct hold commands are available under the signed policy. Offline holders remain eligible. Deletion still requires signed evidence from the holders.

An owner can [review a node renewal or revocation](docs/en/management-ui.md#review-a-node-registration) with a separately signed file. The panel checks the exact request, reads the receipt after a lost reply and refreshes the registration. A disconnected node may keep working until its existing authority expires.

Owners can [inspect retention plans](docs/en/management-ui.md#review-a-retention-plan-and-its-signed-steps), review an externally signed step and check its original receipt after losing a response. The interface keeps signing keys off the page. [Prepare a step offline](docs/en/management-ui.md#prepare-a-retention-step-offline) with a downloaded selection and previously signed documents.

[Opening the console in several tabs](docs/en/management-ui.md#loading-the-console-in-several-tabs) shares the existing request limit while allowing a short wait for scripts to load. The browser check verifies the complete node list separately in each tab.

For a stalled transfer, [read the queue guidance](docs/en/management-ui.md) beside the original error code. It distinguishes a blocked job from an automatic retry and a previous error on a paused job.

Use [generation coverage](docs/en/management-ui.md#which-destinations-have-this-generation) to choose a trusted holder for a restore. Check the destination preset and versions on the chosen node before confirming the command.

[Peer discovery](docs/en/management-ui.md#before-a-transfer-enters-the-queue) shows which peer the worker checked, when it last saved the result and why a transfer may have no queued job. Upgrade readers before enabling [version 7](docs/en/management-api.md#discovery-before-a-transfer-is-queued) on a worker. Use Python with assertions enabled to verify a downloaded candidate. Compare `managementReportRead` with the [declared formats](docs/en/release-notes.md#formats-this-candidate-can-read) and check the queue, registry and snapshots before rolling back.

Enable [report v9](docs/en/management-api.md) after updating all readers. In the [queue](docs/en/management-ui.md), check which space limit blocked the receiver. The shortfalls for data, temporary storage and their shared budget can overlap. They describe the failed attempt.

The [management API candidate](docs/en/management-api.md) supports signed configuration, durable original-age reports and a signed command queue. Reserved request slots keep command admission and worker delivery available when ordinary queries are busy. Workers persist pause/resume across restart and policy changes, join active transfers before acknowledging pause, and retry the same receipt after a lost reply. Blocked-job retries use a durable token across worker/upload journals and never repeat a completed upload. Foreground reporting and command polling remain independent of backup execution. Asynchronous ciphertext scrub and separately signed maintenance preserve original results across restart. Signed reports expose bounded command progress separately from backup jobs. [Authorized replica repair](docs/en/integrity-repair.md) preserves quarantine and repairs detected damage through existing push/pull routes. [Trusted recovery](docs/en/trusted-recovery.md) and the [private management service](docs/en/management-service.md) have short process checks; the [bilingual operator interface](docs/en/management-ui.md) now has isolated browser checks for coverage, signed-policy preview and exact recovery requests. The persistent browser journal preserves exact retries across closed tabs and browser restart, coordinates concurrent tabs and rejects unsafe storage failures. Never-admitted request refusal has a bounded implementation candidate; external-target coverage, manual accessibility and full product acceptance remain open.

[Extend the private profile](docs/en/trusted-recovery.md#add-recovery-presets) to add a domain or epoch while preserving completed operation bindings.

[Trusted recovery](docs/en/trusted-recovery.md) connects signed restore commands to a private local executor with separate output admission, atomic bundles, historical receipts and versioned reports. The normal worker remains keyless.

[Catalog repair](docs/en/integrity-repair.md#unreadable-catalogs) isolates damaged metadata without hiding healthy generations, preserves the original in quarantine and restores it through explicitly authorized peers.

The [loss assessment](docs/en/integrity-repair.md#assess-loss-across-local-copies) checks each required object across the materialized copies declared by the owner. It reports affected versions or records unavailable evidence as unknown.

[Management service commands](docs/en/management-service.md) provide private initialization, runtime status, profile revision, bounded reconciliation and TLS serving. Stop/join, volume-loss and real process-kill checks run on isolated fixtures; no live installation is implied.

Owners can now review and abandon an admitted request only while its effect remains unpublished. An independent resolution receipt and audit preserve the original request; replay cannot execute it. Published commands and durable configuration effects are refused. [The lifecycle contract](docs/en/management-service.md#resolving-unpublished-intents) describes the format fence, retained checkpoint and remaining recovery work.

The [registry compatibility check](docs/en/management-snapshots.md) uses the same previous reader on two signed formats. It must open the earlier format, reject the newer format and leave both files unchanged.

The [private management snapshot](docs/en/management-snapshots.md) preserves administrative history and independently verifies a selected checkpoint without activating historical commands.

Before removing a holder, use [Copies](docs/en/management-ui.md) to check which other trusted nodes reported a complete, pinned copy of each selected generation. Conflicting reports stay visible even when the count reaches the signed minimum. The check cannot release or delete data.

The [retention API](docs/en/management-api.md) lets an owner find registered plans in a domain and check which signed steps the service has stored after an interruption. Check the plan status for the actual outcome.

The [owner audit](docs/en/management-api.md) also records the original admission of staged retention steps, including steps still waiting to publish.

The interface now shows [external-copy observations](docs/en/external-copy-reporting.md) with their original verification time and explicit unknown state.

The [Linux distribution candidate](docs/en/distribution.md) builds source-bound amd64/arm64 archives and a shellless container input; installation and runtime acceptance remain explicit gates.

[Preview a new worker installation](docs/en/distribution.md) with the local [bootstrap script](scripts/bootstrap-worker.py). Review the volume, pinned image and signed policy before approving the plan. Starting the worker and enrolling it in management remain separate steps.

The [durable telemetry process](docs/en/telemetry.md) provides a signed bounded OTLP queue, retained source positions, explicit scope renewal and independent delivery. A transport outage keeps accepted records pending across restart for delivery to the same admitted recipient; arbitrary recipient diagnostics are excluded from the journal and status. Short checks include a real collector and backup/restore during a slow sink; complete instrumentation and operational acceptance remain open.

For each external target that requires an audit, set `outpost_expected_external_audit` to 1 in the monitoring inventory. `OutpostExternalAuditUnknown` warns when the current report cannot establish the outcome. A successful audit requires a fresh, unexpired result of 1.

The [monitoring rules](docs/en/telemetry.md#monitoring-rules-and-independent-watchdog) distinguish missing telemetry from measured failures, including an observed shortfall of expected complete local copies. A separate watchdog checks receipt of the monitoring heartbeat. The isolated delivery test checks low space and a failed external audit through recovery. If a sender crashes after the receiver has read a log, the queue retries that log without resending acknowledged metrics. The verification time, audit result and audit expiry must each have a matching known flag from the same observation for that target. The operator drills cover all six runbook keys.

With `observeLocalReplicaDamage` enabled, `OutpostLocalReplicaCorrupt` reports damage recorded in the latest known local inventory. The worker keeps damage unknown when the inventory cannot be read.

Use the [restore selector](docs/en/management-ui.md) to check a private recovery list against a separately recorded SHA-256 and choose file versions locally. The command carries opaque identifiers. Restoring an entire generation requires an explicit selection.

[Restore progress](docs/en/management-api.md) counts verified data blocks written to staging during the current attempt. A retry starts its own count. A saved retry is distinct from a signed command result. Even at 100%, the restored files may still be awaiting publication. Check the completion receipt for the restored byte count. Update the management reader before the recovery workers. Restore checks include file and directory permissions under a restrictive umask.

The opt-in `observeRestoreFailures` measurement shows retained terminal failures of managed restore commands and their latest original finish time.

The [owner recovery package](docs/en/owner-recovery-package.md) keeps read-only decryption material, original checkpoint age and selected offline tools in private owner storage. The [key epoch preparation](docs/en/owner-recovery-package.md#prepare-a-new-key-epoch) creates a separate domain and records the authenticated prior package and checkpoint. Activation, retirement and full-scale acceptance have separate gates.

The [expired-operation settlement workflow](docs/en/source-settlement.md) retrieves only an already durable original receipt under fresh owner permission and current receiver policy. It preserves original verification age and the independent-copy threshold. Missing receipt or expired observation permission remains pending; an immutable write intent is never renewed by settlement.

The [receiver renewal workflow](docs/en/receiver-renewal.md) admits a fresh same-scope grant in the existing registry after explicit quiescent maintenance. It preserves historical receipts and generations, fences previous readers and uses the current receiver policy and disk budget.

[Missing receipt recovery](docs/en/receipt-recovery.md) uses separate fresh owner permission and current receiver policy to reconstruct a receipt only from an already complete generation and unchanged original publication proof. It preserves the original verification age and signed audit; ordinary settlement remains a separate step. Truly unpublished operations and lost journals remain pending.

For a [direct standby](docs/en/source-agent.md#standby-in-the-source-console), the source console identifies which receiver confirmed the last generation. Only one copy is required. After admission the current receiver keeps the operation, including across a console restart.

[Schedule a check for new exports](docs/en/prepared-exports.md#schedule-a-check-for-a-new-export) from the source console. When the producer has not published another version, the previous receipt keeps its original time and the panel shows when the agent will retry.

Use the [local source console](docs/en/prepared-exports.md#local-source-console) to capture a signed export from an installed application or snapshot profile. It shows the producer sequence and original observation time. Checking the same export again preserves the previous generation and its age.

A prepared source can [require file attributes](docs/en/prepared-exports.md) on every regular file. The producer and reader check the signed metadata even when the file contents are unchanged. A missing required access ACL or user attribute blocks completion.

[Prepared application exports](docs/en/prepared-exports.md) bind a native producer's signed closed inventory to an immutable source operation, preserving original age and file history. Current/previous CLI and actual SIGKILL checks include independent restoration and reopening of two native SQLite exports. Read-only Btrfs snapshot capture uses the same signed inventory. Snapshot production and retention belong to the native producer.

WebDAV targets without conditional `PUT` can use the explicit MOVE profile. Workers save each staging attempt, verify the ciphertext and publish with `Overwrite: F`. The process fixture restarts workers on both sides of MOVE and restores two retained generations independently. [External upload](docs/en/external-upload.md).

`restore-external` restores a selected file version, directory or generation directly from an S3-compatible or WebDAV copy with read-only credentials and the owner kit. It verifies the selected checkpoint and publishes the output atomically. [Independent external recovery](docs/en/external-upload.md#independent-external-recovery).

[Verify an issuance receipt](docs/en/worker-install.md#verify-an-issuance-receipt) before handing a signed policy or grant to a node. Keep the private issuer journal with the signing station. Each receipt binds the signer, purpose, operation and exact document digest.

[Local restore audit](docs/en/owner-recovery-package.md#record-an-offline-restore) records who ran a recovery and why, what was requested and how it ended. Both `outpost` and `outpost-kit` accept `--audit-dir`, `--operation` and `--reason` together for restores. An interrupted attempt keeps its ID. Check the destination before retrying.

The [archive recovery check](docs/en/archive-recovery.md#native-cli-restart-check) is selected in native CI for both amd64 and arm64. It uses a separate current CLI process to reconcile a lost retrieval reply; actual archive-class admission remains separate.

The [independent-domain check](docs/en/requirement-facets.md#identical-input-in-independent-domains) holds file content, name and identity equal across two owners, with separate ciphertext dependencies, independent kit recovery and crossed-key refusals. Tenant roles and placement retain separate acceptance checks.

Stopped workers can export an index-bound metadata checkpoint and explicitly recover simultaneous loss of the primary index, retention ledger and pending frozen plans while the current signed index copy and anchor survive. See [the prerequisites and replay procedure](docs/en/generation-replicas.md#combined-replica-metadata-loss). Complete-volume recovery and whole-product acceptance remain separate.

Native CI checks [scheduled external audits and repair](docs/en/distribution.md) with separate time limits on both architectures.

Native CI now prepares allowlisted downloadable development candidates with commit/run selection, checksums, binary-bound SBOM and [bilingual candidate notes](docs/en/release-notes.md). [Independent download verification](docs/en/distribution.md#downloadable-ci-candidates) remains separate from runtime acceptance and release.

The [downloaded installation evidence](docs/downloaded-install-evidence.json) records seven isolated amd64 install/upgrade/rollback/recovery checks using real CI candidate binaries; cold-host and production admission remain separate.

In the [management interface](docs/en/management-ui.md), the accessible names of generation buttons and worker results include the row number. Switching between English and Russian keeps the configuration preview on its current page without sending another request. The [browser checks](docs/en/component-acceptance.md) exercise keyboard access to actions in scrolled tables at 200% text size. Review the counts of incomplete accessibility checks for each language and inspect clipped cells manually. The [interactive keyboard receipt](docs/manual-keyboard-evidence.json) covers an earlier version of the interface, including visible focus at 320 px.

The [replacement dataset check](docs/dataset-rebuild-evidence.json) exercises a fresh owner-enrolled node through an actual selected CLI after loss of all old local runtime/replica data, with independent two-version recovery. Its bounded HDD result remains separate from native/physical/full-scale acceptance.

The [guest-kernel evidence](docs/vm-powerloss-evidence.json) records four actual virtual power cuts and five cold volume-ordering cases using independently selected recovery CLIs. All 14 phases passed in a bounded networkless guest; physical host power loss, real disk unlocking and full-scale acceptance remain separate.

An [isolated guest check](docs/en/virtual-powerloss.md#separate-disposable-storage-checks) exercises Btrfs quotas or starts a worker twice with a disposable LUKS2 volume. It verifies refusal before unlock and before mounting, then checks the original node identity.

The [catalog publication evidence](docs/catalog-publication-evidence.json) records the original100GiB catalog timeout and its exact partial batch, followed by a bounded8MiB publication fix,48 ordinary ingress regressions, a cancellation-bound race control and128MiB two-version recovery through fresh independently selected CLI consumers. The corrected100GiB and G3 quantitative gates remain open; see [publication behavior](docs/en/catalog-publication.md).

[Cold receiver volume transition](docs/en/runtime-volume.md#cold-disk-transition-on-one-host) is available for a separately enrolled receiver on one host. Its host authority fences the previous disk's writable epoch before the prepared copy can start. Physical acceptance requires a site test.

</details>
