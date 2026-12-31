# Scoped installation, Collector and current streaming checks

The [component receipt](../final-component-evidence.json) records three separately selected downloaded-binary installation runs, actual pinned Collector interoperability and a new current-code 128 MiB streaming check. These results finish component checks; full-scale cloud/asymmetric and product acceptance remain separate.

## Worker installation from the selected download

For REQ-51 and AT-34 the native job verifies the candidate archive, then runs the bootstrap bytes from the verified extraction on a fresh synthetic volume. The receipt binds the script and the English and Russian guides to that download. Missing, changed or linked installation files fail verification. Historical candidate archives can still be checked for integrity. Their reports cannot establish this newer installation check. See [first installation](worker-install.md).

## AT-29 when both receivers run out of space

`TestSourceScheduleAllIngressCapacityBlocked` gives two mutually authenticated receivers the same complete generation. Both registries refuse the next metadata write at their budget checks. After reopening, the operator must see `RETRY_WAIT` and `CAPACITY`. The test compares the last completion time, signed checkpoint, cache and both histories, then restores the previous bytes. Once only the primary has space, the scheduled retry must publish exactly one new generation. A second restart keeps both versions readable and clears the error. The test injects capacity failures on one filesystem. It does not measure physical disk exhaustion or snapshot churn.

## AT-30 with an application and a regular file

The drill records the owner and group IDs, mode, nanosecond modification time, link count, POSIX access ACL and a user attribute before creating each signed manifest. The test compares these independent observations with both files restored from each of three holders for each version, and with the first database restored from the detached kit. The checks run before opening SQLite or removing an output. A missing required attribute stops the drill. The manifest still covers names, sizes and content digests.

`TestOperationalMixedPreparedHistory` signs two exports. Each contains a SQLite online backup and a fully allocated random file. The second export inverts the middle 8 MiB of a copy of the file. The producer computes each digest while writing and checks both files against the signed manifest. The ordinary file is frozen before the database snapshot.

A and B reject writes during the second capture. The source reopens with its first checkpoint intact, then completes the same operation. After source shutdown, B exports only the first SQLite kit and retires its first generation under a separate permit. C restores its old copy before reconnecting and discovers the new one through A. All six full restores verify the ordinary file against the original digest and open SQLite to check its integrity, committed values and 512 rows. Each verified synthetic output file is then removed. A seventh check restores the isolated SQLite kit with all holders stopped.

Before cleanup the test derives the objects unique to the first generation from both signed catalogs. It adds any objects outside both catalogs to the expected removal set. After reopening B, the test checks the receipt count and confirms that the first catalog and every expected object path are absent. This measures directory entries. Shared extents may still occupy disk space.

The default CI file is 16 MiB. `GO_CHECK_REPORT.operationalMixed` records this exercise separately from the SQLite-only run. It includes `application`, `cost`, `kit`, `volumes`, `file` and `lineage`. The two capture records identify the generations, SQLite library version, database and ordinary file hashes, and transport retries. The first restore reads the old copy on C while it is still offline. After C catches up, the next five read both versions on A, the new one on B and both on C. The report checks all six against their capture records and the measured restore times. File preparation is timed separately. The kit excludes the ordinary file. Four registered directories share one filesystem. Request bodies, process RSS and CPU time have the same limits of interpretation as in the smaller exercise below.

The `recoveryPoints` section of `GO_CHECK_REPORT.operationalMixed` links each generation to the signed SQLite snapshot time. For A and B it reports the age in seconds at each authenticated verification. For C it records the oldest verification in the local readback window and measures the age when the follower observes `COMPLETE`. The two timestamps can differ. The report also records when the source released the export and when each PULL was about to start.

`cBeforeSecondPullAgeSeconds` measures the age of the **first** snapshot on C just before the second PULL, after the offline restore. Compare it with the age of the **second** snapshot after catch-up. All times use the same host clock, rounded down to whole Unix seconds, so zero is a valid age. The measurements help choose a recovery point objective for this workload. They do not set a target or predict the recovery window for another site.

For a separate rehearsal or full run, select only this test on an admitted isolated volume. Set `OUTPOST_TEST_ROOT` to the new test root, `OUTPOST_OPERATIONAL_VOLUME_FSID` to the observed filesystem ID in hexadecimal and `OUTPOST_OPERATIONAL_BYTES` to `134217728` or `107374182400`. The test requires nine file sizes plus 12 GiB free above the larger of 20% of the filesystem and 100 GiB, and at least 327,680 free inodes. The scale report includes these observations in `admission`. A fresh child retains inputs and evidence. Allow 6 or 138 hours respectively. The 100 GiB test issues its 24-hour maintenance permit after verifying that a rejected request left B intact.

Each scale holder retains its 500 GiB budget and 100 GiB reserve. With 8 GiB for the spool and 1 MiB for telemetry, the data allowance covers the prior replica, incoming objects and publication, including per-object overhead. The test checks the bound before writing. A scaled capture may retry the same operation twice after a transient transport failure without extending any request deadline. The deliberate refusal for the second version must still fail before reopening. The controller must also check resources and collect effective limits, peaks and terminal results. The short CI result grants no large-run or deployment approval.

## Go checks by requirement

`GO_CHECK_REPORT.operationalVolumes` records four distinct registered roots
on one filesystem in the short AT-30 SQLite drill. Each holder has a 300 MiB
budget with 60 MiB reserved. The source has 150 MiB with 30 MiB reserved.
All four retain 20% while the usable budgets stay at 240 and 120 MiB. The
test restarts the source agent. It checks all four directory bindings and
reopens their capacity ledgers at that point and again at the end. B also
checks its binding around retention. The counts measure directory and ledger
checks. Independent disks and a four-host restart require separate evidence.

The bounded SQLite drill emits `GO_CHECK_REPORT.operationalCost` alongside `operationalSQLite`. The two capture windows end after C catches up. For each window, `Calls` counts entries into the monitored HTTP handlers, `In` and `Out` count request bytes read and response bytes written, and `Puts` counts successful source object writes. Failed calls contribute their observed bytes. The follower's response bytes are already included. Headers, TLS overhead, TCP retries and provider charges are outside these counters.

The test verifies both signed catalogs and the union of their objects at each stopped holder. It measures B before retention and A and C after catch-up. `shared`, `added` and `oldOnly` count objects and logical bytes common to both versions, unique to the new version and unique to history. `catalogBytes` covers the two signed catalogs. `allocatedA/B/C` counts 512-byte blocks once per device and inode for those files. Snapshot values exclude index, journal and directory overhead. They cannot establish a volume peak or predict freed space.

The same run exports the first signed version from B before maintenance. After B reopens without that version and all holders stop, a reader with recovery material opens only the exported directory. It verifies the original bytes and SHA-256. A separate SQLite process checks integrity, balances, version and all 512 rows. This adds one independent kit restore to the six replica reads.

`GO_CHECK_REPORT.operationalKit` reports the export call and restore through application validation in nanoseconds. It counts `kit.json` and every encrypted member once and rejects hard links. The object count and logical bytes must equal the shared and old-only totals from B. Allocation uses 512-byte blocks and excludes directories. It can include shared extents. Repack and full-size timings require separate evidence.

CPU microseconds are deltas for the test process and the children it waited for. Linux reports lifetime resident memory peaks in KiB for the process and its largest waited-for child. These values may include earlier tests. The full profile still requires cgroup peaks including cache, role isolation, quota and reserve observations on the selected workload.

In the PULL case the REQ-41 worker test requires a prior PUSH to the bridge, the catalog readback and a completion receipt. It injects the refusal only for the selected operation ID and direction. This lets PULL acquire a real lease before the synthetic catalog rejection. For both PUSH and PULL a single catalog rejection leaves no completion receipt or scheduled retry. The block survives policy readmission. After compatibility returns, explicit retry must complete on the second attempt with a receipt.

For REQ-41 the tests sign a synthetic future envelope. They check the size and trust limits, rejection without a false conflict or damage record, reopening an older replica, and recovery of an older generation. Both first-time and resumed garbage collection must stop before deleting dependencies of an unindexed future catalog. PUSH, PULL, source ingest and worker readmission must preserve the upgrade indication. This evidence covers the refusal path. A supported release migration still requires its own test.

`GO_CHECK_REPORT.operationalSQLite` tracks one bounded AT-30 lineage. The producer creates each online backup with a SQLite transaction still uncommitted, then signs the finished export. A and B must acknowledge each full generation before release. During the second capture, new object writes receive HTTP 503. Reopening the source agent must preserve the operation, the old checkpoint and the held export. After capture, the agent closes and the producer paths become unavailable. While outbound-only C is stopped, B must reject retirement signed by the writer, then retire only its first generation with a separate node-bound permit and retain the result after reopen. C restores its old copy before making a second autonomous PULL from A. Six recoveries check the selected version, bytes, SHA-256, integrity, committed balances and 512 rows each.

`followers` records the first observed attempt and completion on each C startup. The former bounds the start time from above at 60 seconds. `followerBytes` counts the second transfer’s catalog and object response bodies. `removedObjectsB` counts removed object files. `isolatedRestoreNS` covers the offline read of C, and `finalRestoresNS` sums the five checks with transfer loops stopped. The intervals include test fixture overhead. This profile uses a maximum 8 MiB export, one process, isolated directories and loopback mTLS. The 100 GiB, VM boot, cloud and deployment profiles remain separate.

Before running Go, the documentation check reads the current matrix and rejects duplicate links within one requirement. A shared test may cover several requirements. It contributes once to the total and once to each linked requirement.

The prototype job records a single `GO_CHECK_REPORT` after the ordinary Go suite exits successfully. The [event reader](../../scripts/go-test-events.mjs) tracks package, test and subtest completion. The [matrix check](../../scripts/go-test-matrix.mjs) expects a result for each Go test named in [product status](../product-status.json). A missing or ambiguous reference, a failed test or an incomplete stream stops the check.

Subtest names can contain slashes. The event reader uses the nearest active parent. For example, `data` and `data/file` run as siblings in `TestSelectPrefixSegmentBoundary`. A skipped `data/file` still marks the top-level check as partial. If no parent is running, the reader rejects the stream.

Match `commit` and `tree` to the actual checkout. For a pull request, the runner may have checked out a merge commit. Compare the tree before applying a result to the proposed code. Compare `matrixSHA256` to the exact bytes of the matrix. `observed` counts all top-level tests observed and `mapped` counts only unique Go checks in the matrix. A shared test counts once overall and once under each applicable requirement.

`skip` lists skipped top-level checks. `partial` lists passing checks with at least one skipped descendant. The remaining linked checks count as `pass`. A requirement with no Go checks has three zero counters. Review other tools, gated runs and manual results separately. The report cannot infer unexecuted branches or certify a whole scenario.

In the outbound-only PULL test, the source has already disconnected when the follower tries the bridge. The bridge returns HTTP 503 twice. Discovery must enter `RETRY_WAIT` with an empty transfer queue. Once the bridge reopens, the same worker must discover the route and start PULL within one 60-second window, without a new configuration or operator retry. In `GO_CHECK_REPORT.bridgeResume`, `inventoryRequestNS` measures time to the first successful inventory request and `catalogRequestNS` measures time to the first catalog request for an expected operation. Both offsets start when the bridge opens. The test emits the pair after checking two local readback receipts, reopening and restoring both versions. These are start times on a synthetic test network. Completion time and the other AT-30 steps need separate evidence.

The AT-15 queue handoff check blocks an in-flight part, starts a second assigned worker and kills the first process. For each of `s3` and `webdav`, `GO_CHECK_REPORT.queueHandoff` records two offsets in nanoseconds from the moment just before the kill. The first PUT of the interrupted part by the replacement must reach the test endpoint within 120 seconds (`firstPutNS`). The write must finish at or after that point (`durablePartNS`). The deadline applies to the start. The check uses a synthetic 192 KiB fixture. Both subtests must also pass duplicate delivery, restart and recovery checks. A full AT-30 run needs separate measurements.

For AT-30, `historyMaintenance` counts object files removed by the two replicas and records the sum and maximum duration of the serial `Maintain` calls in nanoseconds. Divide `totalNS` by `offlineHistory.offlineUpdatesNS` for their share of the update interval. Actual disk space reclaimed needs a separate measurement.

`sqliteRecovery` covers two committed versions of the synthetic SQLite database. `exportNS` includes the producer process, fixture preparation and disk synchronization. `recoveryNS` starts with materialized recovery and ends after verification of the receipt, size, SHA-256, database integrity, version, balances and all 512 payload rows. The check that rejects a wrong version runs outside this interval. These measurements describe the fixtures and do not establish the recovery time for a deployed application.

For AT-09 and AT-30, `GO_CHECK_REPORT.offlineHistory` distinguishes the default three updates from 180 simulated daily updates with `OUTPOST_OFFLINE_180=1`. The report checks a 187-day authority lifetime, a 65,536-byte file, two maintenance runs per update, the final sequence and one complete generation before catch-up and two afterwards. It records the offline update interval, both PULL attempts, object bytes from the successful attempt and the time to restore the previous copy while the transfer is blocked. `manualPullNS` measures the explicit retry through completion. Route discovery is measured separately in `bridgeResume`. The final two restore timings include export and verification with the bridge closed.

The AT-23 SQLite exercise uses an isolated Python interpreter and explicit checks for write-ahead logging, database integrity, the committed version and balances, and all 512 payload rows. With `PYTHONOPTIMIZE=1` in the parent environment the reader must still reject the first recovered database when asked for the second version. These results apply to the synthetic online SQLite backups.

The [native capacity check](../../scripts/check-capacity-fixtures.py) uses the local image from the installation check on GitHub-hosted amd64 and arm64 runners. Each test container has a read-only root, no external network, an unprivileged user and its own temporary storage. The peer journal and telemetry queue each fill a separate 1 MiB tmpfs, release the reservation and reopen the journal.

Only the GitHub-hosted CI job prepares three disposable 64 MiB disk images for the [volume transition](runtime-volume.md). Each contains an ext4 filesystem with a distinct ID. The test must retire the original before activating the replacement and recover both retained generations. A separate negative check requires refusal of tmpfs before enrollment, with no change to the test directory.

`OUTPOST_CAPACITY_FIXTURES` identifies the source, architecture, image, test binaries and durations including container startup. Any skipped or incomplete test fails the check. These cases supplement the ordinary Go run. Physical disk performance and host power loss require separate evidence.

The ordinary Go suite also copies two generations into a new private directory, removes the original and restores both checkpoints. The fixture creates the replica directory before opening its repository. This check covers the data needed for recovery. The three-filesystem check separately exercises retirement and activation.

A test failure reports the test name, a fixed error category, exit and out-of-memory status, and a source line when recognized. The runner omits raw output and paths. It can finish the other isolated cases after removing the failed container. A failure still blocks the job. Unexpected ownership, isolation or cleanup stops the run immediately.

The runner mounts a dedicated directory containing only the selected static executable. The directory is read-only in the container. A startup error has its own category and no test exit result until the process exits.

The observation renewal test starts with a valid grant and an expired domain. The local collector must retain the old proof. After a signed renewal, the collector must detect the damaged object and keep the same proof until the object is repaired and read again. A pending generation stays unpublished throughout verification.

The browser test for report recovery waits for the response to the exact delayed session request. Canceling the request or timing it out cannot demonstrate that the interface ignored a late authorization after a refresh.

## Downloaded installation and compatibility

The ninth native check keeps the replica and kit from the current fixture and adds a separate 65,536-byte recovery for AT-33 and AT-34. The workflow builds the earlier implementation from `7747e0b` with the current packager. Its `outpost-kit` creates the owner key, backs up the sample, exports the selected version and creates a recovery key without the signing key. The source is removed after backup. The new reader can see only the exported kit and recovery key on read-only mounts and a fresh output directory. The test checks the image IDs, mount list, selected version, bytes and SHA-256.

After downloading the candidate, the installer verifies the previous distribution again against the selected manifest digest. `DOWNLOADED_CANDIDATE_PASS.priorKit` includes the previous writer's source-bound revision, the downloaded reader's commit, the version ID, byte count and checksum. The checks for interrupted index migration and rollback use separate fixtures.

The downloaded Linux amd64 candidate `06dbcac3` passed seven isolated checks using `9523385` as the previous version. The checks cover installation, restart, upgrade, rollback, unsafe runtime settings and missing or read-only volumes. After removal of the synthetic source, the replica and standalone file kit independently restored all 19,456 bytes and matched the expected SHA-256. The amd64 and arm64 archives both passed manifest, license and SBOM checks. The exact arm64 build passed the native CI checks. Its isolated installation is a separate scope. [Draft verification record](https://github.com/nd4y/outpost/pull/10)

The earlier 8c candidate upgrades from and rolls back to 9f. The preceding 9f/e9 and e9/f2 pairs retain their own commits and helpers. Each pair passes the same seven installation checks: isolation, unsafe-start refusal, explicit volume enrollment, cached startup and upgrade/rollback, Compose constraints, missing/read-only volume refusal, and independent 19,456-byte recovery after source removal. Downloaded CLI bytes are independently verified and never substituted with the separately compiled test helper. Candidate manifests and embedded distribution manifests have different hashes; the receipt preserves both.

All three amd64 runs produced 23 exited containers: 18 successful commands and five expected refusal commands. Every container uses the declared one-CPU, 768 MiB, no-swap, no-network profile. Deliberately unsafe attempted profiles are refused before normal work; their requested settings do not certify successful unsafe operation. Current 8c has eight recorded cgroup peaks and fifteen short-lived unknown peaks; 9f has nine and fourteen; e9 has eight and fifteen. Missing cgroups encountered by the observer remain recorded. These partial samples do not establish a whole-host peak or headroom. Both native architectures have separate CI and strict archive/SBOM verification; this HDD host executes amd64.

## Actual pinned Collector

Collector Contrib 0.163.2 accepts both OTLP/HTTP signals through synthetic mutual TLS and exports original timestamps and the explicit unknown marker to local files. The current 527-input test passes in 11.15 seconds. The full test container, including temporary execution and page cache, peaks at 597,540,864 bytes under 768 MiB, with no memory-limit, OOM or swap events. The exact 419,160,226-byte executable and its SHA-256 are retained. This is real Collector process interoperability in an isolated fixture; live monitoring routes and notifications are not enrolled.

## Current bounded streaming

The current compiled source runs four matched single/paired cases under complete-copy and split-coverage release policies. Eight captures retain both versions on three physical holder stores; 24 new previous-format CLI processes restore both versions from every holder, each followed by a separate byte/attribute oracle. No source, mutable holder index or network is mounted in these recovery namespaces. Immutable views share ciphertext inodes and do not count as additional physical copies.

The producer is admitted idle with 0.5 CPU and 512 MiB. Its peak is 538,021,888 bytes with 2,459 memory-limit events, no OOM or swap; the kernel's observed transient peak and pressure remain explicit. The 48 consumer phases use 0.5 CPU and 384 MiB, peak at 304,132,096 bytes and record no memory-limit events. Eight source-state checkpoints reach at most 118,784 bytes under the separate 2 GiB disk-state budget; checkpoints are not an independent continuous peak. A legacy terminal shorthand says cohosted for every non-full run; the recorded actual admission is idle, and the raw terminal is preserved.

The receipt retains actual per-case routes, received body bytes, source reads, duplicate counts, required-proof refusal, release/catch-up times and every fresh-reader hash. Application-body caps are distinct from physical wire rate. The historical 128 MiB control is not relabelled. Physical 100 GiB asymmetric/cloud scenarios and final distinct requirement acceptance remain mandatory.

## Direct CLI usability trace

REQ-49 / AT-31 covers paths containing Unicode and spaces, refusal to overwrite, stable error codes and actual process behavior. In `TestCLIInterruptOneShotReplicaStatus`, the parent holds the replica lock. It waits for the status command to open that exact lock before sending SIGINT. The command must return 130, print only the `CANCELED` envelope on standard error and leave the index unchanged. Once the parent releases the lock, a new process must read the index successfully. The daemon shutdown check is separate.

## Browser coverage for REQ-49 and AT-31

The refresh scenario inspects the Chromium accessibility tree at loading,
failure and recovery in Russian and English. Each of the six observations must
expose the full current notice as a polite status and retain focus on the
enabled refresh button under its localized name. The test emits `STATUS_ACCESS`
only after all six match. A person using a screen reader still needs to check
what is spoken, when it is spoken and whether the messages are clear.

In both languages the browser distinguishes an empty report (404) from a failed read (503). While loading, commands stay unavailable. After a failure, the last known report keeps its original observation time. Keyboard refresh retries the read. A failed operation lookup cannot create a fresh policy preview or resubmit an update. Repeating a preview clears the previous approval. The recovery form rejects duplicate version IDs and submits the two selected IDs after keyboard confirmation. These checks cover the browser request and receipt. Recovery of the actual bytes is verified separately.

The earlier component record at `bc29008` reports 31 passing browser scenarios. They covered the three main workflows, roles and refusals, offline and empty states, keyboard navigation in both languages, layout at 320 px and 200 percent text size. At that checkpoint, the five frontend files matched the earlier manual keyboard sample.

At `b74586a`, browser CI passed the regression for late replies after the node pagination cursor advances. The Go suite passed the management regression that marks an old report as stale after another node advances the domain's writer epoch. The product trace links both checks to REQ-37 and REQ-49. [Browser workflow](https://github.com/nd4y/outpost/actions/runs/46332748894) · [Go workflow](https://github.com/nd4y/outpost/actions/runs/46332748896) · [Product trace](../product-status.json)

The [browser suite](../../scripts/browser/check.mjs) defines 45 scenarios. The operator retry drill compares the two requests and the same admission receipt across tabs when one response is lost. With two separate client certificates, the operator can review pause and resume, while the recovery role can review a restore. The browser checks that the configuration fieldset, both file inputs, the operation ID and the preview button are disabled for both roles. The fixture checks that the signed grant stays intact and that both roles are denied the other domain. Both languages exercise review and cancellation without submitting commands. The following three keyboard checks use synthetic data in both languages.

For the first route preview, the browser check observes exactly one POST to the selected tenant, node and domain. It compares the submitted document with the signed file byte for byte and checks the digest in a copy of the actual response. The page consumes the original response. The check then verifies the permission rows in both languages without sending another request to obtain the response body.

- At 200% text size, check that navigation and scope have distinct names. Use the keyboard to reach row 51 in the generation and command result tables, keep the focused control visible and open and close the worker result.
- Switch an open configuration preview from English to Russian and back. Check the translated labels and accessible names, unchanged data and visible focus on page 2 of 2. Count exactly one preview request.
- Check receipt refresh, changes from another tab, removal of the final operation and a delayed response while focus is outside the journal.

Use a run on the exact revision to verify these checks. The current interface differs from the manual sample. AT-31 still requires manual checks of this version, including screen-reader use, contrast in partially visible table cells and wider device coverage.

## Keyboard focus measurements

Open `visual-evidence.json` in the [browser evidence archive](../../scripts/package-browser-evidence.py) and check the commit, run and attempt. The `browser` field identifies the tested Chromium version. The eight `focusContrast` entries cover the action button and the disclosure summary at rows 50 and 51 in English and Russian. Each entry gives the lowest measured contrast ratio between the outline and adjacent pixels at the sampled edges. Use `minimum` at full precision. A value of 2.9999 fails even though the console displays 3.000.

For a second measurement, read the ten `PAINTED_CONTRAST` lines in the browser job log. Chromium samples the notice text, status bar and keyboard outline of Refresh while loading, after an error and after recovery. At 320 × 800 CSS pixels, a keyboard scroll reveals the first column in rows 50 and 61. The sample checks the cell, its sticky heading and the table focus outline. Each measurement records the RGB channels of the foreground followed by the background and the unrounded contrast ratio. Text requires a ratio of at least 4.5 and foreground and background pixels in the text area. Focus indicators and the status bar require at least 3. The images stay in memory. These samples cover both languages. Continue the manual inspection of other cells, devices and screen reader feedback.

The archive requires each combination exactly once and accepts finite ratios from 3 to 21 inclusive. A complete set only describes these samples. Inspect the remaining focus states, clipped text and screen reader announcements separately.

For each language, `resultRead` describes keyboard access to the expanded worker result in row 51 at 320 × 800 CSS pixels with 32-pixel root text. The counts `lines` and `visibleLines` must match. A line counts once its text has been visible within both the table and the viewport during the check. The report records the total number of arrow presses (`moves`) and how many were down arrows (`downKeys`). It contains no worker result text. These counts apply to the observed synthetic result and do not establish full keyboard or screen reader acceptance.

The arrays `axeTableTargets.en.cells` and `axeTableTargets.ru.cells` list unresolved contrast targets in the order reported by the accessibility scan. Each entry gives the table in document order, row including the header, column and element within the cell. The first three positions start at 1. The last is 0 for the cell itself or a one-based descendant in document order. `unlocated` counts all remaining contrast findings, including ambiguous matches and targets outside tables. Check those in the live fixture too. The archive retains neither selectors nor page text for these coordinates. It contains the summaries instead of the two intermediate axe files.

Use the same index in `cells`, `colors` and `ratios`. For plain cell text, the first three integers are the red, green and blue components of the computed text color. The last three describe the first solid background. The packager calculates the contrast ratio from these sRGB values and stops if it is below 4.5 before rounding. For mixed content, visual effects or uncertain colors, the pair and ratio are both `null`. These measurements describe the CSS in the captured state. They leave the original accessibility findings open. Scroll each target into view and check clipping, the actual pixels and the focused state separately.

The browser job writes one `TABLE_CELL_PAINT` line per language. For Operation and State in the jobs table, it selects the first and last data rows that axe flagged on the first page in each column. Match each `cell` to the corresponding coordinates and colors in the archive. Chromium scrolls the label below the sticky heading and checks that both are visible. It samples solid text and background pixels from the screenshot and requires a contrast ratio of at least 4.5:1 before rounding. The four offsets in `scroll` give the horizontal and vertical positions of the page, then of the table. The check restores both positions and verifies that focus stayed on the same element. These eight samples leave the original findings and the manual review in place.

## AT-31 manual acceptance record

The following checks are pending. Keep separate results for English and Russian. Use the [management interface checklist](management-ui.md#at-31-manual-checklist) on the same revision as the browser run.

- [ ] Record the commit and build, date, synthetic data set, role, device, OS, browser and screen reader versions, speech language, viewport in CSS pixels, zoom and text size. Distinguish emulation from a physical device. Repeat at normal size, 320 CSS pixels wide, 200% browser zoom and 200% text size as separate conditions.
- [ ] For each step record the expected and observed focus, spoken name, role, state or message, and whether the content remained visible. Attach sanitized evidence and mark each result pass, fail or unverified. Keep an untested device or unavailable screen reader open.
- [ ] In `visual-evidence.json` review English (1280 × 900) and Russian (375 × 900) separately. Record `axeViolations` and the three `axeIncomplete` counts for each language. Open the same isolated view and check each outstanding item. Record the rule, table, column, row, scroll position and manual result. Zero violations alone cannot close these findings.
- [ ] Cross-reference the three workflows separately. Check placement and copy status for backup distribution, the exact version for recovery, and last-known versus refreshed evidence after reconnection. Record role restrictions, measured progress, available pause and resume actions, and the target, amount and consequences shown before confirmation. Keep execution, duplicate-effect protection, CLI paths with Unicode and spaces, interruption and exit codes linked to their own evidence.
