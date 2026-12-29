# Full external-generation acceptance

[Русский](../ru/full-external-scale.md)

`TestFullGenerationExternalScale` is an opt-in acceptance harness for complete retained generations in S3-compatible storage and WebDAV. Its presence or an ordinary CI skip is not execution evidence. It supplements the unchanged small [latency and failure controls](../g3-latency-evidence.json); a shared CPU and HDD cannot establish the 1.5x throughput target.

Run a bounded 128 MiB rehearsal before admitting the physical 100 GiB profile. The input must come from a terminal successful [source-ingress scale run](source-ingress.md), including its base, 8 MiB replacement and unchanged generations. Preserve the source receipt, exact code and tool hashes, physical allocation, traffic and independent recovery results. Never reuse a failed or still-running producer as an accepted input.

## Input and authority

The runner mounts a read-only directory containing `input.json`, signed `catalogs` and immutable ciphertext `objects`. The manifest uses `outpost-external-scale-input-1`, `sourceBytes` (134217728 or 107374182400), public generation `trust`, and the exact `base`, `patched` and `unchanged` checkpoint IDs. It contains no decryption key, source signing key, source credentials or private inventory. The harness verifies catalog signatures and object digests through bounded reads under an `os.Root` boundary.

The lab creates fresh assignment-signing and worker identities. They authorize only new synthetic upload plans; they do not renew an expired source operation or impersonate its former owner. Three separate local holders physically copy the complete retained generations. Their payload files are not hardlinks or shards. The host and controller remain shared, so this does not establish three physical failure domains.

## Admitted execution

Set `OUTPOST_FULL_EXTERNAL_SCALE=1`, `OUTPOST_FULL_EXTERNAL_INPUT` to the immutable input directory, `OUTPOST_TEST_ROOT` to a new admitted HDD root and `OUTPOST_FULL_EXTERNAL_FSID` to its verified filesystem ID. These are private test-runner inputs, not product enrollment settings. The runner must separately verify the mounted volume, pinned artifacts, idle test runtime, available memory and free reserve before launch.

Before writing anything, the harness checks the three signed catalogs in sequence. Each must name the previous generation as its parent, starting with no parent at generation 1. The patch changes the version of the same regular file. The third generation must retain the patched kit exactly. Count each dependency once per history and reject conflicting lengths for the same object. Include all three catalogs. This verifies the declared lengths. The holder copies verify the object contents.

At each `EXTERNAL_SCALE_ADMISSION` step, the harness rechecks the filesystem ID, available blocks and free inodes. The first check budgets seven histories for three holders, two external targets and two downloaded replicas. Four histories remain before S3 upload and two before WebDAV upload. Each new copy reduces the remaining budget because free space already reflects that copy. The harness also checks immediately before each download and at handoff to the offline readers.

Keep at least 20 percent of the filesystem free, rounded up. For each remaining history budget the greater of the source length and the signed history length, plus 64 KiB per object or catalog. Allow four inodes per entry per remaining history. Keep another 4 GiB and 32,768 inodes for temporary files, logs, indexes and journals. This estimate assumes blocks of at most 64 KiB. Check the actual mount and competing use separately.

By default, reserve seven complete source lengths for seven independent restores. The runner may set `OUTPOST_FULL_EXTERNAL_RECOVERY_SLOTS=1` only for sequential recovery. Before each restore, recheck the mount, reserve and capacity for the next output. Verify the entire file, attributes and links, then persist and read back its hashes, resource measurements and logs before removing that verified synthetic output. Stop on failure and preserve the evidence and unfinished output. Both modes require the same seven verified results. The only other explicit value is `7`.

Existing fixture roots are refused. Keep the data and logs after any failure. Use the private execution profile for CPU, memory, swap and deadlines. Run only one heavy fixture at a time.

The recorded small functional rehearsal used a separately admitted exception: 0.5 CPU and 512 MiB alongside one existing source capture. Its consumer stage used 0.5 CPU and 384 MiB. Fresh admission checked both jobs and system reserve. These shared intervals belong in the source timing record and provide no throughput guarantee. The separate 100 GiB run is documented below. Before a repeat, confirm that the test runtime is idle and reassess the cost.

Readback reuse is a separate, explicitly selected profile of the existing [owner policy](readback-reuse.md). `OUTPOST_FULL_EXTERNAL_READBACK_MAX_AGE_SECONDS` defaults to zero, preserving fresh-only verification. The harness also admits 3600 seconds for its small rehearsal or 86400 seconds for the large profile. Each worker keeps its own bounded cache across the three generations. Records for retained objects keep their original observation times. A receipt reports the oldest supporting time for its current dependencies and uses `cached-target-readback` when it reuses evidence. Removing the oldest object can change that minimum without refreshing retained records. The unchanged phase must not fetch retained payload parts. This does not make a historical observation a current persistence guarantee. The later adapter downloads and all independent reader/oracle restores always read actual bytes and never use this cache. Record its selected age and costs separately from the accepted fresh-only control.

Each disk-backed HTTPS protocol fixture admits 8 MiB objects and a disclosed 10 ms part-write delay. Three actual subprocesses use separately admitted 30-second assignment slots and bounded 24-hour operation contexts. Existing small default, failover and latency profiles remain unchanged. A failed child causes the remaining children to be stopped and joined before its endpoint closes; the next protocol is not started after failure.

The checks require:

- Successful part writes by three distinct uploaders overlap for a positive duration in `base`. Each immutable target key is physically written once across all phases.
- Complete base, replacement and unchanged generations on each target, with refusal of the incomplete replacement before upload.
- At most 128 MiB of received PUT bodies for the 8 MiB replacement, conservatively including its negative publication check. HTTP responses and TCP/TLS overhead are separate costs.
- No retransmission of retained dependency parts during the unchanged phase, and at most 64 KiB of new dependency part bodies for this corpus. Measure newly signed catalog parts separately by their exact physical IDs and body sizes. Include both classes in the total HTTP byte count. The producer's independent zero file-payload observation remains part of the combined evidence.
- A fresh complete materialized store downloaded through each actual storage adapter, retaining all three checkpoints.

Retained-traffic checks use physical part IDs from the verified upload plan, including split objects. Logical object IDs cannot identify their smaller parts. `TestScaleRetainedTrafficUsesActualMultipartIDs` reads a real split object over HTTPS and repeats a conditional part PUT: it checks that both operations are counted while the immutable target key is physically written once. Scope this result separately from a corpus whose objects fit the target cap without splitting.

`TestScaleUnchangedPartsSeparateSignedCatalog` measures a signed multipart catalog larger than 64 KiB over HTTPS. It checks that all catalog attempts stay in the total and that retained or unknown parts, oversized dependency traffic and incorrect catalog part lengths are rejected.

In `base`, the endpoint holds the first authenticated part request from each worker at a 15-second barrier. A missing participant or a cancellation while waiting fails the check. The usual temporary file, fsync, immutable publication and readback steps follow the barrier. A separate HTTP test verifies that two waiting workers create no part files, the third releases all three writes and cancellation leaves the parts unwritten.

After all three workers join, later requests bypass the barrier. A cancellation at this point follows the normal endpoint path and cannot retroactively change the outcome of the first three requests. The checks are `TestScaleRendezvousRequiresThreeActualPartRequests` and `TestScaleRendezvousIgnoresLateCancellation`.

For AT-14, `EXTERNAL_SCALE_CAPTURE` reports `actors` and `peak` separately for `base`, `patched` and `unchanged` on each target. Both fields use only successful part writes. `actors` counts distinct workers from the signed plan that wrote at least one part. `peak` is the largest number of distinct writers active together for a positive duration. Only `base` requires `active-3-ns > 0` in addition to the barrier and a request peak of three. `TestExternalScaleCountsConcurrentWritersPerPhase` covers empty and single-part phases and intervals that only touch.

`successful part writes phase=<protocol>-<phase>` reports `per-worker-parts` and `per-worker-bytes` in signed plan order. `active-0-ns` through `active-3-ns` divide the worker run by the number of simultaneous writers. Each successful interval runs from receipt of the body through directory sync, including the barrier wait and artificial delay. These intervals measure request overlap. Disk throughput needs separate measurement. The `seconds` field covers the entire phase, including setup and final checks.

## Current producer evidence

Keep the unmodified Linux test output from the first `=== RUN` through the final `PASS` and its newline. Use the compiled test binary with `-test.v` and `-test.run=^TestFullGenerationExternalScale$`. Collect container status and resource counters separately. The owner calls [validateExternalScaleRun](../../scripts/external-scale-run.mjs) with the log string and an independent profile. Supply `sourceBytes`, `closureBytes`, `entries`, `slots`, `volumeBytes`, `readbackAge` in seconds, `generations` with the three IDs keyed by phase, and the actual Unix start and end seconds `startedUnix` and `finishedUnix`. Establish these values from the verified input, mount, selected policy and execution receipts before comparing the log.

The checker requires eight space checks in order, two complete protocols, three upload phases per protocol and three distinct worker receipts for each phase. It reconciles successful part intervals with the counters from the same phase. Workers must send at least as many part bytes and as many other PUT bytes as the target received in those respective categories. An interrupted attempt can leave the sender with a higher count. For each worker the check counts the minimum GET requests for the probe, the plan binding, the catalog and missing dependencies. It also checks that the remaining reads can account for the reported part bytes at the 8 MiB response limit, allowing one overflow byte per read. The one unchanged catalog can have only one successful writer. A previous peak cannot fill in for a missing measurement. Every producer report retains `standaloneConsumersPending: true`. The [historical checker](../../scripts/full-external-evidence.mjs) continues to cover its original revision and cumulative counters only.

## Independent consumers and completion

Pass independent expectations and the seven results to [validateExternalScaleReaders](../../scripts/external-scale-readers.mjs). Take the transcript SHA-256, size and generation IDs from the verified producer run, the two file digests from the verified source history, and the reader revision and executable digests from the pinned distributions. The report cannot supply its own expectations.

Keep separate hashes for the restore log, verification log and output inspection of each case. All 21 hashes must be distinct. Each process runs offline with a 752 MiB memory limit. Reject a measured peak over 768 MiB, an out-of-memory event or swap use. The validator checks the report after the controller has read back the logs and inspected the files. It leaves overall acceptance open.

Run seven independent restores. In each of the three holders, select generation 3 and compare it with the patched file. For each of the two downloaded replicas, select generations 1 and 2 and compare each with its own source digest. Verify hardlinks and attributes on every output.

The harness ends with `standalone-consumers-pending=true`. This is an explicit incomplete acceptance stage. After it stops, fresh consumer processes must mount only the recovered immutable catalogs/objects, owner recovery material, a separately acquired and checksum-pinned standalone reader, and an empty output directory. Source input, all upload journals, holder indexes, planner/worker keys, running endpoints and network must be absent from those mount namespaces.

Restore and independently compare the full base and replacement bytes and declared attributes for both protocols. Record terminal results, exact executable revisions, resource peaks, actual traffic and reserve observations. A 128 MiB rehearsal does not accept 100 GiB. These receipts also leave asymmetric source-ingress timing, physical fault domains, real endpoint admission and the overall operational run as separate gates.

## Recorded 128 MiB result

The [source-bound receipt](../full-external-rehearsal-evidence.json) records a successful 2026-11-15 functional rehearsal, not 100 GiB acceptance. Both protocol targets retained three complete generations. Three physically copied holders and seven fresh offline restores using the separately acquired `0ad4d17` reader verified all bytes and declared attributes. Its executable SHA-256 is recorded in the receipt. Scoped race checks also passed for the rendezvous and existing multipart, immutable readback, authorization and false-publication controls.

| Protocol      | Phase             | Received PUT bodies, bytes | Worker response bodies, bytes | Seconds |
| ------------- | ----------------- | -------------------------: | ----------------------------: | ------: |
| S3-compatible | Base              |                  134296923 |                    1800079483 |  283.40 |
| S3-compatible | 8 MiB replacement |                   12916415 |                    1534701582 |  212.27 |
| S3-compatible | Unchanged         |                      25548 |                    1537294753 |  207.18 |
| WebDAV        | Base              |                  134281570 |                    1551804329 |  223.49 |
| WebDAV        | 8 MiB replacement |                   12916415 |                    1514988402 |  196.70 |
| WebDAV        | Unchanged         |                      25548 |                    1544421911 |  205.19 |

Each unchanged phase created 7644 bytes of encrypted metadata parts and retransmitted no retained part. The low PUT count does not describe total traffic: fresh verification reads are substantial. Response counts above sum the three workers; parent checks, subsequent downloads and TCP/TLS framing add separate costs. Review this measured read amplification before repeating the large run or advertising transfer costs.

The uploader's 512 MiB cgroup recorded a 538292224-byte peak and 5468 memory-limit events, with no OOM or swap. This is memory pressure, not evidence of headroom. All seven reader peaks were below their 384 MiB caps. The original delay-only WebDAV profile failed with peak concurrency two; the declared rendezvous profile does not change that result. A rejected noncanonical input and a rejected race invocation outside the admitted temporary root also remain recorded. No verifier or filesystem guard was weakened. Earlier short-deadline HDD failures and the asymmetric ingress, physical failure-domain and production gates remain open.

## Recorded explicit-policy result

The separate [explicit-policy receipt](../external-readback-scale-evidence.json) records the corrected 128 MiB run with a 3600-second age policy and seven new offline older-reader restores. Both generic protocols retain all three generations. Retained object records keep their original times and lengths; each receipt matches the minimum over its current dependencies. The multipart GET/repeated-PUT control, evidence epochs, descriptor loss, concurrency and existing protocol refusal checks pass under the race detector.

| Protocol      | Phase             | Received PUT bodies, bytes | Worker response bodies, bytes | Worker HTTP requests | Seconds |
| ------------- | ----------------- | -------------------------: | ----------------------------: | -------------------: | ------: |
| S3-compatible | Base              |                  134281534 |                     745025723 |                  525 |  166.66 |
| S3-compatible | 8 MiB replacement |                   12900636 |                      51601088 |                  240 |   17.65 |
| S3-compatible | Unchanged         |                       4459 |                         46025 |                  173 |    1.92 |
| WebDAV        | Base              |                  134273912 |                     743020419 |                  513 |  145.63 |
| WebDAV        | 8 MiB replacement |                   12900636 |                      51599443 |                  233 |   19.00 |
| WebDAV        | Unchanged         |                       4459 |                         46025 |                  172 |    3.90 |

Each unchanged phase had zero retained-part GETs and 2548 bytes of new encrypted metadata parts. Parent checks and later fresh adapter downloads are recorded separately in the receipt; TCP/TLS framing is excluded. The two small profiles have different host/cache conditions, so their times do not establish a throughput guarantee. The 512 MiB group recorded a 537665536-byte peak and 2822 limit events without OOM or swap. This remains memory pressure.

The earlier comparison with the base generation's aggregate minimum was invalid when an old object left the dependency set; that failed control remains recorded. The corrected per-object check and physical-part map are exercised by this exact source. The fresh-only default and the failed historical profiles are retained. The full one-day policy was verified in the separate run below.

## Recorded physical 100 GiB result

The documentation check runs `scripts/full-external-evidence.test.mjs` against this historical receipt. It checks the identities of the producer and reader, three phases per protocol, patch traffic, unchanged dependencies, read-only downloads and seven distinct recoveries with matching hashes and attributes. Negative cases include missing or duplicated records and a false claim of product acceptance. This checks the published report. The original private logs and a new end-to-end profile run require separate evidence.

The [full-size receipt](../full-external-100gib-evidence.json) binds the isolated S3-compatible and WebDAV run to implementation commit `d94229181d1b5c982e81cd4aaf195555665b2dd7`. Each target retained the base, edited and unchanged generations. The harness launched three uploader processes per phase. The 8 MiB edit used 35,144,625 received PUT body bytes per target. Each unchanged pass sent 3,930,210 bytes of signed catalog parts and zero bytes of dependency parts. Both adapters downloaded all three generations using 29,121 GETs and 107,433,933,291 response body bytes per target.

The historical `actors` and `peak` accumulated across phases on each target. Both `unchanged` records show `parts=1`, `actors=3` and `peak=3`. The three processes and cumulative counters do not establish three successful concurrent writers in every phase. The receipt contains no phase-specific overlap durations.

The pinned offline reader restored the latest data independently from each of three holders and the original and edited bytes from both protocol downloads. Each of the seven restores produced 100 GiB of physically allocated data with the expected SHA-256 and attributes. The workflow resumed from actual remote terminal results after local SSH interruptions. It continued only the undispatched WebDAV group and kept the prior failed test and partial logs.

The publisher ran with 1.5 CPU, a 1 GiB memory limit and no swap. It recorded 12,153,480 memory-limit events with zero OOM. Seven separate reader and oracle pairs ran with 1 CPU and 768 MiB per process group. Real endpoint capability, separate physical failure domains, comparative throughput and asymmetric ingress require independent acceptance.
