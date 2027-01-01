# Durable telemetry contract

[Русский](../ru/telemetry.md)

The worker has a separate, bounded OTLP/HTTP JSON outbox and foreground process. Short isolated checks cover durable positions, process interruption, scope revocation, queue limits, concurrent backup/restore and an actual compatible collector. This is component evidence for REQ-42/43/44/48/52, not full operational acceptance. Resource instrumentation, complete event coverage and the alert chain remain open.

## Ownership and data flow

The worker's telemetry process is independent of backup execution. Its local private profile selects one admitted domain, a collector endpoint, expected TLS public-key identity, owner-signed reporting scope and bounded queue/schedule. Shared jobs cannot change the endpoint, private credential paths or export scope. The process uses the existing volume admission, telemetry budget and mutual TLS transport. It has no recovery key or source-content access.

Only typed observations enter the journal: opaque node/domain/operation identifiers, enumerated events/states/error codes and bounded numerical measurements. Arbitrary log text, filenames, source paths, URLs, credentials, keys and backup objects are not accepted fields. Endpoint error bodies are bounded and classified locally; they are not forwarded as log messages. Metric labels use a fixed vocabulary and bounded identities; operation identifiers belong in event records, not unbounded metric labels.

The adapter emits OTLP/HTTP JSON logs and metrics to a separately admitted collector, which may be Alloy. It reuses Outpost's durable state and capacity admission instead of making the worker depend on a collector's experimental local log queue. Collector installation and forwarding to real monitoring destinations require their own infrastructure profile. No public endpoint or notification recipient is supplied by default.

## Journal, positions and capacity

A journal position is the monotonic sequence of a typed telemetry record, not an offset into arbitrary application or dataset files. A durable enqueue commits the record, source position and duplicate binding together. An uncertain enqueue is resolved from that retained state. Pending requests retain their original observations and exact content across process restart.

The configured byte and item limits include journal metadata, pending content and the peak of atomic replacement. Storage admission uses the telemetry category; it cannot borrow the reserve or delete backup data. Exhaustion rejects new telemetry while preserving already admitted records and their positions. It does not stop a backup, purge a copy or pretend that observations were delivered. No accepted entry expires silently. Explicit operator handling of a permanently rejected record must preserve its disposition and distinguish it from successful delivery.

One dispatcher owns the delivery lease. Network waits do not hold the journal's short mutation lock. A crash after remote acceptance but before durable local acknowledgement can resend the same request with the same timestamps. Delivery is at least once; exactly-once ingestion is not promised. Queue state and original observation age remain separate from the collector's current availability.

The signed journal reserves 1 KiB of its own byte limit for outcome metadata. Physical atomic replacement still requires a budget reservation for the old and new files. Other telemetry writers or host space exhaustion can block an attempt or acknowledgement; the accepted request remains pending. Restore capacity within the admitted telemetry allocation before retrying. This is distinct from the logical queue being full: do not borrow backup reserve or delete protected copies. The queue retains rejected-record counts, warning counts and a cumulative explicit-discard chain. It is not an unlimited audit archive.

## Local profile and commands

Provision a private `outpost-telemetry-profile-1` JSON profile with `endpoint`, pinned TLS `identity`, one `domain`, absolute `enrollmentFile`, `maxBytes` (4096-4194304), `maxItems` (1-128), `intervalSeconds` (1-86400) and `enabled`. The queue limits include the signed state and fixed signal bodies; they are not usable payload capacity. The endpoint, identity, domain, limits and owner remain bound to the existing queue. A local schedule or enrollment-file path change does not change export authority. Use the worker bootstrap's admitted certificate and CA roots; the destination must support the same mutual TLS profile.

```sh
outpost worker-telemetry-init --bootstrap /run/outpost/worker.json --input /run/outpost/telemetry.json
outpost worker-telemetry-status --bootstrap /run/outpost/worker.json --input /run/outpost/telemetry.json
outpost worker-telemetry-once --bootstrap /run/outpost/worker.json --input /run/outpost/telemetry.json
outpost worker-telemetry-loop --require-isolation --bootstrap /run/outpost/worker.json --input /run/outpost/telemetry.json
outpost worker-telemetry-renew --bootstrap /run/outpost/worker.json --input /run/outpost/telemetry.json
```

`init` requires a new queue directory and active owner-signed reporting enrollment. `renew` explicitly commits a newer enrollment or revocation without resetting positions; replay of an older grant fails. Changing the input file alone does not replace the durable grant. Revocation is checked again before sending; it cannot recall an already submitted request. Status remains readable after expiry or revocation. `enabled: false` makes `once` report `PAUSED`; `loop` requires an enabled profile. Restart the separate process to apply a changed local schedule.

After inspecting a terminal rejection, an operator may use `worker-telemetry-discard` with the same bootstrap/profile and `--operation EXPECTED_REQUEST_DIGEST`. It discards only the currently blocked signal with that exact digest, records its disposition and never increments the accepted count. No scheduler calls this command. Missing/corrupt journals and interrupted initial provisioning fail closed; normal open never silently recreates them. Preserve the state and investigate before an explicit recovery procedure.

### Safe telemetry rollback

Restore the approved thresholds and rules for the previous profile. Remove unsupported observation options and restart the telemetry process with the current executable and export still enabled. Keep the existing journal. Use `worker-telemetry-status` to track acknowledgements in `accepted` and confirm `pending` reaches zero with no increase in `discarded`. Stop the process and recheck before downgrading. If delivery stalls or the collector rejects records, retain the current reader and queue until delivery is confirmed. Never discard records or reinitialize the queue to complete a rollback.

## Transport outcomes

The wire format follows the [OTLP specification](https://opentelemetry.io/docs/specs/otlp/): logs use `/v1/logs`, metrics use `/v1/metrics`, and JSON uses the Protobuf mapping. Bodies, responses and attempt duration have explicit smaller limits than general collector defaults. Redirects cannot expand the admitted destination.

Successful acceptance requires a valid response. Partial acceptance records its actual disposition and is never retried automatically. Transport uncertainty and retryable HTTP429/502/503/504 use persisted backoff and bounded `Retry-After`; permanent errors do not create an endless retry loop. A partial warning with no rejected records is distinguished from rejection. Raw remote diagnostic text is not a success criterion.

## Truthful observations and quiet events

Generation verification keeps its original time through reporting and export. Missing measurements remain unknown. The optional [source status measurement](source-agent.md) reads original per-entry capture receipts locally. Aggregate source reads, unique physical occupancy, peer network traffic, throughput and billing require additional measurements.

Local inventory state logs use a retained transition identity. An unchanged state does not generate another log. Metrics have a heartbeat interval. The monitoring rules below preserve a stable alert identity across an unchanged failure. Validate actual notifications and recovery through an authorized test destination.

Current worker projection covers configuration revision, bounded job-state counts, volume accounting, complete local generation count/sequence and original ciphertext-verification time for the latest complete local generation. Initial logs describe changes in that local inventory state. Unknown numeric values have a separate `_known` gauge. Metrics do not use operation IDs as labels. Per-operation audit and alert transitions remain open.

### Local replica damage

`damaged_local_generations` counts generations marked corrupt in the complete local inventory read under the worker's existing signed domain enrollment. It includes recorded payload damage and authenticated catalog failures. It uses the existing OTLP integer gauge and node/domain labels. An unavailable or incomplete inventory supplies only `damaged_local_generations_known` with value 0. A measured zero means the observed inventory has no recorded damage. Use the verification age to learn when the ciphertext was last read.

Set `observeLocalReplicaDamage: true` in the private telemetry profile to send this gauge on the usual sampling interval. Omit the field for the existing sampling behavior. A current executable reads previously accepted frames. An older executable cannot reopen a queue with pending frames containing the new gauge. Before downgrade, stop sampling the gauge by restoring the previous profile, let the current executable deliver the held frames, then stop the telemetry process and verify `worker-telemetry-status` reports `pending: 0`. If delivery is blocked, keep the current executable and preserve the queue. The profile change uses the same endpoint, domain, queue binding and budgets.

`OutpostLocalReplicaCorrupt` fires on a known positive count from the same original timestamp as the fresh report. The alert groups by node and domain, so a changed positive count keeps the same alert identity. Loss of current telemetry can remove the corruption alert and trigger `OutpostTelemetryMissing`. Confirm a fresh known zero and follow the integrity runbook before recording recovery.

### Age of the latest complete local snapshot

Enable `observeLatestCompleteSnapshot` in the worker's telemetry profile when its local recovery point matters. The worker emits `latest_complete_snapshot_timestamp_seconds` for the highest complete local sequence in one observed inventory. Its value comes from the signed snapshot time. An incomplete or corrupt newer generation cannot advance it. A new verification, receipt or report leaves that recovery point unchanged.

The sample is unknown if the inventory is unavailable, disputed or ambiguous, there is no complete generation, or a complete entry has missing metadata, a nonpositive time or a time later than the observation. The metric has no target label. Older profiles omit this series. Before rolling back to a reader that does not recognize it, disable the option and drain the existing queue to `pending: 0` using the current executable. Keep the queue and current version if delivery is blocked.

### Peer discovery with an empty queue

On the node that runs automatic replication, set `observePeerDiscovery` to `true` in the telemetry profile. It defaults to `false` and omits both gauges. The exporter reads local observations without contacting peers. Both gauges require the current signed configuration for this node and domain and a complete set of 1-128 matching rules at the same revision. A missing check, a `PENDING` rule or a change of scope leaves both values unknown with `_known` set to 0.

`outpost_peer_discovery_oldest_check_timestamp_seconds` is the earliest of the last check times across these rules. `outpost_peer_discovery_unavailable_routes` counts rules in `RETRY_WAIT` or `BLOCKED`. Neither gauge includes a target or rule ID. Zero means all checks returned `DISCOVERED`. Check copy completion separately.

### Local publication time

Set `observeLocalPublication` to `true` in the worker bootstrap to record local publication. Enable it separately in the telemetry profile to export the observations. Both options default to off. Keep this option and `observePeerAttempts` out of a source agent's embedded worker settings. Before downgrading, drain accepted frames and remove the options from both profiles.

An assigned holder notes the local Unix second immediately after saving the transition to COMPLETE. An independent writer retains one signed observation for the highest published sequence per node, domain, repository and writer epoch. The queue holds 16 observations. A full queue, shutdown, write failure or telemetry quota can lose an observation without delaying the backup. A repeated publication after repair cannot refresh an existing timestamp. Older generations are not a timing history.

For the highest complete local sequence, `latest_complete_publication_timestamp_seconds` is the recorded second. `latest_complete_replication_lag_seconds` is that second minus the snapshot time in its signed catalog. For example, a snapshot at 12:00:00 and publication at 12:02:30 give 150 seconds even if the first report arrives an hour later. A difference of zero is possible. Use synchronized clocks. A positive clock offset can inflate the apparent delay.

Check the node, domain, generation sequence and both `_known` markers together. Missing evidence, a different generation, an invalid signature, a withdrawn assignment or an impossible timestamp leaves the values unknown. Queue delivery, a later scrub and a new report cannot reconstruct them. Source release, remote readback and independent recovery require separate evidence.

### Managed restore failures

Set `observeRestoreFailures: true` in the private telemetry profile. For the admitted node and domain, `restore_command_failures_retained` counts terminal failed restore commands retained by the signed local command journal. `restore_last_failure_timestamp_seconds` preserves the original finish time of the latest such command across sampling and restart. A validated restore-capable journal with no retained failures reports a measured zero count. If no such journal can be observed, the count is unknown. The timestamp remains unknown until an observed failure exists.

The gauge covers retained managed commands. Retries in progress and local standalone recovery are outside its scope. An operator should read the command result for the cause of a failure. Omit the option for the previous sampling behavior. Before downgrading, restore the previous profile and drain pending frames with the current executable as described for [local replica damage](#local-replica-damage).

### External upload attempts

The worker observes each admitted external upload attempt with a meter scoped to its target profile. It counts submissions to the HTTP client, bytes the transport actually reads from request bodies, and bytes the backend reads from bounded response bodies. These include retries by Outpost and verification reads. The replay metric counts overlapping offsets read again from the same immutable request body within a logical request, including transport body replays. Internal transport retries do not increment the request count. The measurements exclude HTTP headers, unread response bytes and TLS/TCP/IP overhead. Aggregate traffic, duplicates across workers or separate attempts, and storage-provider billing remain open.

A signed local record retains the latest attempt for each node, domain and target, with its operation binding, outcome and original observation time. The record uses the existing telemetry budget. A missing, invalid or unfinished observation reports unknown values. A recorded attempt with incomplete counters retains its original observation timestamp and reports unknown counts. A failed or interrupted observation has no authority over upload completion, source pins or recovery.

The separate telemetry process selects a page of opaque target IDs from the admitted domain's external-copy observations per sample. Selection rotates by the configured interval. `external_http_targets_in_scope` and `external_http_targets_selected` describe that sample's coverage. Per-target gauges report requests, request and response body bytes, known replay bytes and the original attempt observation timestamp. Sample the gauges with that timestamp and their `_known` companions. Adding consecutive samples can count the same attempt multiple times.

`outpost worker-external-transfer-status --bootstrap FILE --operation UPLOAD_ID` reads the latest signed local HTTP attempt for that operation's currently allowed external route. The command performs local reads. It includes `attempt` only when the successful attempt, signed upload plan, completed queue entry and worker receipt agree and the HTTP body counts are complete. The sample keeps its original start and finish in Unix milliseconds, outgoing request body bytes, incoming response body bytes and locally observed request replay bytes.

For a positive elapsed interval, each rate is the corresponding body byte count divided by the entire attempt duration, rounded down to whole bytes per second. That duration includes local preparation, waits and verification. A valid zero count has a zero rate. Equal millisecond timestamps or a rate outside the supported integer range leave the rate absent. An absent, failed, replaced or incomplete attempt leaves the sample unknown. Existing storage may have supplied verified data with few outgoing bytes. The sample measures one worker's HTTP bodies. Aggregate rates, unique data delivery and link throughput require separate evidence.

`external_audit_result` reports 1 for verified ciphertext, 2 for missing data, 3 for invalid content and 4 for an unavailable audit. A stale or missing observation has only the `_known` value 0 for this result. `external_audit_observed_timestamp_seconds` and `external_audit_expires_timestamp_seconds` retain the recorded times. Compare the expiry with the current clock when reading stored metrics. All audit and HTTP gauges share the same target page and the existing OTLP frame limit.

### Local ingress object bodies

Set `observeIngressObjectBodies` to `true` in the receiving worker's private bootstrap to enable a local observation of direct source object PUTs. After the authenticated receiver consumes a complete body and accepts it, it can record `acceptedBodyBytes`. The `alreadyPresentBodyBytes` value equals that length when the receiver compares the object with identical content it already holds. A newly materialized object has zero already-present bytes. An already-present object may come from an earlier generation or another route. These measurements cover successful application request bodies. They exclude headers, transport overhead, failed requests, other methods and storage-provider traffic.

`worker-status` returns `ingressObjectBodyObservations` for currently authorized routes with valid retained records. Each row contains one latest saved sample and its original `observedUnixMillis`. A sample with an earlier time cannot replace it. For equal times the last saved sample wins. A bounded nonblocking queue and the existing telemetry allocation keep this observation off the acknowledgment path. If the queue fills, the worker stops, or persistence fails, the sample may be lost. The previous saved time and counts stay historical. An absent or invalid record is unknown. The signed record contains an opaque route ID, time and counts. The local field is separate from the management report and the OTLP queue. Route IDs do not appear in metric labels.

Enable this option on the receiving worker only. The source agent rejects an enabled option in its embedded local bootstrap. Before starting an older worker, restore its earlier bootstrap or remove the `observeIngressObjectBodies` key. An older strict decoder rejects an unfamiliar key even if its value is `false`. The local retained records need no queue drain or deletion.

### Local outbound peer object bodies

Set `observePeerObjectBodies` to `true` in a worker's private bootstrap to observe ordinary object PUTs on its peer push routes. Use `outpost worker-peer-object-transfer-status --bootstrap FILE --domain DOMAIN_ID --peer PEER_ID` to read one currently authorized route. Remove the setting before reverting to an older worker that uses a strict bootstrap decoder.

The optional `sample` is the latest saved successful exchange for one object. It keeps the sender's original acknowledgment time in `observedUnixMillis`, the application body bytes its HTTP transport read in `transportReadBodyBytes`, and the exact object length confirmed by the authenticated receiver in `acknowledgedBodyBytes`. The receiver acknowledges after accepting the complete hash-checked object. If that peer indicates whether the same object was already present when it accepted the PUT, `alreadyPresentBodyBytes` is the entire body length for an existing object or zero for a newly stored object. A missing or malformed indication leaves the field absent.

`elapsedNanos` gives the sender's monotonic elapsed time from starting the successful HTTP attempt through reading its acknowledgment. Divide the acknowledged bytes by that duration in seconds for the observed application-level throughput of the exchange. A failed exchange, ambiguous transport replay, incomplete body or invalid acknowledgement yields no sample from that attempt. The bounded local telemetry queue can drop a sample without changing the push result. A retained sample keeps its original time. Aggregate data, wire traffic, unique delivery, other routes and generation publication require separate evidence.

The worker keeps at most one signed version 2 record per route under its existing telemetry quota and preserves any version 1 record. The newer reader accepts both versions and uses the newest valid sample. The version 1 sample lacks elapsed time and already-present bytes. A downgraded reader can still read any version 1 sample it retained.

After a clock rollback, an earlier observation cannot overwrite a newer signed version 2 record. The reader ignores future timestamps in both formats and returns the newest eligible sample, or no sample if neither qualifies. A temporarily hidden record becomes eligible again when the clock catches up. If the worker cannot read the existing file, it skips the update. Version 2 wins when both timestamps match.

### Local peer pull object bodies

The same `observePeerObjectBodies` bootstrap option enables observations for ordinary peer pulls. Use `outpost worker-peer-object-transfer-status --bootstrap FILE --domain DOMAIN_ID --peer SENDER_ID --direction pull` on the receiving worker. Omit the direction to read the existing push status in its original format.

A pull `sample` records the original time the client finished reading one authenticated object's HTTP response, the actual `receivedBodyBytes` and the monotonic `elapsedNanos` for that exchange. It is recorded only after the expected object length, hash and ETag match and the receiving worker durably accepts the object. `alreadyPresentBodyBytes` equals the full length if identical bytes were present at admission under the same replica lock, or zero when this write materialized the object. Identical bytes may come from another route or an earlier operation.

The latest signed pull sample has a separate opaque route ID and record from push. Readback requires the current signed sender-to-receiver pull route. After a wall-clock rollback, a signed sample dated in the future is temporarily unavailable and an older sample cannot overwrite it. A read error preserves the existing file. A readable record with an invalid signature cannot block a new sample. The shared bounded telemetry queue can drop a sample without affecting data transfer. A missing sample is unknown. Failed, partial and denied responses, repair, catalogs, control calls and network framing are outside this measurement. The sample measures one completed object exchange. Whole-generation throughput, network bytes and cumulative retries require separate evidence. Old readers retain the original push records and do not read the pull record.

### Traffic per peer transfer attempt

Set `observePeerAttempts` to `true` in the worker bootstrap to collect summaries of ordinary PUSH and PULL jobs. Enable the same option in the telemetry profile to export them. Both options default to off. Individual object samples remain optional. Before a downgrade remove these fields from both profiles. Old software ignores the separate signed summary files. Preserve the journal and allow delivery of already accepted frames before downgrading.

Each client measures one job attempt across its parallel object exchanges. PUSH counts request body bytes read by the transport. PULL counts response body bytes consumed by the client. The initial request, retries and short reads contribute to `body_bytes`. The counters `requests` and `retries` count client calls and body replays that actually supply bytes. `retry_body_bytes` includes the entire body read on each retry within that call sequence, even if the previous read stopped early. It does not deduplicate separate jobs. Repair, catalogs, control messages, reverse verification reads and network framing are outside the measurement.

The OTLP gauges use `peer_push_attempt_` or `peer_pull_attempt_` and an opaque route as target. `objects` and `accepted_bytes` count authenticated object receipts or verified local writes. `already_present_bytes` measures identical objects that already existed on the receiving side. Missing presence evidence leaves that gauge unknown. Only a completed transfer has a `completed_bytes_per_second` value. Divide accepted bytes by the whole attempt duration, including checks and waiting, then round down. `elapsed_nanoseconds` uses monotonic time. `observed_timestamp_seconds` identifies the recorded end time. Check both `complete` and `measurement_complete`. A partial measurement leaves traffic and speed unknown. A failed transfer can still have measured body reads.

A separate bounded queue writes the latest signed attempt per route under the telemetry budget. A full queue or a write failure cannot block the backup. The exporter checks the active configuration, authorized edge, signed route, operation, attempt number and terminal job observation. Missing or superseded evidence cannot supply numeric traffic values for a retry. A revoked route is omitted. A sample with peer attempts includes at most two routes and two external targets. Otherwise the external limit is five targets with `observePeerDiscovery` or `observeLocalPublication` enabled, even with both, and six with neither. This keeps gauges and their known markers within the 64 KiB frame limit. Compare `peer_attempt_routes_selected` with `peer_attempt_routes_in_scope` and check each observation time. A page is a sample of retained attempts. It cannot establish a lifetime total or replace a publication or recovery receipt.

### Local source outgoing object bodies

`outpost source-run --bootstrap FILE --observe-direct-source-bodies` can include `outgoingIngressObjectBodies` in that run's result. The result has `retention: CURRENT_PROCESS_RUN` and the latest available sample per selected route whose signed source authority still matches. A sample includes an opaque route ID, the original times of PUT start, authenticated response and matching ciphertext readback in Unix milliseconds, and the complete PUT body count read by the HTTP transport. If the receiver explicitly acknowledges an identical object already held in staging or the base generation, the already-present count equals the PUT body count. A newly staged object has zero already-present bytes.

The sample describes one successful direct exchange. An already-present object may have reached the receiver on another route. The original interval from PUT start to verified readback includes any wait, response and verification, and may be less than a millisecond. HEAD requests, receiver-to-receiver relays, failed verification, ambiguous body replays and legacy replies without an explicit creation result do not yield a sample. Aggregate bytes, wire traffic, unique completed delivery and overall throughput require separate evidence.

The process uses at most three in-memory slots and can drop a concurrent update. No sample is written to disk. A later process, an interrupted run, a run with no confirmed direct PUT, or an expired or replaced route supplies no observation. The optional result leaves the source's bootstrap, receipts and disk admission unchanged.

Omit the flag with an older executable. Reading the last observation after restart needs independently provisioned telemetry storage with its own quota and volume binding.

## Required checks

- Actual restart and process interruption around enqueue, send and acknowledgement preserve the journal and source position.
- An unavailable or slow collector, permanent rejection, partial acceptance and `Retry-After` produce the specified distinct states.
- Queue exhaustion preserves accepted records and leaves a concurrent backup/restore unaffected.
- Revoked or expired reporting scope blocks export; another domain, wrong TLS identity and redirected destination are rejected.
- Captured requests contain only allowed fields and original timestamps. Corrupt local records cannot introduce arbitrary text or metric labels.
- An isolated real collector accepts both signals. A protocol-shaped mock alone does not establish collector compatibility.
- Alert delivery, recovery, quiet unchanged state and independent monitoring-failure detection are exercised before AT-35 acceptance.

The existing [management reporting](management-service.md) remains a separate signed protocol with its own acknowledgement. A collector's HTTP response must not be forged into a management receipt.

## Monitoring rules and independent watchdog

Load [the primary rules](../../packaging/monitoring/outpost.rules.yml) in a PromQL-compatible evaluator. Keep the original OTLP sample timestamp and normalize the point labels to `outpost_node`, `outpost_domain` and, for per-target metrics, `outpost_target`. Select one series for each admitted node/domain or node/domain/target. Build the expected inventory separately from received telemetry so a silent worker remains in scope. Set positive per-scope thresholds through `outpost_expected_telemetry_max_age_seconds`, `outpost_expected_free_bytes` and `outpost_expected_copy_max_age_seconds`. The owner chooses these values from the admitted heartbeat interval, disk reserve and verification window.

Missing, stale or future reports trigger `OutpostTelemetryMissing`. Fresh reports distinguish unknown inventory and unknown space from observed resource pressure. Blocked jobs use values from the original report. Low-space alerts require both the free-space value and its known marker to match the original report timestamp. An absent, mixed-time or unknown marker leaves space unknown.

For a fresh report and a positive expected verification limit, `OutpostReplicaVerificationOverdue` stays active unless both `outpost_copy_verified_timestamp_seconds` and its `_known` sample carry the report's original timestamp for this target. The flag must be 1. The verification time in the value must be within the allowed age and no later than evaluation time. Forwarding an old verification in a new report cannot renew it.

Set `outpost_expected_external_audit` to 1 in the independent inventory for each required `outpost_node`, `outpost_domain` and `outpost_target`. Use nonempty labels. Duplicate expectations for the same target produce a single warning. This setting monitors evidence. It does not schedule an audit.

`outpost:external_audit_observed_result` requires one fresh report and a single series for each value and known flag from the same collector. The result, expiry and both `_known` flags must share the original report timestamp. Both flags must be 1 and the expiry must be strictly later than evaluation time. A result of 1 confirms a successful ciphertext audit. Results 2, 3 and 4 trigger `OutpostExternalAuditFailed` even without a configured expectation.

With one fresh report, `OutpostExternalAuditUnknown` warns for an expected target when evidence is missing, expired, ambiguous or carries an unrecognized code. Loss of telemetry or a confirmed failure can clear this warning. Check the fresh result before trusting the copy.

For each node and domain expected to retain local complete copies, set `outpost_expected_local_complete_generations_minimum` to a positive whole count in the owner-maintained expected inventory. `OutpostLocalCompleteCopyMissing` fires when a fresh report's observed local inventory has a known count below that minimum. The count and both coverage indicators must share the original report time. A fresh observed empty inventory counts as zero. Missing, mixed-time or unavailable observations leave the count unknown for this alert. Other rules still cover inventory and telemetry loss. The alert retains the same node and domain identity while the count is below the minimum. Follow the recovery runbook and confirm that a fresh observed count meets the minimum before recording recovery. Remove the expectation when an authorized placement change removes that obligation. This rule describes the worker's recorded local inventory. Independent recovery and remote copies require separate evidence.

Set one positive `outpost_expected_rpo_seconds` per node and domain in the owner's expected inventory. Keep one report and one freshness limit per pair. Collect the report, inventory marker, snapshot and its `_known` flag together with matching scrape labels and original timestamps. `outpost:local_complete_snapshot_age_seconds` reports the elapsed time since capture only for a current, known observation. A missing age means unknown. Duplicate snapshot series or mixed report times invalidate the calculation. A missing, nonpositive or duplicate RPO limit disables this comparison.

Route `OutpostLocalRPOExceeded` to the recovery owner. It fires strictly above the limit, retaining the same node and domain labels while age changes. Compare the signed generation time with the source schedule, pending transfers, route and capacity. Resume the authorized capture or catch-up path. Require a new, fresh age at or below the limit before confirming recovery. If a placement change was mistaken, restore the previous approved expectation. A cleared alarm during telemetry loss is inconclusive. This measurement covers a recorded local copy. Test independent restores separately.

Route `OutpostLocalRPOUnknown` to the [recovery owner](#recovery). It warns immediately when one positive RPO limit applies and a fresh inventory confirms at least one complete local copy but the evaluator cannot calculate snapshot age. Zero copies, lost inventory and missing telemetry have separate checks. Check that `observeLatestCompleteSnapshot` is enabled, check the signed time and remove duplicate series or mismatched timestamps. Confirm that a new report yields an age equal to evaluation time minus snapshot time. An age above the limit still requires action on `OutpostLocalRPOExceeded`.

For each executor and domain to monitor, publish one positive `outpost_expected_peer_discovery_max_age_seconds` in the independent inventory without a target label. Allow for the scan, reporting and delivery intervals. Without a positive limit these alerts are off. Route both warnings to the [node operator](#connectivity). Both require fresh telemetry.

- `OutpostPeerDiscoveryUnknown` warns immediately if the oldest check is older than the limit, either value or its known marker is missing or invalid, or the series are duplicated or come from different reports. Check the profile, current rules, local discovery journal, clock and original sample times. Require both known markers to equal 1 in the same report. Evaluation time minus the oldest check time must be at most the limit.
- `OutpostPeerDiscoveryFailed` fires after one continuous minute with a valid, current count above zero, even with no transfer jobs. Identify the affected routes in the worker report. Check connectivity, peer identity and current permissions. Restore the authorized route and confirm a fresh zero in `outpost:peer_discovery_observed_unavailable_routes`. Losing observations cannot confirm recovery.

Route `OutpostMonitorHeartbeat` only to a dedicated, authenticated heartbeat receiver. Give the primary evaluator a stable `outpost_monitor` label. The receiver exports `outpost_monitor_heartbeat_received_timestamp_seconds` using the time it received the delivery. Load [the watchdog rules](../../packaging/monitoring/watchdog.rules.yml) on an independent evaluator, supply `outpost_expected_monitor_max_age_seconds` for each primary monitor and route watchdog alarms separately from the primary path. A query of the primary service's own heartbeat metric cannot establish notification delivery.

The [PromQL fixture](../../packaging/monitoring/rules.test.yml) tests rule states, timestamps and stable labels with `promtool test rules`. The [delivery fixture](../../scripts/check-monitoring-delivery.py) takes the paths and SHA-256 digests of Prometheus and Alertmanager executables, the rules directory and a writable test directory. Run it in an isolated environment. It checks first delivery, stable deduplication, resolved delivery, primary-path interruption and watchdog recovery through authenticated loopback webhooks. For local corruption, the fixture requires one firing, an observed increase in the positive count without a second notification, and one resolution after the evaluator observes an explicit zero. A separate case keeps scraping a previously healthy report. After one `OutpostTelemetryMissing` notification, it requires at least two further scrapes, a successful scrape status, the original report timestamp in the evaluator and at least one heartbeat received after the alert fires. The alert stays unresolved and quiet while the old report is replayed and resolves once after fresh reports resume. The private operations profile records the actual thresholds, routes, recipients and rollback paths for the separate operational drills. [Rule testing reference](https://prometheus.io/docs/prometheus/3.9/configuration/unit_testing_rules/)

The drill for `OutpostExternalAuditUnknown` keeps the result at 1. It removes the result's known marker, then restores the marker with an expired audit. The same warning must stay active without a second notification. The test requires a later report, a live expiry and a new evaluation of the verified result before accepting the single resolution.

The delivery test checks `OutpostSpaceLow` and `OutpostExternalAuditFailed` separately. Synthetic free space falls from 10 bytes to 5, then 4, and returns to the 10-byte threshold. The target's audit result changes from 1 to 3, then 2, then 1. Each scenario checks the scraped sample, the evaluator's firing state and the target label. While the fault persists, a new heartbeat must arrive during a quiet window of at least four seconds. The receiver must observe one alert, one resolution after recovery and no rejected authenticated callbacks. The window covers multiple evaluations. It does not exercise the one-hour repeat interval.

In the delivery drill, the count of complete copies changes from 2 to 1 to 0 and back to 2. At zero the worker reports an unknown snapshot time and omits the timestamp. A previous sample may still be visible in the time series. Check that the local age record disappears, the copy alert remains active and no separate RPO alert fires. Age reporting resumes with a fresh complete copy.

Three more transitions use fresh reports. An unavailable inventory and unknown free space set their respective known flags to zero and omit the affected readings. In the replica check, verification age moves from 10 to 240 to 360 seconds against a 120-second limit for that target. The test restores each input separately. For each alert it requires one notification, at least four seconds without another notification while the fault continues, a newer report during the fault, and one resolution on fresh recovery.

For `OutpostLocalRPOUnknown` the drill changes an unknown timestamp to a missing series. For `OutpostPeerDiscoveryUnknown` it changes unknown values to a 91-second-old check against a 90-second limit. For `OutpostPeerDiscoveryFailed` it checks the pending state and changes the count from one to two after firing. For each warning require one firing at the authenticated receiver, a newer report and heartbeat during at least four seconds without a repeat, and one resolution after the evaluator observes fresh healthy values. Keep the same node and domain labels without a target throughout. Record actual recipient confirmation separately.

When the primary test notifier stops, the independent evaluator must still scrape the receiver. Its alert must remain active for at least four seconds and two more scrapes with the same expired heartbeat. A new heartbeat must arrive after restart and the evaluator must see it before the test accepts recovery. The [offline checks](../../scripts/test_monitoring_delivery.py) exercise the time boundaries and callback validation. The separate delivery drill runs both notification paths.

## AT-35 operator drills

The six lowercase headings match the `runbook` annotations in the rules. Assign each role to an authorized recipient in the [private profile](infrastructure-profile.md). Use disposable data, isolated routes and a test receiver. Record the selected build, scope, thresholds, original times, baseline and rollback before each drill. Retain the trigger, delivery, quiet interval, recovery and rollback observations separately. An alert disappearing cannot establish recovery on its own.

### Enrollment

1. The owner selects a new node, an allowed domain, the intended certificate and an empty [admitted volume](runtime-volume.md). Check the volume probe and binding before `worker-init`. Admit only the matching signed test policy with `config-apply`. Start the isolated `worker-run` process so it can apply the policy.
2. Initialize the separate [reporting](management-api.md) and telemetry queues once under the agreed signed enrollment. Check the node and revision with `worker-status`, then confirm `enrollmentActive` and `enrollmentRevision` in `worker-telemetry-status`. Match a fresh test observation to the expected inventory.
3. On a mismatch stop the new test processes, withdraw the new permissions and retain the volume marker and journals. Leave existing nodes on their authorized profiles.

### connectivity

1. Route `OutpostTelemetryMissing` and `OutpostInventoryUnknown` to the node operator. Compare local status, observation time, clocks, enrollment and the admitted route. A fresh report with unavailable inventory calls for checking the volume and inventory reader.
2. Restore the last authorized route or volume access. Confirm that the pending position advances when delivery resumes, the report time advances and inventory is available. For a disconnected peer verify that the intended transfer resumes under its original operation.
3. If identity or scope differs, revert the test route change and leave the affected path isolated. Keep queued records and protected generations.

### blocked-jobs

1. Route `OutpostJobsBlocked` to the job operator. Identify the blocked operation and error in `worker-status`. Check the current signed assignment and any pending command.
2. After correcting the cause, retry only the same eligible operation with `worker-retry --bootstrap FILE --operation ID`. Check its resulting phase and receipt. Confirm the new blocked count against all remaining jobs.
3. On repeated refusal stop retries and preserve the original journal and pins. Reconcile any uncertain outcome before issuing further work.

### capacity

1. Route `OutpostSpaceLow` and `OutpostSpaceUnknown` to the storage operator. Check the enrolled filesystem, free bytes and inodes, ledger, quota and reserve. Resolve missing observations before changing storage.
2. Defer new test work. Release only identified disposable allocations outside protected data. Confirm fresh known space at or above the threshold and successful admission of the previously blocked test write.
3. If capacity remains insufficient, keep writes deferred. Preserve the reserve, pending work and last complete generation. Revert any temporary scheduling changes only when safe.

### integrity

For `OutpostExternalAuditUnknown`, notify the backup owner. Check the expected target, report freshness, collector labels and original timestamps. Restore the last verified monitoring configuration if a mapping changed. Keep the affected copy unverified until a fresh audit confirms success. If the audit reports a fault, follow the steps below.

1. Route `OutpostLocalReplicaCorrupt` and `OutpostExternalAuditFailed` to the backup owner. Identify the generation and target with `worker-replica-damage-status` or the [external audit](external-upload.md). Distinguish missing data (2), invalid content (3) and unavailability (4).
2. Exclude the suspect copy from recovery. For local damage use only [authorized repair](integrity-repair.md) from a verified holder, then scrub and check a fresh known zero damage count. For a remote failure restore access or use an authorized intact source and rerun the target audit.
3. If verification fails, keep the copy isolated and preserve the last verified source. Never overwrite conflicting immutable content.

### Revocation

1. The owner identifies the node, domain, active grants and pending deliveries. Stop new test dispatches. Record outstanding requests before renewal can supersede a pending management report. Submit the higher signed revocation revision to the management registry. Commit it separately to the affected queues with `worker-report-renew` and `worker-telemetry-renew` using their respective profiles.
2. Verify the retained revision and inactive enrollment after reopening. Check that the old grant cannot start a new export. Account separately for in-flight requests. For node withdrawal, separately withdraw the node's routes and storage access under the owner's policy. Track the expiry or replacement of cached execution grants.
3. Keep an unreachable node unconfirmed. Restore access only under a newer owner-approved grant after checking identity and scope. Preserve telemetry positions and never replay an older grant.

### recovery

1. Route `OutpostReplicaVerificationOverdue` and `OutpostLocalCompleteCopyMissing` to the recovery owner. Confirm the expected holder, target, generation and age limit. Protect a verified surviving copy.
2. Run an authorized scrub for an overdue local verification or replenish the missing copy over an approved route. Check the fresh verification age and local count against their respective thresholds. Exercise [trusted recovery](trusted-recovery.md) into a separate admitted output and compare the selected bytes and attributes with the test reference.
3. On disagreement withhold the output, preserve receipts and keep the original copy protected. Leave the existing destination untouched.

### monitoring

1. Route `OutpostMonitorHeartbeat` to the dedicated receiver and `OutpostMonitoringDeliveryMissing` to the monitoring operator on the independent path. Check both evaluator clocks and the receiver's last authenticated delivery.
2. Interrupt only the primary test delivery route. Check that the watchdog fires after the configured age and reaches its separate recipient. Observe a quiet interval with the fault unchanged.
3. Reinstate the approved test route, confirm a new received timestamp and one resolution. If either is missing, keep the incident open and use the independent path to escalate.

## Reproducible component checks

For AT-26, `TestTelemetryFullTmpfsReopensWithoutFalseAck` requires `OUTPOST_TELEMETRY_TMPFS=1` in a disposable non-root test container. Mount a separate empty 1 MiB tmpfs at `/outpost-telemetry-fixture` with `rw,nodev,nosuid,noexec`, mode `0700` and the test user's UID. Keep test data on a different filesystem. Without opt-in the test skips. With opt-in it rejects an unsuitable mount before reservation.

The test requires kernel `ENOSPC` on enqueue, before sending and after a synthetic receiver accepts the request. The signed queue and cursor must survive each failed replacement. The retry waits for the saved deadline and sends the same bytes. Before removing the source, the test exports an independent kit and closes the original store. It reopens the kit without the signing key and compares the restored bytes on both occasions when the queue volume is full and again after the queue drains. This checks local acknowledgement and isolation. A receiver may see a duplicate.

Run the `Telemetry` tests in `internal/telemetry`, `internal/worker` and `cmd/outpost` with the race detector in an isolated Linux environment. The slow-sink fixture fills the logical queue while a 256 KiB encrypted generation transfers and restores independently. A separate shared-budget test refuses an unreserved attempt without losing its request or backup inventory.

The HDD slow-sink fixture retains the original five-second job/RPC budgets and 15-second telemetry transport timeout. Its 60-second observation window includes worker startup and ordinary durable retries, within a 90-second caller bound. Before releasing the receiver, the test must confirm that transfer and full restore completed while that receiver remained blocked and telemetry remained queued without an acknowledgement. After recovery it can retry a normally timed-out delivery. Privacy checks cover every captured request. These bounds coordinate the test and do not establish a backup latency guarantee.

`TestTelemetryTCPOutageReopenAndSameTargetRecovery` closes a real TCP listener, checks the accepted request and retry state in the byte-identical signed journal after reopen, and returns the same mutually authenticated endpoint to drain that exact request. It checks the original byte/item bounds and verifies that arbitrary warning/rejection diagnostics do not enter persisted content or operator status. The existing test clock helper makes the retained request eligible after the persistence assertions; this does not measure elapsed backoff. Separate SIGKILL tests cover uncertain acknowledgement. The returned listener is a synthetic protocol peer, so this test does not establish real Collector interoperability or live monitoring acceptance.

`TestTelemetrySIGKILLRetriesOnlyUnsettledSignal` sends metrics and a log from one signed frame to a local mTLS receiver. It acknowledges the metrics and stops the sender with SIGKILL after reading the log, before replying. The reopened journal must retain its exact bytes and original retry deadline. The sender waits for that deadline on the system clock, retries the identical log with the same identity and leaves the queue empty across another restart. The receiver can see the log twice if its first response was lost. It must see the metrics only once.

`TestTelemetryRealCollectorAcceptsBothSignals` is opt-in: supply `OUTPOST_TELEMETRY_COLLECTOR` with an absolute binary path and `OUTPOST_TELEMETRY_COLLECTOR_SHA256` with its independently selected SHA-256. It runs a temporary child collector with synthetic mTLS credentials and a local file exporter, verifies both signals and original timestamps, then stops it. Run it only inside an isolated no-network test container with explicit CPU/memory and temporary-execution limits. The accepted fixture uses Collector Contrib 0.163.2 image digest `sha256:7f22d2a6748110ffb6a59bc0df448bccbf501cdb667d610ede4c61d3863d5849`; extracted binary SHA-256 is `dbd12d55073b70add777895457040f8ede59fc1ee7198d6ae179a37087eea8bb`. Its large binary needs extra fixture-only temporary space; this does not change production isolation or certify a live monitoring route.

The [scoped HDD receipt](../telemetry-outage-evidence.json) binds the ordinary/race observations to the exact 527-input source snapshot. Of the preceding inputs, 525 are unchanged; one existing worker test extends its observation window, verifies the still-blocked receiver and checks the privacy of every captured request. Production code, job/RPC budgets and module inputs are unchanged. The receipt records same-endpoint transport failure and return, journal limits, native formatting, module verification, vet and enforced container limits, including memory-limit events and total cgroup memory with page cache. Collector and installed-profile acceptance remain separate.

The [current Collector receipt](component-acceptance.md#actual-pinned-collector) records the actual pinned 0.163.2 child process with both signals, original timestamps, the unknown marker and current-source cgroup evidence. This closes the isolated Collector component check; live endpoints, notifications and the full installed profile retain their separate admission.

## Isolated delivery and rollback measurement

On commit `4738291`, the local evaluator and notifier delivered one firing and one resolution for each of six conditions. These covered blocked jobs, low space, local corruption, failed external audit, missing telemetry and a missing heartbeat. The receiver rejected zero callbacks. Nine scrapes replayed stale telemetry, four after the alert fired.

The current delivery test adds `OutpostLocalCompleteCopyMissing`. With a minimum of two, the synthetic report moves from two complete generations to one, then zero, then back to two. The receiver must get one firing and remain quiet at zero while the heartbeat continues. A fresh report of two must produce one resolution. The result fields are `localCompleteCopyMissingFiring` and `localCompleteCopyMissingResolved`. The six-condition measurement above predates this case.

The isolated delivery fixture also varies snapshot age from 10 to 240 to 360 and back to 10 seconds against a 120-second limit. It requires one firing, continued heartbeats through a four-second quiet window and one recovery after a fresh sample. The output fields are `localRPOExceededFiring` and `localRPOExceededResolved`. Earlier delivery receipts do not cover this scenario.

For the three additional warnings require a value of 1 in each of `localRPOUnknownFiring`, `localRPOUnknownResolved`, `peerDiscoveryFailedFiring`, `peerDiscoveryFailedResolved`, `peerDiscoveryUnknownFiring` and `peerDiscoveryUnknownResolved`. Earlier receipts do not cover these checks.

Reloading the known rules, a broken set and the restored rules returned HTTP 200, 500 and 200. Neither process restarted. The restored rule file matched the original SHA-256. A fresh event then fired once and resolved once. The drill used only a loopback receiver. The operator must verify delivery to the intended destination and escalation separately.
