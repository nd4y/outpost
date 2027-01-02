# Durable upload queue candidate

[Русский](../ru/upload-queue.md)

`internal/upload.Queue` extends the [G3 external-upload library](external-upload.md) with persistent admission and autonomous execution of several cached signed plans. A temporarily unavailable target retries without another control-plane request. Independent targets can progress concurrently; a slow resolver or transfer consumes only its configured execution slot. This remains a Linux library candidate, with no installed service or automatic policy/credential delivery. Full G3 is **NOT_VERIFIED**.
Two 3 MiB regression cases distinguish the lifetime of a job from an individual attempt. They retain the 3 s resolver and 4 s capacity-retry attempts. A 10 s or 12 s stall window advances only on a newly committed object key at the test endpoint. Repeated requests and duplicate writes never reset it. Each test caps the operation at 45 s within the signed lifetime. Cancellation must still join the resolver within 2 s. After HTTP 507 the first job must block without a receipt or writes, then an explicit retry must finish and release its pin.

## Reassigning an interrupted upload

In `TestQueueSIGKILLHandoffAndReplay`, two workers persist the same signed plan in separate queues. A third holder has neither a cloud assignment nor a login. The test stops the first process with SIGKILL while it sends a part to a local S3-compatible or WebDAV target. The second process must take over that specific part using its saved plan without contacting the control plane.

The test measures the first replacement PUT and the end of the durable write from the time of the signal. AT-15 allows 120 seconds to start. This small fixture uses one-second slots and a 20-second process deadline. A long slot can delay reassignment beyond the acceptance limit. Choose the slot for the available workers and measured request times, and repeat the timing check on that profile. See [the component report](component-acceptance.md) for the two measured offsets in `queueHandoff.s3` and `queueHandoff.webdav`.

Publication must follow every durable part. Replaying the same plan and restarting the interrupted process must leave the published objects unchanged, produce valid receipts on both workers and allow an independent restore.

## Progress during retries

A clean start leaves the queue revision unchanged. An interrupted attempt still moves from `RUNNING` to `RETRY_WAIT` in a durable transaction. Each poll locks the queue and reads its file. During one run, the worker can reuse its last validated snapshot of up to 256 KiB when the bytes match exactly. A missing, unreadable or damaged file stops the operation. Expiry and retry times are evaluated on every pass for pending work.

A worker can commit a full batch of 32 verified part acknowledgements together with up to 32 new intents in one journal replacement. The sets must be disjoint. The worker checks the current owner and lease again before network access. The final flush before publication and the separate checkpoints for audited transfers remain mandatory.

If local preparation crosses a slot boundary in a multi-worker plan, the worker scans the new assignment from the start. In a single-worker audit with no saved proofs, a partial batch can cross two slot boundaries. On the third rotation, or when the next slot would reach the attempt deadline, the worker checkpoints verified progress. The limit of 32 acknowledgements, publication checks and cancellation rules still apply. After interruption the worker reads any uncommitted parts from the target again. Even without an audit, a single worker saves a partial batch when the next slot would reach the attempt deadline. The write uses the same cancellable context.

Small single-worker WebDAV MOVE plans can prepare the local journal buckets for the capability probe and catalog parts in the same bounded group as the payload keys. Larger groups allocate buckets on demand. Preparation grants no permission to write an object.

For a verified object, the worker prepares the cache page and checks the evidence epoch under one lock. If cancellation arrives after it seals the hash checkpoint, it finishes that one local page write. A write failure takes precedence over cancellation. A successful write still returns the cancellation to the caller. The record keeps the original observation time. An interrupted write or a missing page can still require another read. No remote request is authorized by finishing the local write.

## Admission and crash recovery

Create one queue in an explicitly admitted persistent directory. Its identity binds the worker, generation/planner public authority and resource limits. Each new queue also has a random persistent instance ID, so separate queue instances do not share source pins. The same signed operation is idempotent; changed plan bytes under an existing operation ID conflict. Secrets and worker private keys are never serialized into queue state. Do not clone a live queue directory or place its mutable state in a file-synchronization folder.

`Enqueue` verifies signature, worker membership, target/placement policy, source trust and expiry before admission. It saves an `ADMITTING` intent, pins the source generation, prepares the ordinary upload journal and only then acknowledges `QUEUED`. A crash between those steps is recoverable from the signed intent. A failed admission can retain an intent or pin; it never grants deletion authority. The queue cannot reconstruct a missing accepted journal as a new job or silently ignore corrupt state.

`Run` takes an exclusive process lock, reconciles interrupted `RUNNING` attempts and drains admitted work. Job attempts have independent deadlines and share a bounded worker-wide concurrency limit. Each target profile reuses a backend within a run, preserving its connection/rate limits and observed throttling. The credential/CA resolver runs inside the attempt deadline and must honor its context. Resolvers are caller-supplied trusted code; the queue cannot forcibly stop one that ignores cancellation.

| State        | Meaning and next action                                                                                                                                                      |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ADMITTING`  | Durable intent exists; pin/journal preparation will be completed before execution. No prior success is inferred.                                                             |
| `QUEUED`     | Source is pinned; wait until the signed start time and a free execution slot.                                                                                                |
| `RUNNING`    | Attempt number is durable before dispatch; a restart schedules reconciliation.                                                                                               |
| `RETRY_WAIT` | A transient network/deadline/cancellation failure occurred. Persisted exponential backoff, bounded jitter and any observed `Retry-After` govern the next attempt.            |
| `BLOCKED`    | Authorization, quota, integrity, conflict, unsupported capability or local-state failure requires correction. `Run` returns `ErrBlocked` after other eligible work finishes. |
| `EXPIRED`    | Signed plan authority expired. No further target requests; source protection remains. A new authorized operation is needed.                                                  |
| `COMPLETE`   | The ordinary G3 worker returned a bound full-target-readback receipt. This records observed availability, not future durability.                                             |

Completion is persisted with `CleanupPending` before releasing queue/worker pins. A crash after receipt storage therefore allows local pin release to finish on reopening. Releasing a pin does not itself remove any data; G2 maintenance still requires separate authority. Expiry, cancellation and blocked work retain pins. Error classes are stable bounded codes, not raw endpoint errors that could expose credentials. Operator `Retry` only requeues a blocked, still-valid plan after its cause is corrected; it cannot change the plan or revive expiry. Terminal duplicate admission performs no upload.

## Worker authorization at the point of writing

For ordinary uploads the worker binds the operation either to a signed job with its plan or to the authorized delegation and generation before deriving a local plan. It checks the accepted policy at start and again before each physical PUT or MOVE. That includes publication, a retry after a transient error and the write following a conditional read or a wait for a request slot. The worker must still own the running attempt. It reads the local pause and control state under the policy lock, then releases both locks before network I/O.

For a single attempt the worker can reuse a validated policy decision only while the whole local cache file still matches the verified digest. When the worker advances its persisted clock, the next digest covers the new file it just wrote. Other changes require revalidation. A new check still enforces the clock, domain deadline, job binding, controls and attempt number every time. The queue retains its separate credential, plan and target checks. Revoking a grant cannot recall an already admitted request. Reconcile its outcome before counting a completed copy. The independent repair window still governs replacement of missing parts.

Policy replacement and worker commands sample the clock after they acquire the policy lock. A write that advanced the recorded second while another operation waited cannot trigger a false clock rollback. A genuine rollback or an expired policy still blocks the operation.

## Credential rotation during a job

Each running queue reuses one client per target profile while its credentials are valid. At expiry the next attempt calls the original local resolver. Concurrent attempts share one successful refresh. A changed profile, shared request gate, account budget or link budget is refused. Rotation keeps the target's request limit and pending cooldown. Credentials stay outside the journal.

A request using an expired local key stops. The job retries with backoff while the signed plan remains valid, even if the local file still holds a well-formed expired key. A missing or malformed key needs operator attention. The same error rules apply to the second conditional write that checks whether a target prevents overwrites. A server response of HTTP 401 or 403 still leaves the job in `BLOCKED` with code `AUTH`, no receipt and the source pinned. Correct the local access configuration before an explicit retry. An expired signed plan needs new authority.

For queued uploads a server's `Retry-After` can extend past the current key's expiry. The queue persists the next attempt time up to the signed plan deadline. Reopening the queue with a new key preserves that wait. The request itself remains bounded by its original deadlines.

## Abandon an expired upload locally

On the admitted worker, generate an unsigned request with `outpost worker-upload-abandon-preview --bootstrap FILE --domain ID --operation ID --output NEW_PRIVATE_REQUEST`. Review the node, domain, epoch, queue instance, generation and exact signed plan digest. A missing or corrupt worker journal, a known successful upload, or a plan within its signed window blocks abandonment.

Sign the exact request offline with `outpost upload-abandon-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_REQUEST --output NEW_SIGNED_GRANT`. Run `outpost worker-upload-abandon --bootstrap FILE --domain ID --operation ID --input SIGNED_GRANT` with the worker stopped. The grant is checked against current policy, expires within 24 hours, and authorizes only the queue and worker generation pins for this job. The queue records the authorization before atomically releasing those pins. Interruption before the receipt can be retried with an active grant. If it expires, prepare a fresh grant for the same binding. Once complete, replay reads the original receipt.

The job stays `EXPIRED`, with its signed plan, worker journal and abandonment receipt retained. Other job, restore and retention pins stay in force. The operation makes no external requests and removes no data. Data retirement and garbage collection still require separate authorization. Old readers reject queues containing abandonment records. For recovery after first use, retain a compatible reader.

## Minimal consumer sequence and bounds

1. Open the admitted G2 source replica. Call `OpenQueue(absoluteDir, workerID, authority, limits, true)` once; reopen with `false` thereafter.
2. Call `queue.Enqueue(ctx, source, signedPlan)` for each already-authorized target/generation. The queue retains a copy of the signed bytes.
3. Supply a `BackendResolver` that returns `storage.New(profile, credentials, roots)` for exactly the requested admitted profile, using secrets from outside queue state. `Run(ctx, source, resolver, workerKey)` drains available plans with autonomous delayed retries. Cancel its context to stop and join attempts. Close the queue after `Run` returns.
4. Inspect `Status(ctx)` for per-operation phase, attempt, next retry time, error code and receipt. `ErrBlocked` is an incomplete outcome. Correct a blocked cause, call `Retry(ctx, operationID)` and invoke `Run` again with fresh credentials. New plan delivery, service supervision and UI remain caller responsibilities.

`QueueLimits` admits 1-64 retained jobs and 1-4 active attempts. The library accepts an explicit attempt budget from100ms to24hours. Installed workers retain their five-minute default; only a signed [whole-operation window](operation-windows.md) above five minutes selects a new long queue. Retry base is 50 ms to 1 minute, with a maximum between the base and 1 hour. The serialized queue is capped at 32 MiB; individual signed plans and upload journals keep their existing limits. Resource limits and authority cannot silently change on reopening. Completed jobs count toward capacity, and no job/probe/claim/history garbage collector is provided. Capacity exhaustion rejects admission rather than discarding history or pins.

The queue does not impose a quota shared by multiple workers or distinct target profiles on one account. Network-wide adaptive scheduling, source pin retention administration and automatic renewal are still open. A too-short attempt deadline can prevent completion of full-generation audits; select it for the admitted data/latency profile and measure actual cost. Filesystem flushes rely on the admitted storage contract; a stopped or faulty kernel/device is outside a request context's ability to guarantee a deadline.

## Bounded evidence

A short HTTP request and the time needed to finish a durable job have separate budgets. The three-worker, two-target check keeps the original 500 ms handoff slot and five-second operation window. A separate profile uses five-second slots and a 150-second signed operation window, with the same two-second request timeout. Both profiles must publish two generations and restore the data. A successful longer run cannot establish the shorter latency bound.

For ingress receipt recovery, the test must actually interrupt a durable publication before a receipt is issued. An early timeout fails the check. The original six-second grant and a separate 45-second grant both expire before the worker attempts recovery with fresh authority. Neither duration changes product defaults.

The short Linux HDD suite covers two independently authenticated targets, temporary 503 failure with automatic recovery, a slow resolver, cancellation, 507 capacity blocking and explicit retry, duplicate/conflicting admission, job-count limits, corrupt state, separate queue pins, interrupted admission, expiry, retained source protection and deferred pin release after completion. A 60-second throttle is checked without waiting for the whole delay, including reopen without a new request. Real subprocess tests send SIGKILL during a part PUT, reopen the same queue and independently restore bytes and attributes through both S3-compatible and WebDAV fixtures.

Run the existing `go test -count=1 ./...` and `go vet ./...` in the admitted environment, with `TMPDIR`/`OUTPOST_TEST_ROOT` on its data volume. Tests use synthetic 3 MiB sources and loopback TLS; no actual storage accounts, live services or heavy acceptance run is required. The [G3 trace](../g3-trace.json) ties these cases to tested requirement subsets. Large history, prolonged real partitions, hardware power loss, real endpoint ACL/capabilities, aggregate traffic/cost and heavy G1-G3 acceptance remain open.

The WebDAV MOVE profile gives each upload journal a separate durable attempt book under the same volume and disk budget. It saves the ready flag before the first target write. A restarted worker reads the recorded stage or final object before taking further action. Loss of initialized history stops the job. The configured per-object attempt limit bounds new staging names. [WebDAV without conditional PUT](external-upload.md#webdav-targets-without-conditional-put).
