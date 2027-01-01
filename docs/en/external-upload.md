# Distributed external upload candidate

[Русский](../ru/external-upload.md)

## Choosing the next upload target

A worker with two execution slots can receive three ready uploads in the order A1, A2, B1. If target A permits one concurrent request, the worker starts A1 and B1 first. It accounts for operations already running on each target. When no other eligible target is ready, A2 can still prepare data locally. The HTTP client enforces the request limits.

The preference applies only within a consecutive group of new, ready uploads. The worker keeps the order across peer transfers, pauses, repairs, retries and inactive plans. Two target IDs can share an account or a link. Their shared budgets continue to apply. This ordering does not change the signed assignment or guarantee extra bandwidth.

The AT-27 test `TestBootstrapSameEndpointSeparatesNamespaceCredentials` targets one HTTPS collection with two namespaces. The same part ID needs a separate write in each. A foreign domain, a missing key and an expired key are rejected locally. A swapped key and a revoked key receive one denial each. A fresh client reads the replacement credential under the same profile ID while the other namespace remains readable. The fixture enforces prefix permissions. A live target needs its own permission checks. Existing open clients must resolve a new credential before reuse.

The G3 candidate adds S3-compatible and WebDAV adapters in `internal/storage` and cached signed upload plans in `internal/upload`. Three independent Linux worker processes can upload different ciphertext parts of the same file, take over after a worker stops and publish a complete generation. No continuously available control plane or coordinator is required after plan delivery. The installed worker uses the same durable upload queue and backend adapters. Full G3 and M3 acceptance remain **NOT_VERIFIED**.

The [durable upload queue](upload-queue.md) can admit and drain multiple signed plans with automatic retries, independent target progress and source protection across process restarts. Direct `Journal.Run` remains available for one operation.

Tests count network traffic per physical part of a signed catalog. Repeating an upload twice against readable parts adds no PUT body. Two more calls each simulate a missing part on the first read. Each conditional create then receives 412 and the client verifies the stored bytes. The counter includes all three transmitted bodies per part, while the storage fixture records one physical write. A long `Retry-After` on either the initial GET or the conditional PUT blocks further attempts until the deadline.

## Placement and execution

A planner selects one already policy-separated generation, an external target and eligible workers. `AllowExternal`, allowed node classes and the target namespace are checked before reading payloads or creating tasks. Every selected worker must already hold the complete encrypted generation and have an explicitly admitted route to that target. A denied target receives no plan. The per-file classification and policy compiler that produce these separated generations remain upstream work; the upload library does not decide where plaintext belongs.

The plan binds an operation ID, signed catalog, exact ciphertext dependencies, target profile, worker public identities, start time, expiry and slot duration. Its Ed25519 planner key is pinned independently of the generation author's key. Canonical encoding, bounds, signatures and domain/repository/epoch are verified on opening. Untrusted workers may receive only namespace-scoped credentials; ordinary trusted workers also need no decryption keys. `CredentialScope` and `NoDelete` describe operator-verified permissions, not an ACL the client can enforce on a storage account. Real credential issuance, revocation and ACL admission are still required.

By default, rendezvous ordering assigns each physical part to one worker per time slot. The ordering rotates on the next slot, so surviving holders can finish abandoned parts using only the cached plan and external target. Workers write signed immutable claims, recheck already present parts and persist attempt/progress state. Claims are evidence, not a consensus lock: clock skew and slow requests can overlap, while conditional creation and byte verification make duplicates safe. Synchronize clocks and choose slots for the actual latency. No adaptive bandwidth scheduler or guarantee of optimal load balance is claimed.

Each worker has its own durable journal and source-generation pin. Journal writes flush the file, atomically rename it and flush the directory under a process lock. A restart resumes the same binding; changed plans cannot silently reuse the journal or remote operation ID. An interrupted initialization fails closed. Successful full verification releases the pin; interrupted work retains it. `CleanupPending` reports a failed release without undoing publication. Plan expiry stops further work; it does not retract ciphertext already sent. Credential distribution and automatic cleanup of abandoned journals, claims, probes and pins are not implemented.

### Budget the handoff before signing

To meet the 120-second failover target on a healthy system, new direct plans and delegations with at least two workers leave 10 seconds for detection and request startup. The remaining 110 seconds cover the longest possible run of consecutive slots for one part. For weights `a` and `b`, the two largest in descending order, require `(a - b + 1) * slotMillis <= 110000`. Use 1 for an omitted weight or zero. Each tier of the weighted cycle keeps the previous tier's relative order. Only the single heaviest worker can own a tail of consecutive slots, and that tail can join one neighboring slot, including at the wrap. Balanced plans and publication rotate every slot.

With weights 4, 1, 1 the maximum slot is 27500 ms. At 27501 ms the signer rejects the plan before reading part payloads. Reduce the slot or the weight difference, ensure each slot still allows a claim and a part write, then issue a new operation. With equal weights the maximum is 110000 ms. A single worker still allows up to 300000 ms and has no automatic handoff.

Existing signed plans, journal bindings and derivations from existing delegations retain their original timing. To shorten a legacy slot, issue a replacement. Assignment eligibility alone cannot establish the actual failover time. Keep a second admitted worker online with current credentials and sufficient time before expiry. Measure its first PUT after losing a worker on each target protocol under AT-15.

### Balanced assignment for a new signed plan

To opt in, set `plan.assignment` to `balanced-v1` in the request for `outpost upload-plan-build`. Use a new `operationId` and first check that the planner and every participating worker support this mode. Only directly signed plans qualify. Delegated plans are excluded. Each worker must have effective weight 1. Omit `weight` or set it to 0 or 1. Omitting `assignment` or setting it to an empty string preserves the previous policy. Existing signed plans keep their original part assignments and claims.

For N workers, each participant sorts the unique physical parts from `Tasks()` by decreasing size, breaking ties by ascending part ID. It takes groups of N parts, with a shorter final group if needed. Before each group, it orders workers by increasing total bytes assigned in earlier groups, breaking ties by their position in `workers`. It assigns the largest remaining part in the group to the first worker, the next part to the second worker and so on. Each worker receives at most one part per group.

In the first slot, part counts differ by at most one. Each subsequent slot rotates the assignment by one position in the worker list. Every worker gets one turn for each part over N slots. The existing `publication` rule still assigns the catalog separately. The count bound excludes publication and makes no guarantee about actual traffic, catalog load or speedup.

## Storage contract

The endpoint is an explicitly configured HTTPS URL for an existing bucket prefix or WebDAV collection. There is no provider allowlist, automatic provisioning, redirect following, ambient proxy or plaintext fallback. All remote names are flat namespace-prefixed opaque IDs; source names and file metadata stay encrypted by G1. Ciphertext hashes and part sizes can still reveal equality and size information within the admitted namespace.

| Capability            | Implemented contract                                                                                                                                                                                                                                                                                                        |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Authentication        | S3 Signature V4 with configured region and optional session token; WebDAV Basic over verified TLS. Credentials have an explicit expiry and are excluded from serialized profiles/plans.                                                                                                                                     |
| TLS and routing       | TLS 1.2 or later, CA and hostname verification; explicit endpoint, no redirects. Private CA roots may be supplied. Endpoint/egress admission remains the operator's responsibility.                                                                                                                                         |
| Object size           | Configured physical part limit from 64 KiB to 8 MiB; a logical encrypted object is at most 8 MiB and at most 128 parts. Large original files consist of many G1 objects.                                                                                                                                                    |
| Creation              | S3-compatible storage and the default WebDAV profile use conditional `PUT`. The explicit `webdav-move-1` profile uses verified staging and `MOVE` with `Overwrite: F`. Both require exact readback of the canonical object.                                                                                                 |
| Capability probe      | Fixed public diagnostic bytes check readback and refusal to replace a destination in the selected mode. An immutable layout record binds the part size. Incompatible endpoints and layout changes fail closed.                                                                                                              |
| Resume and integrity  | Resume at verified physical-part boundaries. Part hash/length and reconstructed logical hash must match. No native provider multipart session or partial-range resume is required.                                                                                                                                          |
| Ranges and listing    | Neither is required. Bounded read retries tolerate short visibility delays. Only the explicit MOVE profile requires a same-namespace move.                                                                                                                                                                                  |
| Quotas and throttling | Local size admission, 413/507 capacity errors and bounded retries for 409/429/transient server errors. `Retry-After` affects all queues sharing the exact target profile in one worker process. A [queued upload](upload-queue.md) can retain the delay across key rotation up to plan expiry. This does not extend access. |
| Bounds                | 1-4 concurrent requests, 1-1000 request admissions per second and 1-3 attempts per request. The timeout includes admission and backoff, with a maximum of 5 minutes and additional context and expiry bounds.                                                                                                               |
| Retention and archive | No delete or listing-based GC. [Delayed recovery](archive-recovery.md) has a separate admission profile. Probes do not prove physical durability, future persistence or actual ACL restrictions.                                                                                                                            |

Admission requires the capabilities of the signed target profile. Run capability and failure tests against the actual endpoint before using it for backups. The current checks use synthetic endpoints.

Concurrent jobs share request slots and pacing for an exact signed profile in the same worker process. An in-process configuration refresh preserves the gate for retained profiles. Each queue keeps its own transport and privately resolves credentials. Distinct profiles use independent target gates and can also share a private account allowance.

### Private account allowances

In the local `outpost-bootstrap-2` file, `externalRequestBudgets` optionally defines an array of groups. Each group lists exact storage profile IDs in `targets` and sets `concurrency` from 1 to 4 and `requestsPerSecond` from 1 to 1000. Once configured, every key in `credentialFiles` must belong to exactly one nonempty group. Unknown, duplicate and unassigned targets block bootstrap before volume admission. Omit the field to keep the existing profile-only admission.

Set each group to the allowance allocated to this worker for that account. Requests must satisfy both target and account limits. A `Retry-After` response delays all targets in that group. Different groups remain independent. The private bootstrap owns the grouping. Shared jobs cannot increase it, and the group is never sent with plans or telemetry.

The account limit covers this worker process. Configuration refresh retains its state, and restart reopens the private bootstrap. Queues preserve their own durable retry deadlines. Coordinating slices across workers or constraining shared physical links requires separate evidence. Upgrade the worker before adding the option. An older strict bootstrap reader refuses the new field.

### Private link allowances

Use `externalLinkBudgets` to group credential-bearing target profiles that share this worker's external link. In each group set `targets` to the exact profile IDs and `bodyBytesPerSecond` to an integer from 65536 to 1073741824. The link groups independently partition every key in `credentialFiles` and can be configured together with account groups. Omit the field to keep the previous behavior.

Each group shares one allowance for reading outgoing request bodies and consuming incoming response bodies, including verification and retries. A reader reserves up to 32 KiB at a time and spends that allowance across short reads. Any unused tail at the end of the body stays reserved. The existing request deadline includes time spent pacing. The allowance covers the HTTP bodies this process consumes for these targets. Measure transport buffering, TLS, TCP and IP overhead, peer replication and traffic from other processes when choosing combined rates for a real shared link.

To check independence, the worker test first meters two 64 KiB writes and their readbacks on a shared 128 KiB/s allowance. It then holds one S3-compatible PUT and one WebDAV PUT at the test servers, after receipt and before storage. While both requests remain open, a WebDAV target in a separate request and link group must store and return all 4096 bytes of a different part. The test releases the two waiting requests and verifies both readbacks. The Go report records the two pending requests, both byte counts and the two final readbacks under `independentLink`. This measures progress under a controlled delay in one worker. Measure independent network capacity at the intended sites separately.

## WebDAV targets without conditional PUT

In the signed storage profile set `kind` to `webdav`, `writeMode` to `webdav-move-1`, and `maxStagingAttempts` to a value from 1 to 8. Keep `noDelete` enabled. Selecting this mode changes the target profile ID. Sign and distribute the matching target, placement and upload authorization together. The old profile has both new fields omitted.

Each worker saves a unique attempt name under its plan and target binding before writing ciphertext. It reads the temporary object back and compares the bytes before moving it to the final name in the same namespace. The request specifies `Overwrite: F`. The worker checks the final bytes before recording success. MOVE consumes only the worker's temporary resource. Protected objects never serve as the source of a move. A separate collision probe checks that an existing destination survives the operation. [RFC 4918, MOVE](https://www.rfc-editor.org/rfc/rfc4918.html#section-9.9) and [Overwrite](https://www.rfc-editor.org/rfc/rfc4918.html#section-10.6).

An uncertain write is read back before retrying. If the previous attempt still has no usable bytes after its request window, the worker saves a different name and retains the previous record. The local attempt book uses the worker's existing disk budget. A missing initialized book or exhausted staging limit blocks the operation while retaining the previous complete copies. Budget for possible temporary objects at the target, including residue from interrupted or competing attempts. The worker issues no `DELETE` requests. Use a separately authorized process for cleanup.

The mode keeps the same part, descriptor, catalog and complete-marker formats. A prior writer that does not recognize the profile fields refuses the configuration. The owner can recover existing ciphertext with a compatible reader and the same endpoint, namespace, part size, generation and keys.

On a stopped worker, `outpost worker-upload-staging-status --bootstrap FILE --domain ID --operation ID` reads the local MOVE book for one admitted upload. Each page returns at most one bucket, with the exact temporary names, expected sizes and digests, recorded phase and write start. Pass `move.nextAfter` as `--after` for the next page. Keep the worker stopped between pages for a stable inventory.

The report returns `remotePresence: NOT_CHECKED` and performs no target requests. `PUBLISHED` records verification of the final name, so the temporary name may still exist. An `ALLOCATING` bucket is an interrupted local allocation. A missing or damaged initialized book or bucket fails instead of returning an empty inventory. `NOT_STARTED` means the local MOVE book has not been initialized and `NOT_APPLICABLE` means the plan does not use MOVE. Store the report privately. It does not inventory the fixed collision probe, other workers' records or historical claims outside this local book.

To check one recorded temporary name, run `outpost worker-upload-staging-check --bootstrap FILE --domain ID --operation ID --input PRIVATE_READER --temporary NAME`. Supply the same `--after` cursor used for the page with that name. Use a private [external recovery reader profile](#independent-external-recovery) with read access and the exact target ID from the signed plan. The command performs bounded GET readback for that name. `MATCHED` means size and digest agree, `MISMATCH` means the returned bytes differ, `MISSING_AT_READ` means the endpoint returned 404, and `UNAVAILABLE` preserves access, protocol or transport failure. A name with no recorded write yields `NOT_CHECKED`.

The result is an observation at read time. Another worker or a delayed request can change the target afterward. The command never publishes, moves or removes objects.

## Request signing components

S3-compatible requests use the pinned v2 SigV4 signer and HTTP-binding URI encoder listed in [go.mod](../../go.mod) and [go.sum](../../go.sum). Their [upstream signing API](https://github.com/aws/aws-sdk-go-v2/blob/v1.48.0/aws/signer/v4/v4.go) signs an explicitly supplied payload digest, service, region, time and credentials. Component names and [license notices](../../THIRD_PARTY_NOTICES.md) identify dependencies; storage compatibility is defined by the protocol and admitted endpoint capabilities.

Outpost supplies the existing access key, secret and optional session token directly. The signer performs no credential discovery, endpoint selection, metadata request or automatic retry. HTTPS, namespace, allowed methods/archive query, TLS roots, credential expiry, request/body budgets and immutable readback retain their existing checks. SDK signing logs are disabled. The URI encoder supplies canonical escaping; an alternative noncanonical `RawPath` is refused before signing instead of rewriting an encoded separator.

Independent frozen signatures cover ordinary reads, archive requests and a conditional write with escaped UTF-8 path, session token and implicit `Content-Length`. A real TLS fixture verifies that signed length, conditional creation and returned bytes agree. Missing explicit credentials fail even when ambient SDK credential variables exist. File-kit, catalog, complete-marker and credential-storage formats are unchanged. These component checks do not admit a real endpoint or close the separate G3 throughput/installation gates.

The [bounded signing receipt](../s3-signing-evidence.json) records six focused and 27 storage checks, both static architecture builds, nine distribution and eleven candidate checks, and binary-bound SBOMs. The worker/CLI inventories identify the signing modules; the independent `outpost-kit` binaries do not link them. The packaging selection uses an explicit synthetic tree/run, so actual native CI, endpoint and full-product acceptance remain separate.

## Complete generations and recovery

Before a conditional create, the worker reads the destination. Identical bytes finish the operation. Only a missing object allows a PUT. A lost reply or transient error requires another GET before any retry, including when a new worker takes over. A denied or failed read stops the write. A mismatch reports a conflict. After a successful PUT or a precondition failure, the worker retries only the confirming read. The separate probe deliberately tests rejection of a conflicting write.

`TestExternalPublicationReadbackTimeoutResumesBothProtocols` (AT-16) stalls a controlled HTTPS response after status 200 and one byte of the second part. For S3 and WebDAV, the request must time out while the caller still has time to retry. The client must account for the partial response, release its single request slot and leave the previous version recoverable. The failed attempt must publish no marker. A retry through the same client must verify the whole part without rewriting it, publish once and allow independent recovery of both versions. This covers conditional PUT. WebDAV MOVE and each configured endpoint require their own checks.

When retrying an already prepared part, the worker checks its current volume guard, spool quota and physical free-space reserve before network work. The worker reads the capacity ledger and then checks the live volume again before proceeding. Durable preparation and verified completion still reserve space and update the journal through their normal admission paths.

The [polling receipt](../upload-idle-evidence.json) records38/39 original versus5/5 candidate marker GETs per2.1s, real idle-process restart and cancellation, and ordinary old/new cloud restoration on both protocols. The unchanged12s rotation/lost-part test fails on both original and candidate binaries while sharing the HDD with a full-size job, including without race instrumentation. That regression and the150ms throughput profile remain unaccepted; no identical retry or relaxed assertion is used.

A failed local journal or capacity check stops the attempt before a claim or part write. Only a response from the target can establish that a part is absent. The source stays pinned until verification succeeds.

When a previous attempt or another worker has already written a descriptor, ordinary publication compares it with the exact planned object and part list. An exact match avoids a duplicate descriptor write. Before writing the completion marker the worker still reads and verifies all referenced data. After publication it immediately checks the target again before recording success.

When a worker detects a missing data part during publication or while checking a completion marker, it reopens that part for repair. It keeps the bytes already sent in its traffic counters. The worker discards saved checks and partial reads for every object in the plan containing that part. A missing catalog alone cannot trigger this repair. Assignment and claim checks still apply before a write.

A worker records a pending revocation before updating multiple objects. If it stops between updates, the next reader discards earlier checks for the entire affected cache scope and reads the data again. A completed revocation preserves unrelated checks.

For a small WebDAV MOVE plan with a single worker and verification reuse disabled, the worker can prepare the local journal files for up to 32 known keys in one group. Larger plans and shared assignments continue to create these files on demand. Preparation does not start a remote write. The worker still records each attempt and checks the final bytes before reporting publication.

WebDAV MOVE also requires the local record for each staged descriptor. If the worker stops after the server moves the object but before it replies, the next publication attempt checks the recorded operation and reads the final object. When the bytes match, it marks the attempt as published without moving the same descriptor again.

A worker defers publication while any part assigned to it is unfinished. When verification reuse is enabled, an object may also qualify if the worker has checked its exact descriptor and the observation is still current. This scheduling decision preserves partial progress. Publication still checks the evidence and its original age.

After a missing-part response the worker estimates the time to record a new claim separately from the time to read and upload a part. A claim already confirmed for the current batch and slot costs no additional request. A late attempt can wait for the next eligible slot. The worker then tries once under the new deadline even if earlier delays predicted a longer wait. A slot change during a journal flush causes the worker to check its new assignment before publication.

Completed immutable parts remain completed when assignment slots rotate. If a publication read discovers an absent part, only that part loses its local completion mark. Other verified progress survives. This prevents a slow executor from repeatedly restarting its completed prefix while preserving full publication checks. A delayed-slot test also physically removes an acknowledged fixture part and requires its independent reupload before recovery.

When an iteration makes no local progress, the worker increases its polling interval from the active 50ms cadence up to one second. Persisted part progress, successful publication and a new assignment round reset that interval. The wait ends by the next slot boundary and is interrupted by cancellation or the plan deadline. The source pin remains held while peers or publication are missing. Every completion still requires the same full target readback; this polling bound does not accept the separate throughput profile.

A part can become durable as its slot expires before the local acknowledgment is saved. Final verification requires the exact planned blob descriptors, then reconciles recorded part completion in the same transaction as the receipt. This resolves uncertain local acknowledgments without inventing submitted-byte counts. A valid target object cannot certify a different planned part map.

Workers upload and verify physical parts first, then seal immutable logical-object descriptors. Publication verifies **all** dependencies against the signed generation catalog, uploads that catalog and finally creates the per-generation complete marker. Each external target has its own closure and readiness; success elsewhere does not make this target complete. A complete marker is a hint, never proof by itself. `Catalog` validates the marker/catalog binding, while `Recover` fetches and validates every dependency. Worker completion defaults to the same full readback; explicit owner policy can use [original-age evidence](readback-reuse.md) for unchanged immutable objects. A false acknowledgment, truncated object or forged marker cannot create a verified complete replica.

Old generations and shared chunks remain immutable. A later version uploads missing ciphertext parts, while both versions remain recoverable. This is reuse of G1's chunked version format, not encryption of the whole original file as one object. No mutable `latest` pointer or listing is needed. Recovery needs a selected generation ID, public generation trust, target read credentials and the owner's file-kit key for final plaintext restoration. A retained recovery inventory must supply the IDs/keys; discovery and key escrow are separate work.

The AT-16 fixture [`TestExternalRecoveryUsesSignedNamesDespiteIncompleteListings`](../../internal/upload/listing_linux_test.go) serves an S3 ListObjectsV2 response with HTTP 200 and a truncated empty page, and a WebDAV PROPFIND response with HTTP 207 and only the collection. Both omit the earlier complete generation. The test requires publication and recovery to use the names from signed catalogs. It expects an absent dependency to block the new completion marker and leave the earlier generation recoverable. Once the missing object is present, it compares the bytes restored independently from both generations. AT-16 still requires capability and failure checks on each configured endpoint.

Minimal library sequence, using the admitted resources supplied by the caller:

1. Open complete G2 source replicas. Construct `storage.Profile`, including `Namespace = storage.Hash([]byte(domain + "/" + repository))`, endpoint, region where applicable and verified capability limits.
2. On the planner, call `upload.Build(ctx, source, generationID, plan, plannerKey)`. Supply `Format`, a fresh opaque `Operation`, profile, explicit placement, worker public keys/identities and timing. The function fills catalog/dependencies and signs the plan. Deliver the returned bytes and pinned public `upload.Authority` to each eligible worker; credentials and worker private keys travel separately.
3. Each worker calls `storage.New(profile, credentials, roots)` and `upload.Open(existingAbsoluteJournalDir, rawPlan, workerID, authority, true)`, then `journal.Run(ctx, source, backend, workerPrivateKey)`. Use `false` to reopen an initialized journal. The caller must provide a persistent directory with the documented G2 filesystem semantics and keep it on the admitted data volume. Close the backend when finished.
4. For recovery, open an empty G2 destination with the pinned public trust and call `backend.Recover(ctx, generationID, destination)`. Then export/restore the selected G1 file kit using the existing [generation API](generation-replicas.md). Recovery does not require the planner, original worker journals or other nodes.

Plans are limited to 16 MiB, 32768 distinct physical parts and 32 workers; journal state is limited to 8 MiB. Slots are 500 ms to 5 minutes. These are fail-closed prototype limits, not large-history acceptance. The APIs are internal and may change before a versioned product contract. Errors distinguish denied policy/credentials, conflicts, capacity, integrity, unsupported capability and retryable unavailability; cancellation/deadline errors remain visible. Error handling must not disable verification or release pins after failed work.

The diagnostic probe is reused across retries and process restarts. Existing probes verify conflict rejection and readback, but do not prove permission to create a new object, account ACLs or physical durability. Each payload still requires its own verified upload/readback. Older random probe objects are preserved; this change performs no remote cleanup.

### Local read cost when rebuilding a replica

When `Backend.Recover` rebuilds consecutive generations into one local
replica, each recovery checks local object type and length to plan downloads.
It fetches only missing objects. Before publishing, the receiver reads and
verifies the entire required set under its lock, including objects already
present after a restart. A same-length local corruption can be found after
other objects have been downloaded. It blocks publication and requires a
separate repair. Recovery never replaces it silently.

For an unchanged generation, the receiver still verifies the remote
checkpoint and reads each local payload once. The receiver needs no second
local read of the existing payload to plan that operation. Ordinary peer
reception keeps its own admission checks. `TestRecoveryReadsExistingPayloadOnceBeforePublication`
counts local file reads, and `TestExternalRecoverReusesVerifiedPayloadAcrossGenerations`
checks transfer of the corresponding parts for both protocols. These small
fixtures do not estimate elapsed time on a production volume.

## List retained generations for a target

Use the current worker bootstrap and opaque identifiers from the signed policy.

```sh
outpost worker-external-pins --bootstrap FILE --domain DOMAIN_ID --target TARGET_ID
```

The `outpost-external-pins-1` response is scoped to the node, domain, repository, epoch, target and configuration revision. It lists each generation once, in sorted order. The worker checks the signed plan and local publication receipts for that target independently of the local replica's retention window. Local retirement does not release an external pin. This read requires an active route and makes no network requests to the target.

`OBSERVED` describes the publication evidence retained here. `UNKNOWN` means the records are absent or incomplete. Keep all previously protected generations, even when the response contains an empty list. A missing lock, changed receipt or damaged plan can leave a verified subset. A revoked route or changed configuration can fail the query. Neither state proves the online availability of a copy, gives a complete inventory of another worker or permits deletion. The external profiles retain their no-delete restriction.

## Independent external recovery

Keep a private `outpost-external-recovery-1` JSON file with `format`, `target` (the expected profile ID), `profile` (the exact storage profile), `credentialFile` (an absolute path to read-only credentials) and optional `caFile` (an absolute path to trusted PEM roots). The credential file uses `access`, `secret`, `expiresUnix` and optional `sessionToken` for S3-compatible access. Keep the recovery owner kit and public generation trust separately. The external namespace must match that trust.

```sh
outpost restore-external --bootstrap /private/external-reader.json \
  --key /private/recovery-owner.json --trust /private/generation-trust.json \
  --generation EXPECTED_CHECKPOINT --version EXPECTED_VERSION \
  --output /recovery/new-output
```

Omit both `--version` and `--input` to restore the selected generation. For a narrower restore, use either `--version ID` or `--input FILE` with the [replica selection format](product-development.md). Empty or repeated selectors, an unsafe directory, an empty JSON selection such as `{}` and conflicting selectors return `INVALID_ARGUMENT` (exit 2) before any storage request. The `audit-external` command checks the whole generation and rejects both selectors.

The output must be a new directory under an existing parent. The command opens the exact complete marker and verifies the signed catalog, then reads the selected immutable dependencies. It publishes the restored tree atomically after validating and decrypting the selected content. It streams objects directly from the target and needs no source, control service, other worker or temporary ciphertext replica.

A successful selection proves the restored versions match the specified checkpoint. Directory selection reads the candidate file metadata to resolve paths. An explicit version selects its metadata directly. Missing or corrupt required data prevents publication. Other versions and current target health require their own evidence. The CLI receipt contains opaque identities and restored counts.

## Verify an external generation

```sh
outpost audit-external --bootstrap /private/external-reader.json \
  --trust /private/generation-trust.json --generation EXPECTED_CHECKPOINT \
  --output /private/new-external-audit.json
```

The audit uses the same read-only profile and public trust. It verifies the exact marker, signed catalog and every ciphertext dependency with fresh reads. `VERIFIED_CIPHERTEXT` means the complete closure was checked. If a dependency cannot be verified, the audit stops and returns a failure status. A private report records the original time window, verified count and first failed stage. The expected count is unknown until the catalog is authenticated. The outcome distinguishes missing content, invalid content, denied access, cancellation and an unavailable target.

The optional `--output` saves that typed report even when the verification fails. Choose a new path. The output excludes private names, credentials and remote diagnostic text. The audit grants no repair authority. Verify plaintext by restoring with the owner kit.

### Resume an audit of a retained upload

For a retained complete upload, the stopped worker can reopen a verification window from its queue. Use a private `outpost-worker-external-audit-1` JSON file containing `format`, a fresh opaque 64-character hexadecimal `window` and `maxAgeSeconds` from 1 to 31622400. Use the existing enrolled worker bootstrap and original upload operation ID.

```sh
outpost worker-external-audit-init --bootstrap /private/worker.json \
  --operation UPLOAD_ID --input /private/window.json
outpost worker-external-audit --bootstrap /private/worker.json \
  --operation UPLOAD_ID --input /private/window.json
```

Initialize once. The second command resumes the exact same window with its durable partial hash progress. A missing or changed scope prevents resumption. Both commands require the exclusive worker lease, current placement, the original complete queue receipt and the admitted local volume. Audit progress uses the telemetry allowance and remote reads stop on observed policy withdrawal. The report's `observedUnix` is the oldest supporting read. `finishedUnix` is the end of this invocation. A new window reads the data again. The original upload receipt remains historical.

### Schedule external verification

The owner can set `externalAuditIntervalSeconds` from 2 to 2592000 in a signed domain policy. Omit the field or set it to zero to disable scheduling. The worker checks the latest locally recorded complete generation and each admitted target for which it has a complete upload receipt. Audits use available worker slots after ordinary jobs and share the existing target request and link limits.

Set `externalAuditGenerations` from 1 to 16 to verify that many of the newest locally retained complete generations. The default is one. Older generations receive read-only verification by default. Narrowing the window retains earlier observations. The local status command still accepts a retained upload operation. [Reporting older results](management-api.md) and repairing older copies each require separate approval.

A scheduled audit starts under a specific signed policy revision. Its final observation is committed only while that revision and the operation's controls still authorize the audit. A response that arrives after policy replacement leaves the earlier observation available, including when the response says a part is missing.

The schedule retains one window identity for the same upload operation and interval. A completed cycle waits the interval before the next pass. Its supporting evidence expires before that pass, so the next cycle reads the ciphertext again. Interrupted work can resume within the same age limit. The latest scheduled outcome uses the telemetry allocation. Scope changes retain old records, and a full allocation can prevent new audit evidence.

```sh
outpost worker-external-audit-status --bootstrap /private/worker.json --operation UPLOAD_ID
```

The status command reads local evidence only. A successful audit whose oldest supporting read has aged beyond the interval is reported as `STALE`. A missing or invalid dependency changes the scheduled observation without modifying the original upload receipt.

### Pause a worker upload

Check the worker's applied state. A pause requested at the controller may still be in transit. Once the worker records a new control revision or accepts a new policy, an older attempt that next asks to write must stop. Requests already admitted can still finish. After resuming, let the worker reconcile the existing plan and target. A temporary object, a sent part or a pending marker alone cannot prove a complete copy. See [upload admission](upload-queue.md) for the exact boundary.

### Enable repair of missing parts

The signed domain field `externalRepairGenerations` limits repair to the newest locally retained complete generations. With repair enabled, zero or omission selects only the latest. An explicit count from 1 to 16 requires `externalRepairMissing` and cannot exceed the audit window. For example, audit four generations and repair the newest two by setting `externalAuditGenerations` to 4 and `externalRepairGenerations` to 2. Upgrade policy readers and workers before signing the new field. To return to the default, omit the field in a newer signed revision.

The worker checks for conflicts and rechecks the authorized window on admission, on restart, before launch and before each outgoing repair PUT or MOVE. A saved observation does not extend permission. An unavailable inventory defers the decision and preserves prior blocks and retry deadlines. A confirmed withdrawal changes the job to `WITHDRAWN`. A policy change can cancel an attempt while an already sent request still needs readback.

When a full read after repair finds a different missing part, a single-job queue saves the retry deadline and yields its slot. A separate observation authorizes the next repair. The first job can finish only after a fresh full read succeeds. Preserve the original receipts and verify independent recovery from each affected generation.

Set `externalRepairMissing` in the signed domain policy and `allowMissingRepair` in the exact active planner delegation. Both flags must be true, and the schedule must be active. The worker persists a confirmed missing part before admitting a separate repair operation. Restart can replay the same observation within the schedule interval. Use `worker-external-audit-status` to see the observation and `worker-status` to track the repair job.

Before a repair attempt can write even a probe, the worker confirms that the part is missing, verifies the completion marker and catalog, and checks the current descriptor of every object that uses this part against the retained plan. A missing, malformed or conflicting descriptor stops the attempt before any target write. If the queue shows `BLOCKED`, restore the original descriptor and explicitly retry the operation with `worker-retry` while its authorization remains valid.

The worker can create the missing part from its complete local copy and publishes a new receipt only after fresh verification of the full target closure. Each additional missing part needs its own observation. A missing marker or descriptor, unavailable target or corrupt bytes do not authorize automatic writes. The original marker and upload receipt are retained.

## Repair a selected external copy

Build a fresh plan from a retained healthy holder's materialized ciphertext. The planner needs its private signing key, public generation trust and a private `outpost-upload-plan-request-1` JSON document. The document contains `format`, the expected public `planner` key and a `plan` template in `outpost-external-plan-1` format. Set the new `operationId`, exact `profile`, `allowExternal`, `allowedClasses`, eligible `workers` and the signed `startMillis`, `expiresUnix` and `slotMillis`. The builder supplies the catalog, blob map and signature.

```sh
outpost upload-plan-build --key /private/upload-planner.json \
  --trust /private/generation-trust.json --store /recovery/materialized-holder \
  --generation EXPECTED_CHECKPOINT --input /private/plan-request.json \
  --output /private/new-signed-plan.json
```

The command reads the selected signed catalog from `catalogs` and the ciphertext needed to describe multipart objects from `objects`. Keep these files private. It needs no mutable replica index or remote credentials. The plan binds exact object references. The worker checks that it holds a complete admitted source before execution.

The owner admits the signed plan as a fresh `upload` job in the current configuration. Use fresh target readback for repair by setting `cloudReadbackMaxAgeSeconds` to zero. Missing immutable data can be added with the existing create-only writes and checked again. A conflicting canonical object blocks completion and keeps its bytes. To replace that copy, authorize a separately provisioned target profile and verify independent restoration there before considering retirement. Original receipts retain their operation and observation time.

## Evidence and remaining costs

### Independent accounts in AT-14

`TestThreeIndependentAccountsAndRestrictedHolder` runs the same 3 MiB
upload through one and then three processes on each controlled S3-compatible
and WebDAV target. Each authenticated account has its own 192 KiB/s limit
for accepting physical parts. The target charges the body after receiving
it and before writing it. The limit has no initial burst. Each measurement
includes process startup, publication, readback and exit. It excludes
waiting for the signed start time and preparing the local replicas.

For each protocol `GO_CHECK_REPORT.accountUpload` records the same completed
part set in both runs, measured by part count and bytes. The test checks each
part against its signed assignment. `threeActiveNS` counts overlapping
charged time for three successful distinct writes. It excludes extra disk
and scheduling delays. The three processes must deliver at least 1.5 times
the single process throughput **and** at least 1.5 times the configured
one-account ceiling. This tests independent account limits on a shared
runner. It does not measure three physical network paths.

The `usage` array lists the single worker followed by the three parallel
workers, in assignment order, for the first generation. Each entry reports
wall time from process start through its own wait (`elapsedNS`), user and
system CPU time (`userUS` and `systemUS`) and peak resident memory
(`peakRSSKiB`). A worker must fit within its run. CPU time can exceed wall
time when threads run in parallel.

The report checks that the parts can hold the stated bytes at 64 KiB per
part. It calculates how many whole bytes each account could accept while
its process ran, then adds the three capacities. All three workers must
cover the entire reported overlap. The overlap also consumes three accounts'
worth of charged time, allowing for the target rounding each part's delay
up to a whole nanosecond.

The scale test records the same four measurements next to each worker's
HTTP counts. The report keeps three entries in `workerUsage` for each
protocol and phase. Compare these with the corresponding worker's requests
and bytes. The workers can reach their memory peaks at different times.
Use the test cgroup to measure their combined peak with the parent process.

For each phase, add the four `activeNS` buckets, including time with zero
writers. This gives the exact interval from just before launching the workers
until they have all exited. Each worker's elapsed time must fit that interval.
The surrounding phase includes setup and its duration rounds to microseconds.

A, B and D may upload. C obtains both complete generations locally from A,
has no account and must be denied before journal creation or any HTTP
request on each of the three plans. The test reopens C and verifies its
history, then removes all source replicas before independently restoring
both versions from the external target. The A-to-C copy in this experiment
is local. Peer routing has its own tests.

Run `go test -count=1 ./...` and `go vet ./...` in the admitted Linux test environment. Point `TMPDIR` and `OUTPOST_TEST_ROOT` to its data volume; executable Go scratch may use a separate bounded tmpfs. The tests use ephemeral credentials, real loopback TLS and disk-backed independent S3-signature/WebDAV authentication handlers. No real storage account is contacted.

The 3 MiB fixture creates 52 physical parts, launches three actual worker processes, checks simultaneous uploads from distinct identities and verifies immutable duplicate handling. A separate case sends real SIGKILL during a part PUT, waits for survivors to complete, and restarts the killed process from its journal. Two generations restore independently with matching bytes, modes and hardlinks after source replicas are removed. Tests also inject missing parts, a forged complete marker, false success responses, lost replies after durable writes, corruption, truncation, quota errors, throttling including an overflowing retry hint, expired credentials/plans, wrong identities, policy exclusions, invalid TLS and redirects.

After the cut, the test requires a surviving worker to write the interrupted part and checks that every durable part write precedes the single publication. It compares all recorded part, blob and completion keys and their SHA-256 digests before and after restart. These reads take place outside the ten-second completion window.

The fixture compares one and three workers with an injected 40 ms delay per part, logging elapsed times and the ratio. This establishes a controlled concurrency scenario; it does not certify real network throughput or the AT-14 infrastructure target. See the [G3 requirement-to-check trace](../g3-trace.json) for the precise tested subsets and open work.

Unsplit planning uses signed references; multipart planning reads uncached objects. Each upload attempt binds and pins the exact recorded complete source catalog, verifies payload when read and checks evidence for the full target closure before completion. The default reads all target payload; optional owner-controlled reuse is reported with its original age. A separate source scrub checks current source integrity. These reads can dominate cost, and the large-file delta-bandwidth target remains open.

Journal `SubmittedBytes` counts part payloads passed to upload attempts. The worker also measures HTTP body traffic for each attempt, including retries and verification reads. [Telemetry](telemetry.md#external-upload-attempts) explains the counters and their coverage.

Full network and cost accounting, real endpoint limits and ACLs, low-memory and large-history profiles, long partitions, power loss and heavy G1-G3 tests remain open. [Deployment holds](roadmap.md) require their own acceptance evidence.

## Controlled latency profile

The opt-in `OUTPOST_UPLOAD_LATENCY_PROFILE=1` profile requires the admitted `OUTPOST_TEST_ROOT`, uses the same 3 MiB input and three independent worker processes, and fixes the part delay at150ms before execution. It checks a speedup of at least1.5 with a 120-second child timeout and a 110000 ms assignment slot for both comparison arms. Earlier 180000 ms profiles describe historical runs. The default40ms regression remains separate.

`TestThreeProcessesAndIndependentCloudRecovery` remains the original control. `TestBalancedThreeProcessesAndIndependentCloudRecovery` measures `balanced-v1` separately using the same input size, delays, timeouts, assignment slot and verification steps. Both tests require at least 1.5x speedup in the 150 ms profile for each protocol. Report each result separately. Earlier measurements, including failed runs, remain evidence for the original control only.

The [process measurements](../g3-assignment-evidence.json) for commit `4738291` include all eight protocol and delay combinations. For the 150 ms profile, the original assignment reached 1.588× for S3 and 1.578× for WebDAV. Balanced assignment reached 1.998× and 1.798× respectively, with 17 or 18 of 52 parts per worker. The three successful write intervals overlapped for 3.82 s on S3 and 4.08 s on WebDAV. In the 40 ms control the original assignment reached 1.437× and 1.242×. The threshold applies to the 150 ms profile.

Across six process interruption cases with one-second slots, the first replacement PUT reached the target within 4.79 s. Both surviving processes exited successfully within 8.85 s. All processes shared a CPU quota and one filesystem. These results cover the isolated profile. Acceptance on independent routes and configured storage still requires separate measurements.

The [full measurement receipt](../g3-latency-evidence.json) preserves all six samples, including the original failures. The earlier quiet-HDD control also failed the combined threshold. The original control measured a speedup of 1.625057 for S3-compatible storage and 1.602296 for WebDAV with the uploader from `597fb53` (measurement tree `dee1677`). With a 500 ms slot and a 12 s deadline, rotation took 9.167 s and lost-part recovery took 9.402 s. The separate default 40 ms checks restored both versions. The [checkpoint receipt](../upload-checkpoints-evidence.json) records the historical inputs and log hashes.

The check retains request counts, part-write span, child CPU and cgroup CPU/I/O/pressure counters. Three distinct concurrent upload actors, immutable writes once, false-marker refusal and independent old/new restoration remain mandatory. Earlier failed samples, the first batching attempt's rotation failure and the full short-deadline HDD regression failures remain recorded as failures. Shared HDD/CPU resources do not establish the absence of a common bottleneck required by section20, and this bounded PASS does not accept real AT-14 infrastructure or full G3.

Each comparison checks that both runs committed the same physical part keys and sizes. The server must authenticate the worker assigned by the signed plan for the first slot. Catalog parts belong to the worker assigned to publication. A part interval starts after the server has received the body and ends after it has synced the containing directory. The interval includes the artificial delay. The test records the number and bytes of successful parts by worker in plan order and elapsed nanoseconds with zero, one, two or three distinct workers writing parts. The zero-worker interval can include setup, other requests and verification.

Three different workers must overlap for a positive duration on distinct successful writes. Touching intervals, simultaneous requests by one worker and failed writes cannot establish this. In the latency profile the test also samples the process group immediately before the three-worker run to separate setup costs. The speedup threshold still uses the elapsed time from starting the workers through their completion. Earlier measurements have no breakdown by simultaneous successful writes.

## Upload claims and checkpoints

[Bounded signed claims and journal checkpoints](upload-checkpoints.md) reduce repeated local and remote metadata writes while preserving actual readback, original network leases, crash recovery and full-generation publication.

[Whole-operation windows](operation-windows.md) separate explicitly owner-admitted large-generation execution from unchanged short HTTP/claim limits. Default configuration and retained legacy queues preserve their original bounds.

The opt-in [full-generation external scale harness](full-external-scale.md) uses three physical local copies and three upload processes per phase. It requires a bounded rehearsal, a completed full-size run and fresh standalone consumers. The [100 GiB receipt](../full-external-100gib-evidence.json) from `d942291` used cumulative `actors` and `peak` per target. To check AT-14 on a new run, retain the successful-write intervals for each phase. Only `base` requires overlap among all three workers.
