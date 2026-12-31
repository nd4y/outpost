# Source ingress protocol

[Русский](../ru/source-ingress.md)

This development contract extends [peer transfer](peer-transfer.md). Source scheduling and provider acceptance remain required. The receiver gets ciphertext and technical IDs only; paths, labels and decryption keys stay in the trusted source profile.

## Authority and admission

The owner signs `outpost-ingress-authority-1`: tenant, opaque profile digest, source/receiver certificate identities, revision, validity, generation trust and byte/object limits. The writer signs `outpost-capture-intent-1`: the exact authority digest, operation, participants, domain/repository/epoch, sequence/parent, policy, snapshot observation time and bounded validity/limits. Intents cannot expand authority. Configuration, writer, maintenance and node keys are distinct.

Worker integration requires the exact capability in current signed configuration, an explicit push edge, a trusted source and an assigned receiver. Category alone grants nothing. Withdrawal cancels and joins requests before replacement. Changing a grant must not silently rebind pending data; reauthorization requires a separate recovery procedure.

TLS 1.3 mutual authentication verifies CA, hostname, public-key identity and current certificate validity. Requests carry `Outpost-Authority`. No redirects, proxies, query or encoded paths. Prefix: `/v1/tenants/{tenant}/domains/{domain}/captures/{operation}`; components are opaque IDs.

| Method/suffix           | Request                                       | Result                                                    |
| ----------------------- | --------------------------------------------- | --------------------------------------------------------- |
| PUT `intent`            | Canonical signed intent, at most 16 KiB       | Exact operation/sequence after durable admission          |
| PUT `objects/{id}`      | Ciphertext and `Outpost-Bytes`, at most 8 MiB | Immutable fsynced acceptance followed by client readback  |
| GET/HEAD `objects/{id}` | Exact length                                  | Scoped bytes / presence-length hint                       |
| PUT `catalog`           | Signed closure, at most 8 MiB                 | 202 bounded verification progress or 200 complete receipt |
| GET `catalog`           | None                                          | Exact published catalog before acknowledgement            |
| PUT `ack`               | Exact saved receipt, at most 4 KiB            | Bounded cleanup progress, not a new verification          |

One capture occupies a receiver's domain slot. Its durable fence prevents replay or displacement. After an acknowledged capture, the next one advances the sequence by one and names the acknowledged parent. After [retirement before sealing](source-settlement.md#retire-an-admitted-capture-before-sealing), a fresh intent can reuse the uncommitted sequence and its exact predecessor. Reusing the compact slot preserves replica history. Admission and slot-replacement crashes resume from the persisted fence. Initial catch-up requires an available valid parent.

## Publication and acknowledgement

The source-side capture-progress contract uses a private append-only encrypted log bound to domain, file, operation, source identity and capture options. A record names only packs already durably accepted by the receiver. Records carry sequence and previous-record digest; authenticated complete-record corruption stops resume, while an incomplete final record may be removed and its pack retried. Resume may reread source bytes while reusing accepted encrypted blocks. This local log is not a recovery kit, a complete generation or permission to release a snapshot. Provider/job integration and source-read costs need separate acceptance.

The receiver saves each verified file's identity and modification stamps. Publication requires all dependencies, unchanged stamps and valid signed lineage. A fresh scrub still rereads every byte to detect later damage.

During an unfinished capture, the receiver can group local checks if it has pinned the exact parent named in the signed intent. Each reference must match the parent's object ID and size and have no staged copy. The receiver reads and hashes the local ciphertext. A missing or corrupt object fails the step without fetching a replacement. A `PUT catalog` step stops when the next pending reference switches between parent reads and new objects.

- Ordinary HTTPS handles up to 256 objects totaling at most 8 MiB per step. A step that only reads the pinned parent can instead check up to eight objects totaling at most 64 MiB. The two limits cannot be combined.
- With staging enabled, a step materializes at most one object of up to 8 MiB or checks up to eight parent objects totaling at most 64 MiB.

Direct `FinishBatch` calls keep the caller's limits. Acknowledgement cleanup and [peer verification limits](verification-windows.md) are unchanged. See [catalog publication](catalog-publication.md) for the boundary and recovery tests.

A receipt identifies operation, ingress, tenant/domain, generation, new bytes/objects and original verification time. Lost replies preserve that time. After the receipt is durable, an exact retry checks the existing publication and returns the stored receipt without rewriting the completed session solely to repeat it. Advances of the clock fence still persist. The client confirms the exact published catalog. Body counters include attempted sends and reads; they are not TCP/TLS wire counters. A compromised receiver can lie about persistence, so report verification level and observation age.

Before acknowledging, the source must durably save its verified receipt/checkpoint, satisfy its copy threshold and finish provider release. Acknowledgement persists first, then releases only its own pins and removes its accepted staged copies in bounded steps. Retry the identical acknowledgement after a lost response. Acknowledged operations cannot accept or expose payload; replica recovery remains available. Retirement needs separate signed maintenance authority.

A completed operation can acknowledge its exact original receipt after its capture intent expires. The cleanup-only client cannot begin or access payload. Registry routing still requires current owner authority and current worker placement/TLS; expiry does not renew those grants. Reopening cleanup cannot initialize a slot. An incomplete operation cannot use this path.

If a receiver loses its bound volume, the ingress API returns HTTP 503 even when the underlying error reports a missing volume marker. HTTP 404 describes a missing object on an available volume. A durable replica alone cannot acknowledge the capture while the receipt is missing. Recover the original volume and reopen the worker before retrying the same operation. The existing permission and placement checks still apply.

403 means denied authority; 404 absent scoped object; 409 operation/lineage conflict; 412 incomplete data; 429 request capacity; 503 temporary unavailability; 507 storage admission refused. None permits a broader route. Expiry/rollback preserve retained data. Unknown files are never removed; interrupted temporary files need explicit owned-file reconciliation.

The [expired-operation settlement workflow](source-settlement.md) retrieves only an already durable original receipt under fresh owner permission and current receiver policy. It preserves original verification age and the independent-copy threshold. Missing receipt or expired observation permission remains pending; an immutable write intent is never renewed by settlement.

The [receiver renewal workflow](receiver-renewal.md) admits a fresh same-scope grant in the existing registry after explicit quiescent maintenance. It preserves historical receipts and generations, fences previous readers and uses the current receiver policy and disk budget.

[Missing receipt recovery](receipt-recovery.md) uses separate fresh owner permission and current receiver policy to reconstruct a receipt only from an already complete generation and unchanged original publication proof. It preserves the original verification age and signed audit; ordinary settlement remains a separate step. Operations with uncertain evidence and lost journals remain pending.

On a stopped receiver, `outpost worker-ingress-journal-enable --bootstrap FILE --domain ID --input SIGNED_AUTHORITY` enables an optional registry copy. Pass the exact original authority for the retained registry, or its exact current authority after a renewal. The receiver writes a node-signed registry copy, separate digest anchor and primary file in that order. This uses the existing admitted volume and quota. Update the receiver executable before enabling the option.

`outpost worker-ingress-journal-recover --bootstrap FILE --domain ID --input SIGNED_AUTHORITY` verifies the copy, original authority and the retained session before restoring the missing registry. An interrupted write can continue from its exact live predecessor and an observed eligible slot. A stale signed copy or unavailable session keeps recovery blocked. The command preserves original intents, authority history and receipt times. It opens no listener and creates no session or publication. The copy and anchor share the receiver volume. Complete runtime loss requires independent recovery evidence.

The AT-22 receiver test checks the complete generation and compares the catalog bytes after journal recovery. Repeating the final request must return the original receipt. The test repeats the integrity check after recovering the renewed authority. Separate tests check receipt replay after a catalog conflict and recovery when the volume disappears before the receipt is saved.

## Continuing verification without resending the catalog

After the receiver has durably saved a valid catalog and returns 202, it may return `Outpost-Catalog-Resume` containing that catalog's exact SHA-256. The source accepts one hint only when it equals its own signed catalog digest and the returned progress passes the existing checks. A later `PUT catalog` may then have an empty body and the same header. The receiver reads only that operation's saved candidate and still runs the original signature, intent, dependency, bounded verification, publication and receipt checks. The header grants no new authority and does not renew an expiry or verification time.

A missing candidate, changed digest, multiple request hints or a simultaneous body and hint fail. TLS identity, current policy, operation scope and deadlines apply before continuation. Closing and reopening the session preserves the candidate. A client restart can resend the original signed bytes; the hint is an in-memory optimization. After a failed continuation request the client forgets its hint, returns the error and leaves any retry to its caller.

The catalog, JSON replies and durable state formats are unchanged. An older server advertises no hint, so the source continues sending the full catalog. An older client may ignore the header and keep the original full-body requests. A different or ambiguous response hint is ignored. The small TLS regressions force multiple verification batches and check body-byte accounting, reopen, legacy requests and rejected scope substitutions. These checks do not accept the 100 GiB integrated traffic target.

A receiver can retain one unfinished verification checkpoint in memory for the whole process, up to 4 MiB of JSON and 16,384 objects. A later batch on the same open replica still opens and reads the file and checks its identity before and after the read. Matching bytes, generation, trust and verification window allow the receiver to reuse the decoded entries once. It still checks the references, timestamps and object identities, writes each durable checkpoint and verifies the entire set before publication. A different writer, process restart or cache eviction can require a full decode. The saved file remains authoritative.

## AT-10 interruption checks

- `TestSourcePairedReusesCompanionAfterInterruptedForwarding` interrupts both the early transfer from B to A and admission to A's retry queue. Only B has the staged object. The source reopens the same capture and A imports the bytes from B. Both holders return the original ciphertext. The source sent the object once and neither holder advertises a full generation.
- `TestReplicaSIGKILLMissingDependencyBlocksPublication` stops the replica process after verification and before publishing the new generation. With one part missing on restart, only the previous generation is visible. Reading the new catalog and exporting its kit both fail. Replacing the part and verifying its bytes completes publication. The test reopens the index and checks both versions and the exported kit.
- `TestSourceSealedReceiverReplacementAndReclaimsSlot` holds back the replacement receiver's final catalog reply and refuses its receipt lookup. The replacement already has a verified generation. The source keeps the snapshot and has no checkpoint even after a restart. Once the receipt is available, the checkpoint must include the same receipt and its original verification time.

## Bounded acceptance and scale profile

`TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable` switches the producer pointer from signed export 11 to 12 after the only eligible receiver returns 503 during capture. Across two restarts, the agent must retain export 11, its operation and recorded file, keep the previous generation recoverable, and complete generation 2 from export 11 once the receiver returns. `PREPARED_ACTIVE_INGRESS_OUTAGE` reports three byte-checked restores and sampled cache charges. This small fixture measures neither physical peak disk use nor snapshot growth.

The [execution receipt](../source-ingress-evidence.json) distinguishes the catalog optimization, expiry regressions and a physical 128 MiB source rehearsal from full 100 GiB acceptance. The small TLS fixture sends a full catalog once across three verification requests; the original implementation sent it three times. Independent signed fixtures may differ in catalog length. Legacy-client/server paths, malformed progress, exact-scope substitutions, actual expiry, reopening and original-age complete retries have separate assertions.

The scale test is opt-in: `TestSourceIngressScaleAndOfflineMaterializedReplica` accepts only 128 MiB and 100 GiB. Run 128 MiB first. Select the exact built fixture executable, distribution manifest and admitted HDD filesystem identity through the `OUTPOST_INGRESS_*`, `OUTPOST_RECOVERY_DISTRIBUTION` and `OUTPOST_RECOVERY_MANIFEST_SHA256` inputs declared in the test. The runner must also verify the host mount, pinned artifacts, free space and resource limits. Its conservative admission reserves 20 percent plus the planned overlapping copies. The source runtime has a 2 GiB quota; the test does not keep another complete source repository there.

The scenario measures received object bodies separately from other PUT bodies. Encrypted descriptor roots and parts are metadata; unchanged-file capture must transfer zero file payload, while metadata may change. An 8 MiB replacement must stay within 128 MiB of combined new object and other PUT bodies. Counters are not physical wire traffic. Both complete replica generations are restored with the selected standalone reader after removing the original source, runtime and operational private keys and closing the receiver. Separate fresh consumers use only copied immutable objects/catalogs, the owner kit and new output; no replica state index or network is available. The 128 MiB result does not accept the 100 GiB target.

For both 128 MiB and 100 GiB, the isolated [AT-03 test](source-ingress-scale.md#at-03) checks that the signed grant and TLS certificates expire six days (518400 seconds) after issuance. For a 138-hour test window, that leaves six hours of margin. The ordinary scale test keeps its 48-hour lifetime. Product policy, timeouts, quotas and acceptance thresholds are unchanged.

Expiry regression fixtures use a nonempty 32 KiB file and a 30-second signed test grant to allow preparation on a constrained HDD with race detection. They wait for the actual signed expiry before checking denied payload access and the separately authorized historical operation. Product TTL policy, request timeouts and authority validation are unchanged. A shorter five-second fixture reproduced preparation failures on both the original and changed implementation; reducing data alone was insufficient.

The [composed 100 GiB receipt](source-ingress-scale.md) separately accepts retained captures and four fresh full offline restores, preserving the failed original drivers and export wrapper. It does not turn the 128 MiB rehearsal into scale proof or accept the other full topologies.
