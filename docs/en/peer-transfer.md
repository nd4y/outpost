# G3 peer transfer and complete publication candidate

[Русский](../ru/peer-transfer.md)

The [bounded verification-window contract](verification-windows.md) specifies the compatible HTTPS extension and original-time receipts for resumable verification.

Status: bounded Linux library candidate in `internal/peer`, built on the [G2 replica](generation-replicas.md). It transfers real encrypted file kits over mutually authenticated HTTPS. Full G3, distributed external upload, large-file bandwidth and operational acceptance remain **NOT_VERIFIED**. No worker daemon, live certificates or network configuration are installed by this change.
When an older retirement record cannot establish a sequence, an incoming historical PUSH returns HTTP 409. A local PULL reports the equivalent migration requirement. The worker blocks that job as `CONFLICT` in both cases. This job status alone does not establish a signed fork. An uncertain lease release remains retryable until its outcome is known.

A verified newer catalog uses HTTP 422 with exactly one `Outpost-Catalog-Status: UPGRADE_REQUIRED` header. The sender checks that marker only on a catalog operation. An ordinary HTTP 422 or ambiguous marker remains a protocol error. PUSH verifies the requested digest before inspecting the signed envelope. PULL verifies the digest before interpreting a successful response body. Neither path produces a new completion receipt or automatically retries the blocked worker job. See the [upgrade procedure](distribution.md).

A running holder rechecks its last accepted policy for every incoming request. An open TLS session or an existing transfer lease does not authorize another catalog or inventory read after withdrawal. See [policy changes on a running holder](worker-install.md).

The sending worker also checks its local policy before each outgoing peer request, including an explicit retry and remote lease release. The same check applies before requesting an inventory or repair list and before sending a signed observation. A previous acknowledgment or an unexpired lease does not authorize another request. A refusal at this point sends no request body and adds no submitted bytes.

For a dedicated recovery reader, the policy digest, reader role, controls and enrollment must still authorize each attempt. If the route changes while a lease request is outstanding, even the release may be refused. Retain the pending cleanup entry. Reconcile it with current authority before claiming release. Do not clear the journal or infer that the remote pin has gone. This check does not revoke a request already admitted or remove a copy.

## Local worker bandwidth

Set `peerReceiveBodyBytesPerSecond` and `peerSendBodyBytesPerSecond` in the worker's private `outpost-bootstrap-2` configuration. Each accepts an integer from 1048576 to 1073741824 bytes per second. Zero or omission leaves that direction unlimited by this feature. A configured peer or ingress rate below 1 MiB/s is unsupported. Reopen the worker with the updated bootstrap to change a rate.

Each direction shares one allowance across the worker's domains, listeners and outbound requests. It covers ciphertext and catalog bodies in direct push and pull, autonomous replication and repair, capture ingress, staging and relay. At a relay the incoming body consumes receive allowance once and the outgoing body consumes send allowance once. Control and lease requests continue to use their existing bounds. [External storage allowances](external-upload.md) and the [source process allowance](source-agent.md) are configured separately.

These are application HTTP body limits. Measure transport buffering, TLS framing and other traffic when planning a physical link. The rate is aggregate. At 1 MiB/s, one 8 MiB object uses about 8 seconds of body allowance and four such requests use about 32 seconds in the same direction. A maximum catalog also uses 8 MiB, plus request framing when it is sent for split coverage. Parallel requests have no guaranteed share. Waiting for allowance counts toward the signed attempt window of 100 to 300000 milliseconds and any earlier parent, certificate or authority deadline. A 30-second attempt has room for one maximum object at the floor, subject to other traffic and receiver I/O. Choose the rate, parallelism and attempt window together.

## Trust and routes

The retained-history recovery fixture explicitly sets the source file permissions before capture. Its metadata oracle therefore checks the same declared permissions under restrictive and ordinary process umasks. Restored aliases must still refer to one inode, and restored permission bits must match the captured source.

Each domain/repository/epoch uses an explicitly provisioned `Policy`, a CA-verified TLS certificate and pinned peer public-key identities (SHA-256 of the certificate SPKI). The policy defines the local class, allowed classes and concrete peer grants for push/pull with expiry. Trusted status grants no decryption key. An external S3-compatible or WebDAV target is not a peer.

The client accepts one explicit HTTPS origin. It validates the CA, hostname and pinned identity; it follows no redirects, ambient proxy settings, discovery or alternate routes. The server requires a verified client certificate, TLS 1.3 and an allowed peer/operation on every request. Grants and leaf certificates are checked for expiry, including reused connections. Requests are scoped to a domain; the replica's immutable public trust binds the repository, epoch and catalog author. A sender cannot supply a replacement author key or classify itself as trusted.

Policies and certificates are fixed for each constructed client/server. Provisioning, hot reload, owner-signed policy distribution, verification of live replication permissions, host firewall enforcement and revocation of already distributed ciphertext remain separate work. This candidate enforces configured edges at its own endpoints; it cannot make a compromised authorized holder obey transit policy.

### Inspect declared routes offline

```sh
outpost config-routes --input /private/signed-config.json \
  --trust /private/owner-public.json --node NODE_ID --domain DOMAIN_ID
```

The trust file contains the owner's independently obtained public key as a JSON `publicKey` field (base64). The command verifies the signature, intended node and validity period, then reports the signed document's SHA-256 and revision. It lists every holder in the selected domain, sorted by opaque ID, with a shortest declared path in data-flow order. On a pull edge, the receiving node dials the sender. A reachable local holder has no hops. An unreachable holder has `reachable: false` and no hops. The command also accepts an origin assigned only for transit.

The report describes one signed document. Keep it private with the configuration. The command opens no connections and leaves the applied worker configuration untouched.

### Compare two signed peer configurations

```sh
outpost config-route-compare --input /private/signed-config.json --node NODE_ID \
  --peer-config /private/signed-peer.json --peer PEER_ID \
  --trust /private/owner-public.json --domain DOMAIN_ID
```

Both documents must be active, addressed to the specified distinct nodes and signed by the same trusted owner. Each node must have a holder or transit role in the selected domain of its document. The report identifies each document by node, revision and SHA-256. It compares domain trust, allowed peer classes, holder and transit sets, directed peer edges, and the class and endpoint of each placed node. Array order, configuration revision and policies for external targets do not affect the comparison.

Check `consistent` and the `differences` array in the returned JSON. The command returns a report for valid documents that disagree and an error for invalid, expired or misaddressed input. Keep the report private. Check the configuration of each participating node and verify replication permissions, credentials and network access separately before deployment.

### Audit the signed topology for one domain

```sh
outpost config-route-audit --input /private/signed-reference.json --node REFERENCE_ID \
  --peer-configs /private/route-index.json --trust /private/owner-public.json --domain DOMAIN_ID
```

To identify one retained transfer, add `--generation ID`. Use the 64 lowercase hexadecimal digits of the SHA-256 of the exact signed catalog. The report echoes `generation` and derives `executorOperation` and `peerOperation` separately in each `replication` entry. The executor is the sender for PUSH and the receiver for PULL. A node without a rule contributes no operation. With matching rules both IDs agree. If rules differ, keep the IDs separate. Use the ID from the document under review in the [catalog size preview](management-api.md). The audit alone cannot prove retention, authorize a transfer or confirm delivery.

Create a private index with the absolute path to each available peer document. Omit the reference node, whose document is passed separately.

```json
{
  "format": "outpost-config-route-index-1",
  "peers": [{ "node": "PEER_ID", "config": "/private/signed-peer.json" }]
}
```

The signed reference defines the expected holders and transit nodes. Omitted documents appear in `missingPeers`. Each supplied document must be active, signed by the same owner and addressed to its listed node. Duplicate or unexpected nodes and invalid documents cause an error. The index is limited to 256 KiB and the signed documents together to 128 MiB.

A report with `complete: true` has every expected document. `consistent: true` also requires every supplied graph and domain trust to match. Use the per-peer `differences` to locate discrepancies.

The `replication` array checks each directed edge in the reference. For push, the executor is the sender. For pull, the executor is the recipient. The audit compares the exact rule identities used by the workers and the executor's minimum peer revision with the supplied peer revision.

| State                   | Meaning                                                          |
| ----------------------- | ---------------------------------------------------------------- |
| `RULES_MATCH`           | Both documents authorize the same rule at the required revision. |
| `UNDELEGATED`           | Neither document delegates autonomous replication on the edge.   |
| `DOCUMENT_MISSING`      | A document for one or both endpoints is missing.                 |
| `EXECUTOR_RULE_MISSING` | Only the HTTPS peer declares a rule.                             |
| `PEER_RULE_MISSING`     | The executor's rule has no peer counterpart.                     |
| `PEER_REVISION_TOO_OLD` | The supplied peer revision is below the required minimum.        |
| `RULE_MISMATCH`         | The documents declare different rule identities.                 |

`consistent` still describes placement and domain trust. Check `replication` separately for every edge intended for autonomous operation. The audit uses local documents. Before deployment, verify the revisions active on workers, their credentials and connectivity. Explicit per-generation jobs use separate authorizations.

### Staged objects across two authorized hops

A receiver can serve an object it previously imported and durably accepted into the same capture. Each adjacent hop uses its own admitted intent, explicit origin and reader, and mutually authenticated HTTPS. The registry keeps a fixed copy of its admitted routes for the lifetime of that view.

An isolated check stages ciphertext at the first receiver, imports it at the bridge, then closes the first receiver and reopens the bridge on its retained state. The source requests the second hop using the bridge. The last receiver refuses an undeclared shortcut, keeps the unsealed capture out of complete inventory and publishes only after verifying the signed catalog. It restores independently after the first receiver and bridge are offline.

The source can queue up to four object imports per admitted capture with `Client.QueueStaged`. The `queued-imports` endpoint returns HTTP 202 after durable acceptance or when the exact object is already available. Check object availability separately. Repeating the same request reuses the pending record, even at capacity. A new object returns HTTP 409 when the queue is full. A staging-enabled worker can clear an interrupted queue entry after checking the size and digest of the already stored object, even if the current policy has withdrawn all of its origins. An absent object waits for an authorized route. The source can rebind the same object to another origin in the same capture after the current policy withdraws the previous route and admits the new one. While the previous route remains admitted, a different origin returns HTTP 409.

With `Client.QueueStagedWithFallback`, the source can include one alternate for the same object. Both origins require separate signed authority and intent for the capture and a route in the recipient's current policy. After a restart, the worker can use the alternate if the primary cannot be reached, does not respond in time, is busy, or lacks the object. The primary read uses at most half of the remaining attempt time so that a stalled request leaves time for the alternate. If the current policy removes a queued primary route, the worker can go directly to the stored alternate. The worker checks the alternate against the current policy before reading and verifies the same length and digest before writing. A denial or invalid response from a remote node ends the attempt. Requests without an alternate keep their existing format. Before rolling back to a binary that predates this feature, complete pending imports that include an alternate.

During a paired capture, the source asks the destination to queue an import after a temporary synchronous failure if the origin already confirmed the object. The capture keeps the failed handoff pending until the destination confirms the object is available.

The worker tries one queued object per attempt while the capture is active and unpaused. It advances to the next entry even if the current route fails. A failed request remains queued and each attempt checks the current policy. The staging test sends SIGKILL at two points. After the recipient saves the queued request but before it returns HTTP 202, reopening preserves the request and the source can repeat it without creating a second entry. The test also kills the recipient after it saves the object and before it clears the queued import. After the bridge goes offline, the reopened recipient confirms the local object and clears that entry. A second reopen with four queued objects shows that three can arrive while the first route still denies access. The signed catalog controls publication, and the test independently restores the published generation. If the capture is sealed, publication owns the remaining work. Complete publication or signed retirement clears pending imports. Before downgrading the receiver, finish the queued imports, publish, or retire the capture using this version. Scheduling a whole chain without source admission for each hop remains open.

Capture imports and coverage verification share the worker's concurrency limit with ordinary transfers. When ordinary transfers occupy all slots, the next free slot gives a due capture attempt a turn. After that turn, ordinary transfers get the next opportunity. With a one-slot limit, a worker integration test queues a capture import during one pull and confirms delivery over the signed staging route before the next pull starts.

For automatic staging on a directed pull edge, add each endpoint to the other endpoint's `captureAutomaticPeers` in its signed domain configuration. Each entry must also be in `captureStagingPeers`. With matching admitted capture intents on both endpoints, the recipient discovers the origin's accepted objects over mTLS and imports missing ciphertext without a source request for each object. The origin lists at most 64 object identifiers and sizes per response. Only explicitly enabled readers for the same capture can list them. The recipient verifies the origin's signed intent and authority, the current route, and the size and digest of each imported object. It reads at most one missing object per attempt. A reopened origin starts a new scan, and the recipient skips objects already accepted locally. Manual queued imports take precedence. The integration test imports from the bridge before and after it reopens. Omit `captureAutomaticPeers` from signed documents before downgrading to a worker that predates this field.

For initial admission through a bridge, also list both endpoints in each other's `captureRelayPeers`. The signed placement must allow a source-to-bridge push and a bridge-to-recipient pull. Install the recipient's own owner-signed ingress authority in its configuration. Pass the same document as `--input` to `source-run`. The source signs the recipient's intent for the current capture and offers it to the bridge before uploading. The bridge retains it in the capture journal and serves it only to that recipient over mTLS. An empty recipient registry pulls the offer and checks its local authority, the bridge proof and the predecessor before creating a slot. The recipient can run with only outbound HTTPS. Before downgrading, remove `captureRelayPeers` from signed documents and retire or drain sessions carrying relay offers with this version.

While the signed capture remains active, the bridge can serve its verified catalog and objects in that catalog after the source acknowledges its copy and staging is cleaned. The recipient verifies the exact signed catalog, reuses locally staged dependencies, pulls missing objects and materializes its own full replica. If the bridge goes offline after the recipient has saved the signed catalog and every required object, the recipient can finish verification in bounded steps after a restart. The capture must still be authorized and unpaused. Missing dependencies keep the generation unpublished. The recipient retains staging even after recording its local receipt.

After the bridge reports source acknowledgement and the recipient durably records its own verified receipt, the recipient cleans its staging in bounded steps. A later capture can use that slot only after local acknowledgement and cleanup and when its signed predecessor matches the recipient's complete replica. The test verifies that the previous file still restores independently during the next capture. The source's required release copies exclude this additional recipient.

## Transfer and publication

`NewServer` returns an HTTP server with TLS configuration but opens no listener. An integrating caller supplies admitted replica/journal directories and credentials and explicitly serves TLS. `NewClient` supplies `Push` and `Pull`; workers need public verification material and ciphertext, not owner decryption or catalog signing keys. Journal initialization is explicit and requires an existing empty directory. The storage admission/UUID checks belong to the caller, as in G2.

| Step            | Push                                                                                            | Pull                                                                     |
| --------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Protect source  | Persist a local generation pin                                                                  | Request a persistent source lease/pin                                    |
| Accept catalog  | Verify signature, scope and complete dependency list at target                                  | Fetch and verify the signed complete source catalog                      |
| Transfer        | Target reports missing dependencies; send immutable objects in parallel                         | Local target reports missing dependencies; fetch objects in parallel     |
| Verify          | Target checks object lengths/hashes, flushes data and atomically publishes COMPLETE             | Local target verifies the full closure and atomically publishes COMPLETE |
| Record evidence | Persist target receipt; independently read back catalog and every object before sender COMPLETE | Persist local full-read receipt after local COMPLETE                     |
| Release source  | Release local pin after sender journal commit                                                   | Release remote lease after local journal commit                          |

An object acknowledgment follows immutable membership, length/hash and filesystem durability checks. An existing corrupt object fails closed; this version has no quarantine/repair API. An interrupted reception stays pending. Publication rechecks the complete signed closure through the G2 transaction and preserves the previous complete generation on failure. Catalog GET never publishes pending state.

Push requires explicit read as well as write authority because it audits the target. A `target-full-read` receipt is the target's claim. `client-full-readback` means the sender fetched and checked the full closure through the pinned peer; `local-full-read` records local verified publication. Receipts identify target, generation/catalog digest, operation, verification type and observation time. They are persisted evidence from the authenticated exchange, not separately signed transferable attestations. Readback establishes byte availability at observation time; it cannot prove future persistence on a malicious holder. Freshness, replica minima and source-snapshot release policy are not inferred from one receipt.

An asynchronous bridge holds complete generations durably. A source may push to it, disappear, and an outbound-only recipient may pull later. No simultaneous end-to-end tunnel or inbound listener at that recipient is required. If the bridge is unavailable, the recipient keeps its previous complete copy and the operation remains retryable. No route is added automatically.

### Owner reads over an explicit PULL

A [dedicated recovery reader](owner-recovery-package.md#read-one-version-from-a-holder) reuses the ordinary lease, catalog and object routes with the signed PULL operation. Its separate local `recover` journal permits no completion receipt. It persists `TRANSFERRING` before any GET. Only an unresolved `PENDING` lease can repeat its POST. Once reads have begun, recover a lost release with DELETE alone.

The holder serializes lease mutations through a bounded set of locks. GET requires `TRANSFERRING`. For a known exact binding DELETE also removes the matching generation pin after interruption between the pin and journal writes, including a repeated POST on a previously released binding. An unknown binding never acknowledges release.

## Progress in one transfer attempt

For a regular PUSH the worker validates the receiver's missing object list against the signed catalog, then counts an object after the matching `HASH_VERIFIED_DURABLE` reply. For a regular PULL the worker checks the local missing list against the same dependency set and counts a successful durable local put. Each initially missing object contributes its ciphertext length at most once, even when a request is retried or another writer has since supplied the object.

Metadata, catalog submission, later verification reads and repair passes do not add to these counters. Retries within an attempt keep its denominator. On a new attempt the worker checks the missing set again, so bytes already present may leave the plan. The execution process keeps only a live counter. Restart still uses the durable job and replica journals. Wire messages and receipts are unchanged.

## Local publication journal

A receiving holder records the transition to a complete generation under its replica lock. For `PEER_PUSH` the actor is the authenticated remote sender. For `PEER_PULL` the actor is the local holder and the peer is the remote source. Rechecking an already complete generation leaves the original record unchanged. Old generations without evidence stay unattributed.

For a direct request to finish (`SOURCE_INGRESS`), the actor is the authorized source agent. If the receiver completes publication itself (`HOLDER_INGRESS`), the actor is the holder. In both cases `peer` identifies the source from the verified intent and `target` identifies the holder. Forwarding bytes does not make an intermediate node the actor.

Catalog admission budgets space for the journal and the session receipt. After object verification, the holder checks space for the remaining metadata again before recording admission. If space is no longer available, the generation stays in the receiving state. Free space and retry completion. The holder can reuse durable checks for unchanged objects. This local journal does not identify who wrote a marker in external storage.

Use the positive **index revision** from the receipt filename `publication-<revision>.json` in the holder's private replica directory. A revision can also represent a pin or other action, so gaps are expected. The local command requires a current holder policy and the worker's own key. It checks the signed record for the exact revision without reading the backup payload, changing the index or finalizing a pending operation.

```sh
outpost worker-replica-publication-status --bootstrap /private/worker.json \
  --domain "$DOMAIN_ID" --index-revision "$REVISION"
```

The local format `outpost-publication-1` binds the operation, actor, peer, target, reason, domain, repository, epoch, generation, sequence, index revision and both index digests. The enrolled worker signs records with its own identity. The keyless replica library can keep checksum-only records for local use. These do not serve as signed worker evidence.

- `ADMITTED` records the start of the commit in `publication-pending.json` before index replacement. It cannot acknowledge a transfer.
- `PUBLISHED` follows a durable, verified index change. `admittedUnix` and `confirmedUnix` bound the transition in local seconds. A readback window can begin earlier.
- `RECONCILED` means a later operation confirmed the exact new index after an interruption. Its confirmation time is the time of reconciliation. The original actor, operation and start time remain intact. If the previous index is intact, a new attempt can start without inheriting attribution. An unrelated index or inconsistent record blocks replacement.

The receiver can return an error after the generation is already durable. Retry the original request. The holder settles pending evidence before reporting completion or replacing its index, with no change to the wire receipt. A worker reserves capacity for the final receipt and atomic slot replacement before committing the replica index. These reservations coordinate admitted writes. An external disk failure can still interrupt the operation. Explicit recovery from the signed index copy also checks the admission and completes a matching receipt. Optional local observations record the actual commit even if the receipt later fails. Reconciliation never supplies a replacement publication time. The journal occupies local metadata space and is retained independently of catalog retirement. Protect the whole replica directory during backup and rollback. Before downgrading, stop new work, settle any pending admission with this version and preserve a consistent copy. Older readers use the same catalogs and replica index but do not maintain the journal. Missing records cannot be reconstructed from current contents or verification times.

`TestAutonomousRepairBusyDiskProfile` exercises the same three holders with a signed 30 s request deadline and a 150 s operation budget. The observer allows 190 s per transfer. The test damages an object or a catalog after the baseline transfers, restarts the holders and verifies both restores and the original receipts. The short deadline tests remain separate. This profile defines neither production defaults nor a recovery time guarantee.

## Retry, durability and resource limits

On retry, a complete copy may still need space to finish its publication journal. If the index was committed and the receipt is missing, allow space for one receipt and for clearing the slot. If the valid receipt is already present, or the index still names the previous state, only clearing the slot remains. An inconsistent slot blocks admission. Estimation only reads this evidence. A settled duplicate needs no new publication writes.

When repair is authorized for the current incident, the receiver counts each known damaged object at its replacement size, even if the damaged bytes are still present. A shortfall blocks transfer before the object bodies. The repair reply omits numeric deficits. After any refused PUSH admission, submit the same signed catalog again after freeing space. An earlier transfer attempt does not authorize further uploads.

For ordinary PUSH and PULL, the receiving worker checks the signed catalog and
the branch before asking for any object bodies. It estimates the remaining
object writes, metadata and staging overhead against the configured limits,
other writes in progress and the filesystem reserve. A shortfall blocks the
attempt with `CAPACITY_BLOCKED`. The previous complete generation remains
readable. Each write still requires admission because concurrent use can
change the available space. This estimate does not reserve the whole peak.

For a new peer publication, `spoolBytes` includes three additional writes. Charge the pending admission and final receipt at their 4096-byte upper bounds and the replacement of the pending slot at the encoded idle length. Apply the disk budget's per-write allocation charge separately to each. The shared catalog estimate omits this peer-only overhead. Direct source ingress has its own admission checks.

On the executor, `worker-status` may include `peerCapacity[operation]`. Compare
`required` with `available` for `dataBytes` and `spoolBytes`, then compare the
combined requirement with `sharedBytes`. PUSH uses the authenticated peer's
observation. PULL measures locally. The executor signs the local record and
binds it to the blocked attempt and configuration. Missing or invalid details,
including a generic HTTP 507 from an older peer, leave the byte count unknown.
The diagnostic neither proves publication nor permits a retry. Free space
without deleting pinned history, then retry the same operation. The diagnostic
disappears when the job leaves that blocked attempt.

The journal binds a stable operation ID to kind, domain/repository/epoch, generation, peer, executor and expected catalog digest. Attempts, phase, last receipt and counters survive reopening. A changed binding under the same peer/operation conflicts. Per-operation local locks prevent concurrent execution of the same job; immutable writes tolerate duplicate remote deliveries. Repeating the same API call resumes from verified present objects. The integrating worker provides [owner-authorized discovery](autonomous-replication.md); the library does not create routes or grant distributed executor leases.

Journal updates use file flush, atomic rename and directory flush under a process lock. Incomplete scratch files are never authoritative. A crash between replica commit and journal/response can leave a complete target with a retryable sender; replay verifies it again. Interrupted source pins remain, conservatively preventing collection.

A verified copy stays `COMPLETE` if releasing the transfer hold fails. The worker stores `cleanupPending: true` in the result. It retries the release in one spare transfer slot, including after a restart. A failed cleanup waits at least five seconds in that worker session. A pause, a withdrawn route or expired authority prevents the retry. A later policy must still allow the exact job. The client checks the completed peer journal entry, operation, generation, repair identifier, receipt and byte counters under the transfer lock.

For PUSH the worker releases only the local generation pin for this transfer. For PULL the worker repeats only the authenticated `DELETE` for this lease. The holder answers `RELEASED` with the exact generation, including when its previous response was lost. A truncated reply, another generation or a different pin type leaves cleanup pending. The transfer attempt count, completion time, verification time and byte counters do not change. The AT-01 and AT-30 followers record the first completion, then wait for release before stopping the worker.

`TestWorkerPullRetriesOnlyPendingLeaseAfterRestart` drops the successful response, reopens a paused worker and checks the requests after resume. `TestRetryCleanupPull` and `TestRetryCleanupPush` cover response validation, local disk exhaustion and protection of unrelated holds. No cleanup request retires a generation. Abandoned holds without a matching authorized completion and bounded journal retention still require separately authorized maintenance.

A receiver may finish storing a generation before it can record the final receipt. If saving the journal fails with `ENOSPC` or `EDQUOT`, the peer returns HTTP 507 and the sender records a retryable transfer with no confirmation. Check free space and the quota on the journal volume. The sender keeps its source pin across a restart. Retry with the same operation ID and binding. The test checks the pin before retry and its removal after successful verification. After reopening, the receiver verifies the complete generation and the sender reads it back. A complete copy alone does not confirm delivery to the sender.

`TestPeerCompleteJournalNoSpaceReopensWithoutFalseAck` injects both errors at the final write. A separate Linux test, `TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck`, exercises a real failed write. Enable `OUTPOST_PEER_ACK_TMPFS=1` only in an isolated non-root test container with an empty private 1 MiB tmpfs at `/outpost-ack-fixture`, mode 0700 owned by the test user, mounted with `rw,nosuid,nodev,noexec`. Set `OUTPOST_TEST_ROOT` and `TMPDIR` to the same separate test directory. Only the receiver journal and its temporary reservation use the tmpfs. The test releases the reservation after the failed write, reopens both journals and checks both versions without resending the objects. This case covers a full journal filesystem. It gives no evidence about physical power loss.

If the receiver's signed retirement ledger definitively refuses an approved historical pull, the caller releases only that operation's authenticated lease at the holder. Once the exact release is confirmed and journaled, replay of the same binding returns a conflict without acquiring the lease again. If release is uncertain, the operation keeps its original retirement error and a retryable cleanup result. The receiver preserves its current generation and requests no object payload for the retired catalog. The journal format remains readable by older workers. Use a version that implements this release behavior when retrying a refused historical pull.

- Concurrency: 1-4 object requests; attempts: 1-3 per request; timeout: positive and at most 5 minutes, further bounded by context and grant/certificate expiry.
- Receiver rejects excess concurrent requests with 429. Bodies, headers and response reads are bounded. TLS, cancellation and retry paths never downgrade to plaintext.
- Objects and catalogs retain the G2 limit of 8 MiB. Each local transfer journal permits up to 1024 unfinished operations. The initial file and each history page are limited to 4 MiB.
- `objectBytesSubmitted` sums full object request bodies per attempt, not actual socket bytes. `objectBytesReceived` counts verified payloads fetched by pull. `readbackBytes` counts successful catalog/object audit reads in the last attempt. These omit failed partial responses, protocol overhead and metadata requests.

By default, push independently rereads the full generation in reverse. An explicit owner [readback-reuse policy](readback-reuse.md) permits previous immutable-object evidence for the exact reader, endpoint, target and trust scope. The new `client-cached-readback` receipt retains the oldest supporting read time; it is distinct from a fresh full read and from the target's claim. An unchanged retry then reads only the catalog, while a changed generation reads new objects. Short 16 MiB checks measure endpoint response payloads and recover both versions independently. Full wire cost, local scans, scheduled fresh verification and the 100 GiB target remain unaccepted.

### Transfer journal across upgrades

Before an upgrade, stop writes and retain a consistent private snapshot of the worker volume, including the quota ledger, replicas, pins and journal. Check that the release advertises both `outpost-peer-1` and `outpost-peer-journal-2` in `peerJournalRead`. This changes local storage only. Offline peers retain their existing wire protocol and generation readers.

Small journals keep their original format. Admission of the 1025th distinct operation splits the map into two pages. Only `COMPLETE` and `RELEASED` free an active slot. Every binding, last receipt, attempt count and transfer counter survives the split. A repeated lease or catalog admission has to acquire a slot before touching the replica. Releasing a lease does not remove its binding.

The worker reserves the peak for all replacement files together, including room to retry after an interruption leaves one or both new pages on disk. A successful commit releases unused headroom. It writes and syncs up to two pages in unused slots, then replaces `jobs.json`. A restart reads the committed index and verifies every referenced page against its digest, bounds and operation counts. Unreferenced slots left by interruption remain charged and may be reused. Keep both slots when copying a stopped volume. Never edit the index or remove individual pages to regain space.

A journal can allocate at most 64 pages of up to 1024 records each. Each page uses at most two slots. Splits depend on the distribution of operation IDs. A full range can reach the allocation limit before all other ranges are full. A temporary active-slot refusal returns HTTP 503. A required split beyond the page limit or a quota refusal returns HTTP 507. Existing jobs can still be read. Writes always require available working space. The worker queue and replica history have independent limits.

After migration an older binary cannot read the index. Use a reader supporting both formats or restore the complete verified snapshot offline after accounting for later accepted work. Never start a second writer on the old snapshot. No end of support for the original journal has been scheduled.

PUSH repair discovery uses the same durable policy check as inventory.
`TestRepairQueueProbeRejectsSupersededSignedView` first retrieves a repair
list over mTLS. The owner then withdraws the route. The previous view stays
alive, but the next probe stops before it reaches the recipient. Queue
capacity and timeout tests start with a verified signed view and count the
requests at the recipient. A timeout still leaves part of the attempt for
ordinary jobs. A full queue keeps earlier receipts and paused jobs.

A reply can arrive after a local policy change. The worker finishes the
network request before locking the signed policy and then the job journal.
It checks the signature and revision of the active view and the persisted
control revision before queuing ordinary PULL jobs or a PUSH repair batch.
If the owner withdrew the route or paused the domain during the request,
the late reply cannot occupy a slot or revive a withdrawn job. An unchanged
view can still admit ordinary work when a repair probe times out.

`TestLateDiscoveryCannotEnqueueAfterWithdrawalOrPause` holds the second
mTLS response while another worker handle commits the change. It compares
the journal byte for byte and opens it again after closing the worker.
This check concerns an update already accepted locally. A disconnected
worker cannot observe a policy it has not received.

## Bounded verification and remaining acceptance

Run `go test -count=1 ./...` and `go vet ./...` in the admitted Linux test environment. Set `TMPDIR` and `OUTPOST_TEST_ROOT` to its data volume; keep executable Go scratch separate if that volume is non-executable. Tests use temporary CA/leaf keys and real loopback TLS sockets, without real endpoints or secrets.

The 2 MiB integration fixture transfers two generations through a bridge, removes the original source, then independently restores both versions at the recipient after the bridge also stops. It checks actual bytes, modes and hardlinks. Other checks cover a lost response after durable write, restart and duplicate delivery, conflicting operation reuse, false acknowledgments, truncated/corrupt reads, premature publication, invalid/oversized objects, missing client certificates, wrong identity/author/domain/class/operation, expired grants, forbidden redirects, retry/cancellation bounds and bounded concurrent object requests. G2's real SIGKILL tests remain in the suite; the G3 restart test reopens persisted state after a socket cut, not a hardware power loss.

The corruption fixture requires an actual injected data fault and forwards cancelled sibling requests as cancellation responses. This avoids confusing normal parallel cancellation with a broken fault fixture.

`TestOfflineHistoryAcrossMaintenanceAndPolicyChange` simulates three daily updates by default. It keeps one recipient offline while the bridge's permitted peers change and the other holders retire previous complete generations. An interrupted final HTTPS pull leaves the recipient's old complete generation available. The retry fetches the final generation directly and restores both versions after the source and bridge stop. The final-scale variant uses `OUTPOST_OFFLINE_180=1` with `OUTPOST_TEST_ROOT` on the admitted HDD. It simulates 180 daily updates and uses 187-day authority. The fixture does not change the system clock or measure 180 days of operation.

The [G3 trace](../g3-trace.json) links scoped implementation checks to all six gate requirements. The [external-upload candidate](external-upload.md) extends REQ-27 coverage with three independent processes, cached signed assignment, SIGKILL takeover, multipart adapters and complete external-target recovery. Peer tests alone remain prerequisites. Real S3-compatible/WebDAV limits and ACLs, power loss, large history, long partitions, low-memory deployment, full traffic accounting and heavy G1-G3 acceptance remain open. Keep the [roadmap](roadmap.md) and private deployment holds in force.

The current peer client uses operation-bound [verification windows](verification-windows.md). New peers return `target-window-read` or `local-window-read` with the oldest supporting read time; legacy peers retain full-read receipts. Metadata presence never substitutes for the mandatory final hash verification. A new operation starts a fresh window. Payload work is bounded per request, while the final catalog/stamp scan still needs large-scale acceptance.

## When the only bridge is offline

In `TestAsynchronousBridgeOnlyTransferAndRestore`, B creates a successor after the bridge A stops. The source then goes offline. B and C cannot contact each other directly. A failed push from B and an outbound pull from C must remain retryable without a receipt. A and C must independently restore the previous version.

Retry each operation with its original identifier. First B sends the successor to A. Once B is gone, C initiates a separate HTTPS connection to A and retrieves the same generation. The test checks the first request within 60 seconds of each explicit retry and restores both versions at C with the bridge offline. Route discovery by a scheduler and physical network isolation need separate evidence.

## Optional report exchange

A worker with the [local profile for signed reports](report-pull.md) accepts an authenticated `POST /v1/{domain}/management-report` from the pinned collector. The canonical JSON request fields in order are `format` (`outpost-report-pull-request-1`), `tenant`, `node`, `domain` and `enrollmentRevision`. The response is the pending signed report or a new signed observation. After durable publication the collector sends the canonical management receipt to `PUT /v1/{domain}/management-report/receipt` and expects 204. Both requests require TLS 1.3, a verified client certificate, `Content-Type: application/json`, `X-Outpost-Request: 1` and a known body length of 1 to 4096 bytes. No query string, compression or transfer coding is accepted. An active policy node identity cannot also serve as the collector. No report path grants object or maintenance access.
