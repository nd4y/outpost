# Management service contract

[Русский](../ru/management-api.md)

Design contract published before implementation under REQ-37/38/45. The [OpenAPI document](../management.openapi.json) uses [OpenAPI 3.1.1](https://spec.openapis.org/oas/v3.1.1.html). Endpoints are not accepted merely because this document exists. Peer object exchange keeps its existing independent protocol; the management service does not proxy payload or hold data-decryption keys.

The service stores owner-signed enrollment/configuration, bounded signed node reports, scoped commands and audit records. Workers keep executing admitted cached policy when it is unavailable. A report is an observation at its signed time; receiving it again never refreshes data age. Missing, stale, incomplete, corrupt and complete are separate states. Backup creation, target readback and successful trusted restore have separate fields and provenance.

## Independent domain deadlines

Set `offlineUntilUnix` on a domain in the owner-signed configuration. Use Unix seconds, strictly after the node's `notBefore` and at or before its `expiresUnix`. Omit the field to inherit the node deadline. For example, a node policy valid for 30 days can allow one domain to work offline for two days and another for the entire 30. The time is absolute. Polling, reconnecting or restarting a worker does not renew it. Each independent grant, certificate and operation timeout still applies.

At the exclusive deadline the worker stops starting that domain's transfers and bounds active I/O. It retains queued work, pins, published generations and receipts. Other domains keep their own windows. A permitted peer trying to use an expired receiver can retry after renewal. No new remote commands can start under expired authority. Local owner recovery from a complete copy remains available without the control plane. A disconnected node cannot learn a shorter deadline before it receives the signed update.

To renew, sign a higher revision with an active deadline and check that all affected senders and receivers have accepted it. Keep the operation and generation identifiers for a retry. The selected-domain API exposes the node window (`configurationState`, `expiresUnix`) and the effective domain window (`transferState`, `offlineUntilUnix`) separately. An active time window still requires placement, an eligible route and the relevant grants. A report of a prior success is historical evidence.

For this development API, upgrade strict clients and workers before enabling the extension. Previous strict decoders reject a domain containing the new field. Omitted deadlines retain the legacy signed encoding. To remove an override, first review the resulting longer window and publish a new signed revision. Keep a compatible reader for cached configurations and signed history. Do not copy an old cache over a newer revision.

## Identity and scope

TLS 1.3 with verified client certificates is mandatory. Principals are certificate public-key identities, explicitly assigned tenant/domain scopes and roles by private owner configuration. Roles are owner, operator, viewer, recovery and node. A trusted storage node is not automatically an owner or recovery principal. Node identities can report/fetch only their enrolled scope. Unknown or revoked identities fail closed. A relay requires an explicit per-recipient grant and cannot alter signed documents.

Enrollment binds the tenant, node identity and trust class to approved domain/repository epochs, a validity window and an increasing revision under the owner's signature. Omit `capabilities` from enrollment. The domain policy view derives command capabilities from signed grants in the configuration's `commands` and the caller's roles. The service never generates or returns a node private key, storage password or owner recovery kit. Configuration publication still requires the owner's signature. Operator commands cannot add a route, target, credential, decrypt permission or maintenance authority.

Every request and response is bounded. Lists use a revision-bound cursor and bounded page size. Unknown query parameters, encoded path aliases, duplicate critical fields and unsupported formats are rejected. Error bodies use stable codes and opaque operation IDs, without filesystem paths or provider responses. Requests for another tenant/domain are indistinguishable from unavailable objects. Browsers use the same authenticated origin; mutations require an exact Origin match and a non-simple request header. No wildcard CORS, ambient cookie credential or third-party script is used.

## Review an existing registration

Use `POST /api/v1/tenants/{tenant}/nodes/{node}/enrollment/preview` with an `EnrollmentReviewRequest`. Include a fresh `operationId`, positive `expectedRevision`, `reason` (`POLICY_CHANGE` or `REVOKE`) and the canonical owner-signed registration encoded as base64 in `document`. Both routes require an owner authorized for every old and proposed domain. The service verifies the current fences and unrevoked registration under the registry lock. It allows only a higher signed revision with the same class, identity and domain, repository and epoch bindings. An expired registration can be extended with a currently active interval ending later. The response compares revisions and validity, identifies every affected domain and includes SHA-256 digests of the request and document. Preview reserves nothing.

After review, use `PUT /api/v1/tenants/{tenant}/nodes/{node}/enrollment/reviewed` with the same fields and `previewDigest` equal to `requestDigest`. This value binds the actor, operation, reason, exact bytes and expected revision. It cannot prove a person viewed the preview. The server independently rechecks the narrow change before writing. The general enrollment and revocation routes retain their original scope. Older servers without these two paths cannot perform this workflow.

Read `GET /api/v1/tenants/{tenant}/operations/{operationId}` on uncertainty. Match the request digest and check that a `COMPLETE` receipt carries the document digest as `resultDigest`. An exact completed retry returns the prior receipt, even after revocation. Independently refresh current node state and check any assignments bound to the old revision. Revocation controls central authorization and leaves existing copies intact. Offline authority can outlive that decision.

## Enroll the first node

After [starting the management service](management-service.md#first-service-profile), use the owner's mTLS client. Set `ORIGIN` to the approved HTTPS origin without a trailing slash and `TENANT_ID` and `WORKER_ID` to the intended IDs. Use private files (0600) under a private parent (0700). The paths below are local to each role.

```sh
outpost_owner_request() {
  curl -q --fail --silent --show-error --tlsv1.3 --proto '=https' \
    --cacert /private/ca.crt --cert /private/owner-client.crt \
    --key /private/owner-client.key "$@"
}
outpost_owner_request "$ORIGIN/api/v1/session"
outpost_owner_request "$ORIGIN/api/v1/tenants/$TENANT_ID/nodes?limit=32"
```

Check the session actor, `owner` role and exact tenant/domain scope. Continue only for a new node. An empty list in this scope cannot rule out enrollment elsewhere.

This example enrolls a separate `untrusted` node. To publish the first direct-transfer policy through this service, enroll **both** the trusted source and the trusted receiver individually with the approved class, domain, repository and epoch matching that policy. Verify each identity and its authorization first. A local `config-apply` does not require central enrollment.

On the owner's signing machine, prepare `/private/enrollment.json`. Replace the placeholders. Set **both expired example timestamps** to the approved start and expiry in Unix seconds. Confirm the class, repository and writer epoch. IDs are 64 lowercase hex digits. `publicKey` is the worker's raw 32-byte Ed25519 public key in base64. `node` is the SHA-256 of that key's DER SPKI, matching the worker certificate.

```json
{
  "format": "outpost-management-enrollment-1",
  "tenant": "TENANT_ID",
  "node": "WORKER_ID",
  "publicKey": "WORKER_PUBLIC_KEY_BASE64",
  "class": "untrusted",
  "revision": 1,
  "notBefore": 1700000000,
  "expiresUnix": 1700003600,
  "domains": [{ "domain": "DOMAIN_ID", "repository": "REPOSITORY_ID", "epoch": 1 }],
  "revoked": false
}
```

Sign with the configuration authority matching the service's `local.ownerPublicKey`. The private signing file contains `privateKey` (base64 of the 64-byte Ed25519 private key). Keep it on the signing machine.

```sh
outpost management-enrollment-sign --key /private/owner.json \
  --input /private/enrollment.json --output /private/signed-enrollment.json
```

Transfer only the signed document to the owner client. Compare its SHA-256 with the signer's `result.digest`. Wrap the exact file bytes once, preserving the request for retries.

```sh
umask 077
python3 -I - <<'PY'
import base64, json, secrets
from pathlib import Path
raw = Path("/private/signed-enrollment.json").read_bytes()
request = {"operationId": secrets.token_hex(32), "reason": "INITIAL_ENROLLMENT",
           "document": base64.b64encode(raw).decode("ascii"), "expectedRevision": 0}
with Path("/private/enroll-request.json").open("x", encoding="utf-8") as f:
    json.dump(request, f)
PY
```

Check the operation ID, scope and destination before sending. Use the same client shell as above.

```sh
outpost_owner_request --request PUT --header 'Content-Type: application/json' \
  --header 'X-Outpost-Request: 1' --header "Origin: $ORIGIN" \
  --data-binary @/private/enroll-request.json \
  "$ORIGIN/api/v1/tenants/$TENANT_ID/nodes/$WORKER_ID/enrollment"
outpost_owner_request "$ORIGIN/api/v1/tenants/$TENANT_ID/nodes?limit=32"
```

Require `state=COMPLETE`, the saved `operationId` and a `resultDigest` equal to the signer's digest. Check the node, domain and `enrollmentRevision=1` in the list. With a lost reply, read `GET /api/v1/tenants/{tenant}/operations/{operation}` before retrying the identical request. If the admission was wrong, use the [revocation operation](../management.openapi.json) with a new operation ID, `reason=REVOKE`, `revoked=true`, a higher signed revision and the current `expectedRevision`. Enrollment alone does not publish a configuration or prove a backup.

## Durable changes

When a replication rule is removed, an `APPLY_CONFIG` audit entry with reason `POLICY_CHANGE` and state `COMPLETE` identifies the signed configuration by its digest. It does not confirm deletion on another node. Keep the last transfer receipt separate from current access. An offline holder may retain a readable copy even after it accepts a configuration that removes it from the domain's holders.

Every mutation carries an operation ID and reason code. Retrying identical content returns the recorded result; the same ID with different content is a conflict. The service persists an admitted audit intent before the effect, then reconciles the effect before marking the result complete. Lost replies do not create another operation. Quota exhaustion blocks a new mutation without deleting old audit, commands, configuration or backups.

Configuration preview returns the exact candidate digest, current revision and changed recipients/routes/targets. A fresh signed volume observation for the same node, enrollment and installed policy can mark the candidate `OBSERVED_INSUFFICIENT`. This happens when free bytes cannot cover the candidate's reserve after pending allocations, or when accounted bytes plus pending allocations exceed the candidate's usable capacity. The service applies its configured report age to both the report and the measurement. Capacity stays `UNKNOWN` when the observation is unavailable or the lower-bound check finds headroom. The assignment estimate remains null. Preflight must also cover history, file kits, transfers and other overlapping peaks. The warning is advisory and does not change policy application or worker write admission. Apply requires that digest and expected current revision; stale previews fail. Tightening takes effect through a new signed policy and normal worker cancellation. It does not claim erasure from an untrusted administrator's disk.

To review route permissions, find a `ROUTE` row in the ordinary preview. Each side lists up to 1,024 sorted hashes for that domain (up to 512 peer routes and 512 cloud routes). As the owner, repeat the same `SignedMutation` with `POST /api/v1/tenants/{tenant}/nodes/{node}/configuration/preview?routeDomain={domain}`. Use the 64 lowercase hexadecimal digits of that domain as the only query value. The service rechecks scope, the signature, the node and the expected revision. Match `node`, `currentRevision`, `candidateRevision` and the server-computed `candidateDigest` against the ordinary preview before using the result.

The `outpost-management-route-permissions-1` response names the selected `domain`. Its `changes` array contains 1 to 2,048 rows for that domain only. Each row gives the `kind`, `domain`, `before` and `after` of one changed permission. A grant has an empty `before` array (`[]`). A revocation has an empty `after` array. The populated side contains the following strings in order.

- `CLOUD_ROUTE` lists `node=<id>`, `target=<id>`. These rows come first, sorted by node and target.
- `PEER_ROUTE` lists `mode=push` or `mode=pull`, then `from=<id>`, `to=<id>`. These rows follow in mode, sender and recipient order. Switching modes revokes one permission and grants another.

The owner interface opens the first changed domain and lets you select another. It checks each sender, recipient and mode against the route hashes before displaying the result. A mismatch cancels the preview. Switching languages keeps the verified rows. A request already in the operation journal can have a newer server revision. Review the saved policy and receipt for that earlier request.

A permitted route alone establishes no copy, deletion or transfer volume. Repeating `routeDomain`, combining it with `include` or supplying a malformed ID returns `400 INVALID`. Insufficient permissions or no `ROUTE` change for the selected domain returns `403 DENIED`. On `409 CONFLICT` due to a stale revision, refresh the configuration and repeat the preview.

A permitted path can start carrying retained generations when the owner adds a replication rule. In the [management OpenAPI](../management.openapi.json), a `REPLICATION` change identifies the domain, sender and recipient, including when both nodes were already allowed. The preview pairs rules by domain, direction and mode. A missing side is an empty array. Reordering the same rules leaves the preview unchanged. Removing a rule does not remove a copy from the recipient.

Each populated side contains eight ordered strings. The first six describe `mode`, `from`, `to`, `epoch`, `peerRevision` and `repair`. Read both counters as decimal strings to preserve all 64 bits. The last two strings are `scope=RETAINED_COMPLETE` and `estimatedBytes=UNKNOWN`. The rule covers all retained complete generations, including generations discovered later. A single generation's catalog cannot establish the transfer volume for the whole rule. Check the recipient's capacity for the entire history before applying it.

Add `?include=declared-upload-volume` to the signed configuration preview to receive a versioned response with the original `preview` and a list of `uploadVolumes`. It lists explicit full upload jobs in the owner-signed candidate. Each row reports its opaque operation, domain, generation and target, the number and bytes of distinct physical ciphertext parts in the verified plan, and the serialized signed catalog length. The part count is for the whole target plan across the authorized workers. Target reuse, descriptors and markers, retry or transport bytes, physical occupancy and available capacity require separate measurements. An empty list means the candidate contains no applicable explicit plan. Generic placement volume and plans built later remain unknown. The preview does not contact the target or admit work.

For a whole reported inventory, send `?include=retained-peer-volume` with `mutation`, one exact `route` from the signed candidate's `replication` array and `catalogs` as base64 strings. Use 1 to 256 different writer-signed catalogs in any order, up to 8 MiB decoded across all files. Both `epoch` and `peerRevision` must fit a positive safe integer. Both nodes must be enrolled. The current trusted sender's repository, epoch, trust and fresh `OBSERVED` report must match. Every entry must be locally `COMPLETE`. An unsettled enrollment or configuration change, an explicit job with the same operation, an incomplete set or conflicting evidence prevents this estimate.

The response `outpost-management-preview-with-retained-peer-volume-1` includes the existing `preview` and `uploadVolumes`. Its `retainedVolume` names the route, sorted generation IDs, report sequence and observation time. For each catalog the service checks the writer signature, ID, sequence, snapshot time and number of objects. Two adjacent retained generations must agree on their parent link. Retirement may leave a gap. A known parent cannot have the wrong sequence. Each encrypted root or data object contributes its declared bytes once across the set. A conflicting size for the same ID invalidates the result. `catalogBytes` totals the signed catalog lengths separately. The service rechecks the registry revision and validity window before returning.

Use the estimate only for that observation. Later generations, protocol overhead, retries, repair and reuse at the recipient are outside the calculation. The generic `estimatedBytes` remains unknown. No work starts and no catalogs accompany the separate apply request.

For one explicit `push` or `pull` job, use the same POST preview with `?include=declared-peer-volume`. Send `mutation` as the original configuration preview request, `peerOperation` as the job identifier from that signed candidate, and `catalog` as the writer-signed catalog bytes encoded in base64 (up to 8 MiB before encoding). The catalog hash must be the signed job's generation. The service verifies the exact writer, domain, repository and epoch and both enrolled endpoints against the authorized candidate. The response format is `outpost-management-preview-with-peer-volume-1`. It includes the same `preview` and `uploadVolumes` plus one `peerVolume` with opaque operation, domain, generation, sending and receiving node, and mode.

For an autonomous PUSH or PULL, select **one retained generation**. Send its writer-signed catalog and set `peerOperation` to the operation derived for that catalog from the candidate's replication rule. Use [the route audit](peer-transfer.md) with `--generation` to obtain the ID. The rule ID alone cannot identify a generation. The request must select exactly one ordinary transfer, without a repair token.

The sender must be a trusted holder. Its current signed inventory must report a local `COMPLETE` copy with the same generation, sequence, snapshot time and object count. The shortest applicable report age limit applies. A pending endpoint change, an expired domain or a registry revision change during verification prevents a result. Refresh the reports and configuration before retrying. The response covers only this catalog. The volume of the whole rule remains unknown.

`uniqueObjects` and `uniqueObjectBytes` count each ciphertext dependency once across that catalog and `catalogBytes` gives its signed encoded size. Destination reuse, physical occupancy, network overhead and future autonomous generations require separate evidence. The catalog is read for this preview only. Apply uses the ordinary signed mutation and revision, with no catalog attached.

Commands are limited to admitted operations: retry, pause, resume, scrub and an explicitly authorized recovery/maintenance request. Workers persist an execution receipt before acknowledging completion and check current local owner policy again at execution. Pause preserves intent and pins. Recovery uses a locally enrolled trusted preset and opaque selection IDs; the service cannot supply paths, keys or arbitrary programs. Physical deletion additionally requires the separate signed maintenance plan. No command creates a replacement authority when an existing grant expires.

For a direct `maintenance` command, set `operationId` to the permit's signed `operation` and send the original file in base64 as `maintenancePermit`. The registry checks the signature, scope, copy requirements and any window before recording the intent. If the window ends during durable writes, an unpublished intent cannot be dispatched. Inspect the receipt and use the refusal procedure for an unpublished intent. Replaying a published request byte for byte still retrieves its receipt after the permit expires. `ADMITTED` alone does not establish execution. The worker rechecks authority and local protections against its current state.

The command-admission slot is reserved for the canonical command POST from a configured TLS principal with the eligible role and tenant scope. A separate worker-delivery slot handles the command page and signed receipts for the node matching the verified TLS identity, with current enrollment and scope checked inside the slot. An earlier receipt must be accepted before a worker can advance to the next queued control. Ordinary requests leave both slots available. When the worker-delivery slot itself is busy, the worker retries its original request and preserves a saved acknowledgment. The handler allows at most the configured number of normal requests plus one each for large requests, command admission and worker delivery. Existing body and deadline limits apply. The worker acknowledges pause after applying it. Use the local stop procedure if management connectivity is lost.

`TestManagementEmergencyPauseUnderMTLSLoad` holds two enrollment requests and a configuration preview at the request body after HTTP 100 Continue. Ordinary and large reads must return 429 while command admission and node delivery stay available. The node receives the signed pause before an earlier scrub. Four replays keep the same receipt and queue revision. A conflicting request fails, a duplicate signed acknowledgement leaves the scrub in place and the held requests release their slots after rejection. This scenario uses an isolated mTLS client to acknowledge the pause. It does not measure when a running worker stops.

### Emergency pause at the history limit

The management registry admits up to 2048 ordinary operations, including configuration and enrollment. Each worker tracks up to 2048 ordinary command records. After reaching its own limit, either journal accepts up to 32 further records exclusively for `pause`. This bound matches a full page of commands. Each journal has its own count. Control requests still require the appropriate authenticated identity, scope, current policy and sequence.

- `resume` and ordinary work cannot use the reserve. A signed negative receipt for an expired pause consumes a record and cannot establish that the node stopped. If the reply was lost, retry the same operation without changing its body. A recorded result can be read again even at the hard limit.
- Continue to check the worker receipt. A management intent, an expired request and a local source schedule hold describe different events. If either journal is full, a control request is still in flight, or the worker cannot be reached, follow the independent local stop procedure. Preserve evidence and resolve the capacity issue before resuming.
- The reserve adds no disk capacity or authority. Existing byte, deadline and concurrency limits remain in force. A fully occupied legacy journal remains readable. Once the reserve is used, earlier versions may reject the larger journal. Preserve compatible readers and consistent snapshots. Never discard historical commands to bypass the limit.

## Reports and UI

Signed reports identify node, tenant, configuration revision, sequence and original observation time. A higher report sequence cannot move observation time backwards. Equal sequence with equal bytes is idempotent; changed bytes or an older sequence is a conflict. The service preserves a last-known report through an outage and labels its age. Epoch reset requires explicit owner admission, never automatic sequence reset.

When an owner advances a domain's writer epoch, both the node directory and report readback mark older-epoch observations `STALE`. The retained report keeps its original sequence, observation time and digest.

`GET /api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/generations/{generation}/complete-observation` lets an owner read the latest retained `COMPLETE` observation for one local generation on an assigned trusted holder. Admission requires the exact tenant, domain, repository and writer epoch, active enrollment and current signed placement policy. The report must come from that holder at the current enrollment and configuration revisions. Only current observed inventory qualifies. The configured report age applies, with the stricter signed peer readback age when set. An unresolved enrollment intent for an in-scope assigned holder or a registry revision change during verification returns `CONFLICT`. Missing, stale, mismatched and unready observations are unavailable.

The response gives the original signed `observedUnix`, the report digest and sequence, the generation sequence and the policy binding. This records when the holder reported the complete state. The time of durable publication and the time of independent restore require separate evidence. A collector can retain its first successful readback in its own bounded store keyed by tenant, domain, repository, writer epoch, node and generation, with enrollment and policy provenance attached. Report rotation, coalescing, limited inventory and polling outages can hide earlier observations. The management service retains its existing last-known report and makes no new write or acknowledgement for this read.

`GET /api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/verified-restores` shows verified restore evidence for generations in the selected node report. The service matches the signed result to the exact authenticated command and completion acknowledgement within that tenant, node and domain. It returns the original `verifiedUnix` and a `WHOLE_GENERATION` or `SELECTED_VERSIONS` scope from the admitted command. File-version identifiers are private to the command.

For both scopes, the restored generation's epoch must match the `writerEpoch` authorized by the original command. The service skips a mismatched result when choosing the latest restore, the logical size measurement and the earliest retained whole restore. After a writer rotation, the service still uses the original command for this historical check. An older matching result in the same report remains eligible.

Each item may include a `logicalMeasurement` from the newest matching `WHOLE_GENERATION` result in that report. The measurement carries its own `operationId`, `measuredUnix` and exact decimal `logicalBytes`. It counts regular-file content bytes with hard-link aliases sharing the same file. A newer selected restore can update the restore time while the complete measurement keeps its original time. An omitted measurement means the complete evidence is unavailable for this generation and node.

Add `?include=earliest-retained-whole-restore` to request `earliestRetainedWholeRestore`. It carries the operation ID and original verification time of the earliest authenticated whole-generation restore retained for this node and generation in the selected report. Selected restores do not qualify. The field is absent when the report and retained command acknowledgements contain no matching proof. Earlier evidence may be absent after history loss or a change of report scope. This time covers an observed restore on the selected node. The first possible restore time and the first restore across all nodes require separate evidence. The response without this query parameter keeps its original fields.

Compare the response's `documentDigest` to the digest of the displayed report before applying the summary. An empty summary means there is no matching evidence in the selected report and journal. Read target completeness and ciphertext verification from the report.

### Check the assignments of one generation

An owner can request `GET /api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/generations/{generation}/coverage`. Use the selected node's active, signed domain policy as the reference. The server reads retained reports at one registry revision and does not contact the destinations. A concurrent registry change can return `409`. Refresh the policy before retrying.

In `outpost-management-generation-coverage-1`, `assigned` counts all configured holders and external targets once each. Transit alone is excluded. Rows are ordered by class (trusted, untrusted, external) and target ID. `confirmed` counts only `COMPLETE` rows. Check `configurationDigest`, `registryRevision` and `evaluatedUnix` when comparing observations.

- A fresh inventory from an assigned trusted holder identifies its exact generation. A complete copy may have no additional verification yet. `STALE` requires an older complete copy and a known newer sequence from a trusted inventory. A missing, outdated or ineligible report leaves the assignment `UNKNOWN`.
- An untrusted holder can report `REPORTED_COMPLETE`. It cannot confirm its own copy. A conflicting identity at the same sequence prevents confirmation of the disputed generation.
- A trusted observer must be allowed to read the external target under both policies. An upload receipt by itself is `HISTORICAL`. Only a valid, unexpired ciphertext audit of the selected generation can confirm that target. Missing data, corrupt content, unavailable reads and contradictory current audits remain separate outcomes.

`observedUnix` is the signed report time. For external targets, `verifiedUnix` records the audit observation, including a failed result, or the original receipt time for a historical upload. `expiresUnix` is the audit limit. Where present, `observer` and `reportDigest` identify the evidence. This view cannot release a snapshot, authorize deletion or establish a successful restore.

### Retention coverage preview

`POST /api/v1/tenants/{tenant}/domains/{domain}/retention/preview` accepts an `outpost-retention-coverage-request-1` from an owner or operator scoped to the domain. Supply sorted unique `nodes`, their `retiringNodes` subset, `generations`, and a `minimumCopies` threshold. One request evaluates up to eight nodes and 64 generations at one registry revision. The usual `X-Outpost-Request` header applies.

The preview counts distinct, currently enrolled trusted holders outside the retirement set. Their signed reports must match the current owner configuration and repository epoch, show an explicit pin and a complete copy, and carry a fresh ciphertext verification time. The response lists the signed report digest and original observation and verification times. Matching evidence can meet the requested threshold, while missing evidence and conflicting catalog observations are shown separately. The response always carries `authorization: NONE`. Actual retention requires separate admission and pins that remain in force during execution. Physical failure-domain independence and external copies are outside this preview.

The `DomainPolicy` view exposes `retirementMinimumCopies` only for a configured minimum (1-8). The owner and operator panel fixes the requested threshold to that value and excludes the selected node. The API also supports exploratory thresholds. Neither changes the signed minimum for a removal.

Keep the JSON body within 8192 bytes. Each holder must have an active enrollment, matching trusted placement and active domain authority. Unsettled enrollment and configuration changes disqualify that holder. Apply the tighter of the service age limit and a configured peer readback window to the observation and the original ciphertext check independently. Publishing a new report cannot refresh an old verification. A change of registry revision or expiry of evidence during evaluation invalidates the response. Resolve a conflict or refresh the inputs and evaluate again.

A draft based on a signed hold requires a current, settled holder and a fresh report of the held generation. Its durable hold proof remains separate from the preview's ciphertext evidence.

#### Protect a surviving generation on a holder

Prepare an `outpost-retention-protection-1` grant with `node`, `domain`, `repository`, `epoch`, `operationId`, `generation`, `action: HOLD` and a validity window (`notBefore`, `expiresUnix` in Unix seconds, up to 24 hours). Sign it with `outpost retention-protection-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_GRANT --output NEW_SIGNED_GRANT`. Apply it on the stopped trusted holder with `outpost replica-retention-protect --bootstrap FILE --domain ID --input SIGNED_GRANT`.

The holder rereads and verifies the complete ciphertext before committing the pin and its signed `HELD` receipt together. The pin prevents local retirement even after a restart or grant expiry. To remove it, sign and apply a `RELEASE` grant for the same scope, operation and generation, with `holdDigest` copied from the `HELD` receipt. The holder records a signed `RELEASED` receipt. Identical retries return the original signed receipt with its original observation time while that action remains current. A released operation cannot be held again. The index retains up to 256 operation records, including released ones. Keep a reader that supports these records when reopening the replica.

#### Close an operation before releasing its survivor holds

For a survivor hold bound to a retirement operation, add `retirement` with the retiring holder's `node` and the exact maintenance `operationId`. The binding appears in the `HELD` receipt and stays fixed for that hold.

When retirement has finished or must be abandoned, apply a separate `CLOSE` grant on the stopped retiring holder. Use that holder's node and maintenance operation ID. Leave `generation`, `holdDigest`, `retirement` and `closure` empty. The node records the fence under the same lock as retirement and returns its signed `CLOSED` receipt. The fence blocks new execution and unfinished replay after restart. A finished result remains readable. Closing a partially executed operation can leave unreferenced bytes for a new maintenance permit. Up to 256 closure records are retained per replica.

A bound `RELEASE` carries the same `retirement` and the exact signed `CLOSED` receipt in `closure`. The survivor verifies the retiring node, operation, domain, repository and epoch before removing the pin. A missing proof, a receipt from another operation or a modified receipt leaves the hold in force. Keep the hold until the retiring node can produce the closure receipt.

If the original `HOLD` might still be in flight, include its exact signed bytes as base64 `pendingHold` in the bound `RELEASE`. The holder verifies both signatures, the hold digest, the original scope and the closure proof. If the hold already exists, the release removes it. If it has never been recorded, the holder durably fences its operation and returns the same `RELEASED` receipt format. Late delivery of that hold conflicts after a restart. The existing record limit also applies to these fences. Use a replica reader that supports release-only records.

#### Queue protection on running holders

An owner can submit `kind: retention` and `reason: OWNER_MAINTENANCE` through the existing command API. The node's owner-signed command authority must include `retention`, and the separate maintenance-signed `HOLD`, `CLOSE` or `RELEASE` grant goes in base64 `retentionGrant`. Choose a command operation ID distinct from the operation in the grant. Both service admission and worker execution check the recipient's trusted placement and the signed scope. The worker rechecks the exact accepted policy before committing the replica update.

Read the completed command through the existing signed report or `command-status` endpoint. Its `retentionProof` contains the original base64 node receipt and hashes to `resultDigest`. Verify the receipt signature, scope and grant digest before using it. An interrupted operation retries through the queue and preserves the original receipt. If the command expired before confirmation, a new command ID may carry the identical signed grant to read back an already committed result. A new effect still requires a live grant. Automated planning across holders remains a separate step.

#### Require surviving copies in the signed domain policy

Set the optional `retirementMinimumCopies` field of the owner-signed domain configuration to 1–8. A positive value requires coverage for every generation retired by a maintenance command. Existing policies with the field omitted retain their prior behavior. An independently authorized collection of unreferenced objects can still use the existing permit formats with an empty `retire` list.

Start with the local maintenance preview to obtain the replica revision, operation, retirement list and window. Obtain a bound `HELD` receipt on each required survivor for each generation. Set the permit format to `outpost-maintenance-permit-3` and include `coverage.minimumCopies` and `coverage.witnesses` with the signed receipts. Use the existing `maintenance-permit-sign` command. The configured minimum is a lower bound. Each generation must have receipts from enough distinct nodes, with at most 64 receipts and 64 KiB per permit. The worker checks every witness and the retiring holder against the trusted holders in the exact owner-signed policy used by the command. The witnesses must bind the same retiring node, operation, domain, repository and epoch.

An owner can also submit the unsigned v2 preview and a sorted unique list of up to 64 HOLD command IDs to `POST /api/v1/tenants/{tenant}/domains/{domain}/retention/draft` as `outpost-retention-draft-request-1` with `preview` and `holdCommands`. The service takes the minimum from the retiring holder's current policy. It matches a completed command, its signed acknowledgement and the original `HELD` proof in a fresh report that still shows the pinned complete generation. Each node counts once per generation. The request may use up to eight survivor nodes.

`INSUFFICIENT_EVIDENCE` lists missing generations and has no permit. `READY_TO_SIGN` carries an unsigned v3 `permit` with the same replica revision, operation and window. The response includes evidence digests and always returns `authorization: NONE`. Assembly changes no state. The retiring holder still checks its revision, closure and current policy at execution.

For a new plan, multiply the number of generations in `retire` by `retirementMinimumCopies`. The existing limit is 64. Fewer distinct `holdCommands` than this product returns `400 INVALID`. Fewer other trusted holders than `retirementMinimumCopies` in the retiring node’s signed placement returns `403 DENIED`. Transit-only nodes do not count. Neither refusal writes a plan or reserves the operation ID. Exact retries of a saved plan return its registration even if the policy later changes. Live evidence is checked separately.

To persist the workflow, an owner can send the same preview and hold-command IDs to `POST /api/v1/tenants/{tenant}/domains/{domain}/retention/plans` with format `outpost-retention-plan-request-1`. The preview's operation identifies the plan. An identical replay returns the original registration and a changed request conflicts. The signed registry keeps up to 128 plans. Use readers that support plan records when reopening the registry.

Use `GET /api/v1/tenants/{tenant}/domains/{domain}/retention/plans` to find a lost plan ID. The `outpost-retention-plan-index-1` response lists all registrations in that domain, including settled plans, by descending registration revision and ascending operation ID for ties. Each row gives the plan operation, the node named in the maintenance window, the registration time and revision. Open a plan to check its current state.

Use `GET /api/v1/tenants/{tenant}/domains/{domain}/retention/plans/{operationId}/steps` to reconcile a lost staging reply. The `outpost-retention-step-index-1` response lists the destination node, command kind and original `receipt` in staging order. Match the plan, actor, node, kind, operation and request digest to the reviewed request. A staging receipt confirms storage for reconciliation. The worker reports execution separately. If a receipt is missing, the request could still be in flight. Refresh before deciding whether to resend the same bytes with the same operation ID.

Both reads require an owner authorized for the exact tenant and domain. Each returns one registry revision, `authorization: NONE` and up to 128 entries without query parameters. Neither returns signed inputs, stages a command or grants deletion authority. Refresh if two views refer to different revisions.

Read `GET /api/v1/tenants/{tenant}/domains/{domain}/retention/plans/{operationId}` after an interruption. The status reconstructs missing holds, an unsigned draft, a recorded command intent, a published command or the original signed acknowledgement. It verifies the queued permit against the plan's exact target, scope, revision, window and generation list. A terminal acknowledgement, an expired operation or an abandoned intent can require explicit closure before releasing holds. The status returns `authorization: NONE` and performs readback only.

When a bound `CLOSE` intent is recorded, the plan enters `CLOSURE_PENDING`. Admission blocks a new retirement or a different `HOLD` for that operation. A replay of an already tracked grant remains possible. The registry records the binding with each command intent. An older plan's explicitly named holds are also checked. A previously completed close or release without the binding can be read back by submitting its identical signed grant under a new command ID.

An original `CLOSED` receipt with a matching signed acknowledgement appears in `closure`. The plan remains `CLOSED_AWAITING_RELEASES` until each tracked hold has a confirmed `RELEASED` receipt for the same grant and closure. A lost or failed hold acknowledgement leaves that hold unconfirmed. It can still be settled by an independently confirmed release. `SETTLED` means the tracked holds have been released and the retirement operation is fenced. The original retirement result remains separate. A bound release with `pendingHold` also settles a hold that never reached the holder.

An owner can stage an exact signed request using `POST /api/v1/tenants/{tenant}/domains/{domain}/retention/plans/{operationId}/steps`. Send `outpost-retention-step-request-1` with `node` and the ordinary signed-authority `command`. The registry retains up to 128 steps per plan, each at most 96 KiB. Replay returns the original staging receipt. Use compatible registry readers after staging.

A new request that conflicts with known evidence receives HTTP 409 without consuming a step slot. Keep command IDs listed for `HOLD` exclusive to their holds. A `RELEASE` must match the holder, signed hold digest, original pin operation and generation. A confirmed closure binds the exact closure proof. An early `CLOSE` can wait. Before a closure intent is recorded, an unknown future hold can still be registered. After that point a release requires a tracked hold. Exact replay of an existing request still returns the original receipt, including steps from earlier versions.

The owner audit and authenticated offline snapshot inspection include `STAGE_RETENTION_STEP` with state `ADMITTED`, the original actor, domain, reason, timestamp, operation ID and request digest. The staging entry is visible before publication and keeps its own sequence after the command gets an execution result. This entry confirms durable admission for reconciliation. The later command entry carries the outcome. Online access to staging entries requires the owner role in the exact domain. Audit entries omit signed permits, command payloads and paths.

The service's existing periodic reconciliation publishes staged commands through its durable queue using the original command ID. It rechecks the current owner role and exact node policy. A `HOLD` must be named in the plan and target a current trusted holder. Retirement requires the exact separately signed v3 permit. When its signed window expires, the service rejects new retirement requests and stops publishing previously recorded intents, even if the outer command is still valid. The unpublished intent remains visible for closure and no longer blocks subsequent queue delivery. An owner can stage a fresh signed CLOSE after expiry. A staged `CLOSE` waits for a terminal retirement outcome or expiry. A staged `RELEASE` waits for the exact signed closure acknowledgement and a tracked hold. Waiting steps report `WAITING_PREREQUISITE`. The staging receipt proves storage, and a worker's signed acknowledgement proves its reported effect.

The usual checks for revision, window, local pins and protected references still apply. The bound pins stay in force until the retiring node closes the operation. Physical failure-domain independence and automated collection of proofs require separate acceptance. Use readers that support this permit before introducing its records into a replica.

The interface has three primary journeys: inspect backup coverage and the last verified copy, preview/apply an owner-signed policy, and select a generation for authorized recovery with a visible result. Russian and English share the same state model. Native form controls, keyboard focus, non-color status labels, zoom and narrow-screen layout are required. Empty/offline/stale/forbidden/error states are tested independently. Restore selection never silently substitutes the latest generation.

Acceptance includes tenant/role isolation, replay and conflicting IDs, stale preview rejection, malicious reports, restart between audit/effect/result, quota/slow-client overload with a reserved stop path, stale-data display and an API consumer. UI/manual accessibility, real installation and target admission remain separate evidence. This contract grants no permission to expose a management port or change a running service.

## Implemented core and remaining integration

The current management candidate implements signed enrollment/revocation records, tenant/domain fences, owner-policy preview/apply, exact configuration retrieval, signed original-age reports and scoped node/job/generation/audit/operation views. The existing worker `control.Fetcher` uses `/v1/config/{node}` with mutual TLS and exact signed bytes; a relay needs a recipient ACL and matching scopes. The command queue now exposes admission, node-only retrieval and signed execution receipts. Worker pause/resume, blocked-job retry, ciphertext scrub and separately authorized local maintenance are connected. Trusted recovery execution, the protected management service and [browser operator journeys](management-ui.md) have isolated checks. Lifecycle and installed-service acceptance remain open.

Enrollment and configuration changes retain an admitted audit intent before their effect. Configuration publication stages an immutable candidate, updates the existing monotonic authority cache and then commits the registry pointer/result. A cache/pointer mismatch is unavailable until the same operation reconciles it. Initial cache writes are quota-accounted. Node reports use two slots per node/domain; the signed pointer changes only after a slot is durable. Replays retain their original observation time. Revoked or changed enrollment makes a retained report stale, not empty or fresh.

Seven process-kill boundaries cover enrollment, reports and configuration; three more cover the worker reporting journal, four cover command publication/acknowledgement, and seven cover worker command execution/format migration. Short race checks include tenant/role isolation, lost/false replies, quota, stale policy/cursors, invalid HTTP input and a reserved command lane under report/inventory congestion. The pause test joins an active TLS transfer while the controller fetch is blocked. These checks do not accept a production installation, UI accessibility or large-scale metadata costs. [Automatic registry reconciliation](management-service.md#pending-operations) has separate bounded restart checks.

Current admission bounds are 128 enrolled nodes, 128 retained domain fences, 2048 ordinary audited operations plus a bounded reserve of 32 pauses, 256 generations and 4096 jobs per report, and 8 MiB per signed report. Configuration retains its 32 MiB limit. Command pages contain at most 32 envelopes and 5 MiB of signed payload, keeping the encoded response below 8 MiB. Large configuration/report requests and command requests have separate slots. Preview capacity remains unknown without a matching volume estimate. Audit export/retention, larger inventories and journal-loss recovery remain open.

## Progress for a running peer job

The executing worker may include `completedBytes` and `totalBytes` in a signed `PEER` job observation. They refer to the current attempt's initial missing set. Both are null when no object is missing, for repair jobs or when a separate process has no live measurement. Zero confirmed bytes with a positive total is a valid observation. The worker checks the accepted configuration, operation binding, attempt and controls before attaching a measurement. A previously signed observation retains its original age. Use the job and generation state to check publication.

## Durable worker reports

Queued transfers receive `updatedUnix` at admission, including work found by peer discovery. Withdrawal and reinstatement update this time. Reading the queue or seeing the same policy again preserves it. For older jobs without an attempt, receipt or timestamp, the worker uses the last saved queue observation. Use a transfer receipt to confirm delivery.

Once the worker has applied the control revision, a hold on the job or its domain changes the reported `QUEUED` or `RETRY_WAIT` phase to `PAUSED`. The scheduler keeps the original retry and attempt count. Removing a domain hold leaves any individual hold in force. A running attempt, a refusal and a completed transfer keep their own reported states.

The reporting client uses pinned mutual TLS, no proxy or redirects and bounded replies. It verifies the exact report digest and original observation time in the acknowledgement. A signed local journal retains one pending report per domain before sending; losing the reply or restarting sends exactly those bytes again. Three process-kill boundaries cover local enqueue, remote acknowledgement and durable local acknowledgement. Explicit owner-signed enrollment renewal preserves the counter and may supersede obsolete telemetry. Missing/corrupt state is not initialized automatically. Network I/O holds a separate delivery lease so local status and renewal remain available.

Worker snapshots read the admitted held filesystem, authenticated generation catalogs and actual job state. `COMPLETE` records publication, while `verification: NONE` and zero verification time explicitly mean no known payload-read timestamp. Logical size and transfer progress are null when unavailable. A running external upload can report the unique ciphertext part bytes durably confirmed by this worker in `completedBytes` and the full signed plan's unique part bytes in `totalBytes`. Reused parts count after verified readback. Missing, corrupt, busy or mismatched local journal evidence leaves both fields null. Use a single worker's observation. Separate workers can confirm the same part. The fields measure progress against the plan. The running phase remains until the ordinary publication and target readback complete. `inventoryState: UNAVAILABLE` differs from an observed empty inventory. The worker refuses to claim a newly cached configuration is already applied. Physical/free bytes describe the whole volume; `accountedBytes` is the separate conservative Outpost ledger. No data-decryption key is used.

Reporter files are charged to the worker telemetry allowance. A full queue/quota blocks reporting without mutating accepted backup jobs or spending backup spool allowance. The report retains up to all 4096 worker jobs; exceeding a bound never silently truncates it. Large reports can require more than the minimum telemetry allowance. Typed transport JSON accepts normal whitespace and field order while rejecting duplicates/unknown fields; embedded signed documents retain canonical byte validation. New unknown-value fields are a candidate format extension: old strict readers are not a supported downgrade until migration acceptance.

During a [catalog conflict](integrity-repair.md#check-a-catalog-conflict), `ManagementSnapshot` reads the conflict and accepted generations under the same replica lock. It sets `inventoryState` to `UNKNOWN` in the existing signed report format. An intact earlier generation retains its `COMPLETE` status and remains available for recovery. This report cannot confirm current copy coverage or count as a surviving copy for retirement. The inventory excludes the rejected catalog. The conflict record stays local. Check the cause locally on the assigned holder. `UNKNOWN` alone does not establish a conflict.

### Peer transfer shortfalls (v9)

Unless v10 is required, use `outpost-management-report-9` and `outpost-management-report-view-9` exactly when at least one job carries `peerCapacity`. Require a positive `configurationRevision`. All pages from that report use `outpost-management-jobs-2`, `outpost-management-generations-2` and `outpost-management-command-status-3` respectively, even on pages without the new field. Reports 1-8 and their pages stay unchanged. Peer discovery (v7) and restore controls (v8) remain optional under their existing rules. The 8 MiB signed limit and the bounds on external copies and audits still apply.

Only a `PEER` job blocked with `phase: BLOCKED` and `errorCode: CAPACITY_BLOCKED` may include the field. Require positive `updatedUnix` and null `completedBytes` and `totalBytes`. The executor must verify its signed local observation against the current signed configuration, exact job, attempt and update time. `PUSH` uses the authenticated receiving peer's observation. `PULL` uses the local receiver's. Omit the field for stale or unverified evidence or a bare HTTP 507. Missing values are unknown. The service marks a v9 report as `STALE` if its configuration revision differs from the one on record or is no longer available. A replay preserves the original digest and observation time.

In this job excerpt, two limits each show a 1 MiB shortfall on the third attempt.

```json
{
  "kind": "PEER",
  "phase": "BLOCKED",
  "updatedUnix": 1800000000,
  "completedBytes": null,
  "totalBytes": null,
  "errorCode": "CAPACITY_BLOCKED",
  "peerCapacity": {
    "direction": "PUSH",
    "attempt": 3,
    "dataBytes": "1048576",
    "spoolBytes": "0",
    "sharedBytes": "1048576"
  }
}
```

`attempt` is an integer from 1 to 9007199254740991. Encode byte shortfalls at refusal as unsigned ASCII decimal strings without leading zeros except `"0"`. For `dataBytes` and `spoolBytes` subtract the corresponding available allowance from the requirement (each shortfall 0 through `2^60`). For `sharedBytes` subtract the local shared allowance from the combined requirement (0 through `2^61`). Clamp each difference at zero. At least one must be positive. The limits overlap. Never add the shortfalls.

All existing readers of that job see only the direction, attempt and shortfalls in this block. It exposes no volumes, capacities or free space, changes no roles, grants no cleanup authority and gives no guarantee that a retry will succeed.

Before explicitly setting `enablePeerCapacityReport` on the executor (default `false`), upgrade all readers to accept versions 1-9 and retain a verified pre-upgrade snapshot of worker and registry state. Replay signed pending reports byte for byte. Disabling emission leaves queued and stored v9 reports intact. Keep compatible readers until those records are gone or a coordinated rollback to verified compatible state is complete.

### Scheduled external audits across generations (v10)

This reporting option covers REQ-23, REQ-37 and REQ-45. The worker bootstrap option `enableExternalHistoryReport` defaults to `false`. By default only the newest complete generation can contribute scheduled audit results. When enabled, the worker may publish saved results for the latest `externalAuditGenerations` complete generations under the active domain policy (0 and 1 both select one, maximum 16). A zero `externalAuditIntervalSeconds` disables scheduled audits. The option changes only reporting. It starts no checks and grants no repair or deletion rights.

Use `outpost-management-report-10` and `outpost-management-report-view-10` exactly when at least one target has an `audit` for two or more distinct generations. Require a positive `configurationRevision` and `externalState` set to `OBSERVED`. Version 10 adds no fields. Peer discovery, `restoreControl` and `peerCapacity` remain optional and can coexist under their respective v7, v8 and v9 rules. With at most one audit per target, keep the previous format selection and limits, including at most 128 audits in v6-9.

- Across the entire v10 report, allow at most 128 distinct audited targets, 16 distinct audited generations and 2048 audits. Reject duplicate audited pairs of `target` and `generation`, even across different operations. Receipts without audits do not consume these limits. Keep the limits of 4096 `externalCopies` and 8 MiB per signed report.
- Keep one copy row per `UPLOAD` job with the same `operationId` and `generation`. Attach an audit only to the `OBSERVED_COMPLETE` row for the exact `COMPLETE` upload selected by the scheduler. Among eligible uploads for a pair, select the latest `updatedUnix`, breaking ties by greatest operation ID. Preserve the original `receiptDigest` and `verifiedUnix`. The latter cannot exceed the job update or audit observation time.
- For `VERIFIED_CIPHERTEXT`, keep the oldest supporting read as `audit.observedUnix`. For failures use `audit.finishedUnix`. The observation must precede or equal completion, which cannot exceed the signed report time. Set `expiresUnix` to the earliest of the domain deadline, the recorded policy expiry and the observation plus the audit interval. It must fall after the observation and within 30 days of it.

All v10 job, generation and command pages use `outpost-management-jobs-2`, `outpost-management-generations-2` and `outpost-management-command-status-3` respectively. As in v9, a missing or mismatched registered configuration revision makes the entire view `STALE`. A valid report from an earlier configuration remains deliverable as history only. Assess current coverage separately for each selected generation. An expired audit or an upload receipt alone cannot confirm coverage.

Upgrade all readers to versions 1-10 and retain a verified worker and registry snapshot before enabling publication. After a lost acknowledgement replay the same signed bytes. Delivery never renews evidence. Disabling the option leaves queued and stored v10 reports intact. Keep compatible readers until those records are gone or a coordinated rollback to verified compatible state is complete.

## Reporting process and local profile

After explicit worker initialization and owner-policy acceptance, provision an owner-signed management enrollment and a private report profile. The management registry must independently admit the same enrollment. The example uses placeholder opaque IDs; substitute the actual service SPKI and domain, and protect the profile/enrollment/key files with private permissions. The worker bootstrap supplies the existing volume binding, TLS identity and CA. No new listener or data-decryption permission is created.

```json
{
  "format": "outpost-report-profile-1",
  "endpoint": "https://control.example",
  "identity": "1111111111111111111111111111111111111111111111111111111111111111",
  "domain": "2222222222222222222222222222222222222222222222222222222222222222",
  "enrollmentFile": "/run/secrets/report-enrollment.json",
  "schedule": {
    "format": "outpost-report-dispatch-1",
    "revision": 1,
    "enabled": true,
    "intervalSeconds": 60,
    "retrySeconds": 10,
    "attemptSeconds": 5
  }
}
```

```sh
outpost management-enrollment-sign --key /private/owner.json --input /private/enrollment.json --output /private/signed-enrollment.json
outpost worker-report-init --bootstrap /private/worker.json --input /private/report.json
outpost worker-report-status --bootstrap /private/worker.json --input /private/report.json
outpost worker-report-loop --bootstrap /private/worker.json --input /private/report.json
```

`worker-report-loop` runs in the foreground as a separate supervised process from `worker-run`. Missing state is an error: only `worker-report-init` initializes the queue. Reporting failures do not stop the backup process. Status includes the original queued/acknowledged observation, enrollment activity and persisted dispatch phase/deadline/error code. Intervals/retries coalesce missed observations rather than reconstructing data that was never observed.

To pause or resume, change `enabled`, increase the schedule revision and run `worker-report-set` with the same bootstrap/profile arguments. Pause cancels and joins active HTTPS while retaining the pending bytes. Retry deadlines are persisted before I/O and survive restart. Changing the profile file alone does not change the persisted schedule or grant. Apply a new owner-signed enrollment explicitly with `worker-report-renew`; snapshot revision fencing prevents observations made under the previous grant from being relabeled. Reporting uses an independent existing-budget handle and cannot reconcile another process's live reservations.

## Command authority and completion contract

Command execution requires a separate owner-signed authority naming the service public key, worker, tenant/domain/repository and writer/authority epochs, permitted command kinds and validity. The service and worker keys are distinct. The exact grant must be admitted by current owner policy; operator roles cannot introduce a grant or expand that policy. Requests carry an expected configuration revision, stable operation/reason and opaque selections. A path, program, credential or recovery key is never a request field. Maintenance carries its separate domain permit; recovery identifies a locally provisioned trusted preset.

The service signs an envelope binding the original actor, node, sequence, configuration digest and request. It limits the execution deadline to the grant/policy lifetime and at most 24 hours after admission. HTTP admission is distinct from completion. A node-signed execution acknowledgement binds the exact envelope, actual start/observation times and result digest. A completed pause/resume also names an applied control revision. Expired unexecuted work may report failure; it cannot report successful execution after the admitted deadline. Historical signature verification remains available after expiry without reactivating authority.

The registry first saves the request and its original actor/policy audit intent, then the signed envelope and publication pointer. An unpublished earlier intent blocks later delivery. All mutation types share the operation-ID collision fence and quota. Admission returns 202; only a valid node-signed result marks execution complete. Queue expiry alone never invents a failed execution because an acknowledgement may have been lost. Pages use scoped revision-bound cursors; restart from the first page after an acknowledgement or cursor conflict.

### Optional command stage on a receipt read

A successful `GET /api/v1/tenants/{tenant}/operations/{operation}` for an admitted command can include the `Outpost-Command-Stage` response header. The service reads it and the unchanged `outpost-management-receipt-1` body from one authorized registry snapshot. The value comes from persisted state.

| Header         | Receipt state          | Evidence                                                                   |
| -------------- | ---------------------- | -------------------------------------------------------------------------- |
| `UNPUBLISHED`  | `ADMITTED`             | No published envelope is recorded.                                         |
| `PUBLISHED`    | `ADMITTED`             | The envelope is recorded. The receiver's signed acknowledgement is absent. |
| `ACKNOWLEDGED` | `COMPLETE` or `FAILED` | The original signed response has been accepted.                            |
| `ABANDONED`    | `ABANDONED`            | The owner resolved an unpublished admission.                               |

Other operations, mutations and errors carry no stage. The local web gateway passes one recognized value only with a matching operation receipt. Missing, unknown or contradictory metadata cannot establish delivery. A repeated signed acknowledgement resolves the same operation. It does not repeat the underlying action.

## Worker command runtime

New workers use `outpost-worker-2`. Its signed control state stores domain/job holds, command sequence fences, original execution acknowledgements and polling deadlines. The worker cancels and joins the previous view before acknowledging an applied control revision. Holds also cover ingress, inventory, observations and autonomous discovery. A new policy or process restart preserves them; replaying an old pause after resume returns the original receipt without applying pause again. Current executable kinds are `pause`, `resume`, `retry`, `scrub`, `maintenance` and explicitly enrolled [trusted restore](trusted-recovery.md).

`worker-controls-migrate --bootstrap FILE` upgrades legacy worker1 under the execution lease, retains an exact state backup and commits the new format atomically. It refuses a running worker. `worker-controls-rollback` preserves current jobs but refuses command history, pending effects or holds. An old reader rejects worker2. Missing command state is not silently initialized. A signed receipt cannot establish physical erasure or compliant behavior by an untrusted administrator.

`command-authority-sign --key OWNER_KEY --input AUTHORITY --output NEW_FILE` prepares a grant; its exact bytes must also be in the signed node configuration. `worker-command-apply --bootstrap FILE --input SIGNED_ENVELOPE` admits a locally supplied signed envelope. A long operation returns `QUEUED` with `completed: false`; a completed operation returns its original durable node receipt. `worker-command-once` and `worker-command-loop` take `--bootstrap FILE --input COMMAND_PROFILE` and use the authenticated HTTPS queue. The loop runs as a separate foreground process, keeps retry deadlines across restart and resumes the same pending operation. Backup execution remains independent. `worker-status` exposes the original command records and delivery state.

The private `outpost-command-profile-1` profile contains `endpoint`, pinned service `identity`, an absolute `enrollmentFile`, `pollSeconds` and `retrySeconds` (1-3600) and `attemptSeconds` (1-300). Bootstrap supplies TLS files and the admitted volume. Profile/enrollment replacement requires restarting this local process; remote commands cannot change endpoint, files or trust. Loss of a reply repeats the stored acknowledgement. If an accepted effect cannot be confirmed before its deadline, the result is `EFFECT_UNCONFIRMED`; durable holds are preserved for explicit reconciliation.

A reopened execution process installs the existing quota before recording an applied control revision. An exhausted journal budget preserves the pending hold and cannot produce a successful acknowledgement.

A retry requires the existing job to be `BLOCKED` and still match the current owner policy. It preserves domain/job holds and upload pins. Upload retry atomically records a bounded one-time token in `outpost-upload-queue-2`; older queue readers reject this format. The worker stores its queued job and signed command result in one state write. A crash between the two journals resumes the same token, and replay after later completion cannot restart the upload. Local `worker-retry` uses the same transaction and refuses to overtake a pending signed retry. Retry completion means the scheduling action was applied; backup completion still requires the job receipt. Expired upload plans and missing/corrupt journals are not silently renewed or recreated.

For a blocked upload, use the job’s `errorCode` and observation time. The worker reports a specific cause only when the failed attempt matches the queued operation, worker, domain, target and signed plan. A missing entry for that target in local `credentialFiles` yields `TARGET_CREDENTIALS_MISSING`. A configured file the worker cannot read can produce `TARGET_LOCAL`. Other codes are `TARGET_AUTH`, `TARGET_CAPACITY`, `TARGET_CONFLICT`, `TARGET_INTEGRITY` and `TARGET_UNSUPPORTED`. Older reports and ambiguous attempts may show `TARGET_BLOCKED`. A retry clears the previous job error when queued. The report carries no credential file paths or remote error bodies.

Command queue format `outpost-management-commands-2` delivers pause/resume before work commands and preserves sequence order within each group. Cursors bind this ordering version; old cursors and old queue readers fail closed. Workers keep independent control/work replay fences, so a later pause does not invalidate earlier work that has not arrived. At most one unfinished control command and 32 unfinished work commands are admitted. Scrub and local maintenance use the bounded asynchronous runtime; trusted recovery uses a separately enrolled private executor.

## Long operations and their observations

`scrub` and `maintenance` share the backup executor's concurrency limit, cancellation and join boundary. The command poller can continue fetching priority pause/resume requests while work is running. Scrub requires an already published generation, reads fresh ciphertext in batches of at most 16 objects/64 MiB and persists progress. It does not turn a receiving generation into a complete backup. A successful result retains the original verification time and digest; replay is historical, not a new scrub. Corruption produces a failed result and preserves the bytes. Quarantine and authorized automatic repair are described in [integrity and repair](integrity-repair.md).

Maintenance additionally verifies the separate domain maintenance signature, exact command operation ID and replica revision. The service transports a bounded opaque permit; admission alone does not validate or execute deletion. The worker rechecks current command authority before retirement and each removal. It retains current complete/receiving dependencies, pins and the latest complete generation. Frozen candidates and an original durable outcome survive a crash between replica work and the node acknowledgement. See [local GC replay and format compatibility](generation-replicas.md). Neither expiry nor a failed/interrupted result proves that no partial effect occurred; `EFFECT_UNCONFIRMED` requires reconciliation.

For a planned window, the maintenance signer runs `outpost maintenance-permit-sign --key PRIVATE_MAINTENANCE_KEY --input PRIVATE_PERMIT --output NEW_SIGNED_PERMIT`. Use format `outpost-maintenance-permit-2` with the ordinary domain, repository, writer epoch, replica revision, operation and retirement list. Include a `window` object with `node`, `startUnix` and `expiresUnix`. Start is inclusive, expiry is exclusive and the window can last at most 24 hours. The worker persists the admitted command before the window and can run it from its signed configuration cache with the center offline. It checks the exact node, current command admission and window before retirement and each deletion. After verifying each candidate's bytes, it checks authorization again immediately before removing the object or catalog. Policy changes, pauses, protected references and expiry can stop the work. A new attempt outside the window requires new authority; historical results remain readable. Enable this format only after updating every executable that can open the replica for maintenance. Older readers cannot validate the new signed permits in the retention ledger.

Use `outpost replica-maintenance-preview --bootstrap FILE --domain ID --input PRIVATE_SELECTION --output NEW_PERMIT_DRAFT` on a stopped worker to calculate candidates. The input format is `outpost-retention-selection-1` with `operation`, `keepLatest`, `olderThanUnix`, `maxRetire`, `startUnix` and `expiresUnix`. The preview reads signed catalog dates and keeps at least the requested number of latest complete generations, all local pins and all unfinished receptions. It selects the oldest eligible generations up to the limit. It leaves the index intact and writes no draft when the candidate list is empty. The draft carries the exact local revision and node. Review the required copies on other nodes separately before signing. The worker checks the revision and all protected references again during execution.

An unstarted expired command obtains a signed terminal result even when no active policy can start the executor. Interrupted work is reconciled under the exclusive execution lease. Command-process cache writes use the existing shared spool budget without taking execution ownership or reconciling another process's reservations.

Reports with long-operation observations use `outpost-management-report-2` and report views use `outpost-management-report-view-2`; v1 reports remain readable and are still emitted when no command observations are present. Older consumers reject v2 instead of silently dropping fields. The independent `commands` collection contains at most 2048 entries and does not share IDs or progress with backup jobs. `GET /api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/command-status` paginates it with the signed report's original observation time and stale/current state. Cursors bind the report digest, scope and route.

For a running `restore`, read `verifiedObjects / totalObjects` as progress **within the indicated attempt**. Each regular file contributes its selected data blocks once, including repeated occurrences of a block. Extra hard links, directory entries, metadata and the final verification pass add nothing. A block counts only after authentication, a matching plaintext digest and a full write into private staging. Samples can skip intermediate counts. Even equal counts leave the restore running until metadata checks, durable publication and the bound receipt succeed.

A positive `totalObjects` is limited to 2,147,483,648 (4,096 descriptors of up to 524,288 blocks). It requires `RUNNING`, a positive attempt number, `cleanupPending`, zero retry time and no error, verification or result. No plan, an empty payload and older workers all report zero over zero. Show progress as unknown then. Queuing, retry, failure and completion clear both counters. A new attempt starts from zero. Only a verified `COMPLETE` receipt supplies the restored byte count. Both integer fields already exist in the command status contract. Upgrade the management reader before restore workers because earlier readers reject nonzero restore counts. Deliver any pending report to an updated reader before rolling it back.

Each observation identifies its envelope, phase, attempts, next retry and original completion time. Scrub includes object progress and original ciphertext verification time; maintenance includes its historical bounded outcome. The result digest identifies the actual durable worker result. A node report is an observation, distinct from the management audit's signed execution acknowledgement; it cannot certify an untrusted administrator's behavior or refresh whole-generation integrity merely because the report arrived recently. Tenant/domain selection occurs before reporting. Ordinary workers receive no data or maintenance private keys.

Periodic ciphertext verification is governed by the signed domain schedule described in [integrity and repair](integrity-repair.md). Its first durable admission promotes local state to worker3 while retaining signed controls. CLI worker status includes bounded per-generation scrub phase, progress and original verification time. Signed generation reports use that time only while the matching publication remains healthy; command observations remain separate. Control migration cannot downgrade worker3 or discard its journal.

Restore commands promote worker state to worker4 and reports to report3. Command-status page version 2 and report view 3 carry the bounded opaque result and explicit cleanup status. Selected decryption never refreshes generation-wide health. See [trusted recovery](trusted-recovery.md) for private enrollment, cancellation, replay and remaining limits.

Unreadable catalogs are isolated and repaired through existing authorized routes. Report4/view4 and generation page2 explicitly mark unavailable metadata while retaining healthy history. Diagnosis writes respect shared quotas and foreign reservations. See [catalog repair](integrity-repair.md#unreadable-catalogs).

The [private management service](management-service.md) now exposes the API from an enrolled volume with mTLS, shared quota, a revision-bound local ACL and automatic intent reconciliation. Its status command preserves foreign reservations. Actual process-kill and CLI checks retain original receipts after restart; deployment, UI and journal lifecycle remain separate acceptance work.

The scoped `GET /api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/policy` contract supplies the browser with selected-domain assignments, opaque sources, node classes, external-target protocols and command grants usable by the current actor. It omits private paths, endpoint URLs, credentials and unrelated domains. The response is bounded to 2 MiB, distinguishes active from historical inactive policy, and never certifies copy coverage. Grants are not a replacement for fresh mutation authorization; a viewer receives no command grants. See the `DomainPolicy` OpenAPI schema.

Owner-only resolution preview and mutation are described in the [service lifecycle](management-service.md#resolving-unpublished-intents). Original request receipts may be `ABANDONED`; the independent resolution receipt is `COMPLETE`. Both remain scoped and separately audited. This path never represents a worker execution acknowledgement.

Version5 [external-copy observations](external-copy-reporting.md) now carry original-age S3-compatible/WebDAV readback receipts. Unknown/missing proof and legacy-report support remain explicit; these observations do not assert current cloud health.

Report6 and view6 carry the latest scoped scheduled audit alongside that historical receipt, with separate observation and expiry times.

## Discovery before a transfer is queued

`outpost-management-report-7` and `outpost-management-report-view-7` add `peerDiscoveryState` and `peerDiscovery`. Upgrade readers before senders. Versions 1-6 keep their original interpretation, including pending reports whose exact signed bytes must be replayed. A legacy report leaves peer discovery unknown. The existing 8 MiB signed limit, sequence, age checks and external-copy observations still apply. A v7 report can carry up to 128 scheduled external audits or none. Generation pages use `generations-2` for views 4-7, and command pages use `command-status-2` for views 3-7.

Use v7 for a domain where this node executes at least one signed autonomous replication rule. A placement edge alone never starts a scan. Include every such rule in ascending `ruleId` order, at most 128, without duplicates or upload rules. Each identifier covers the rule and domain trust as in [peer transfer](peer-transfer.md). The signed row carries only `ruleId`, `phase`, `generations`, `checkedUnix` and the error code when applicable. `OBSERVED` requires a complete nonempty set. If the local journal is missing, invalid or from another revision, use `UNAVAILABLE` and omit the rows. Do not retry a network operation merely to populate a report.

| Phase        | Meaning                                                          | Allowed error code                                                                      |
| ------------ | ---------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `PENDING`    | No saved check. The count and time are zero.                     | Omitted                                                                                 |
| `DISCOVERED` | The most recent check succeeded.                                 | Omitted                                                                                 |
| `RETRY_WAIT` | A later discovery attempt is needed.                             | `CANCELED`, `DEADLINE`, `POLICY_EXPIRED`, `RETRY_REQUIRED`                              |
| `BLOCKED`    | Check policy, capacity, conflicts, data or reader compatibility. | `CAPACITY_BLOCKED`, `POLICY_BLOCKED`, `CONFLICT`, `DATA_INCOMPLETE`, `UPGRADE_REQUIRED` |

For all completed checks, keep the original positive Unix time no later than `observedUnix`. The count ranges from 0 to 256 and may reflect a list obtained before a later step failed. Equal results can retain their original timestamp. A recent report does not imply a recent route check.

The registry checks the exact set against the signed configuration when its revision matches. It accepts a valid older report for delivery continuity without assigning old routes to a new policy. The authorized view derives `peer` and `mode` from the matching active policy and shows `UNAVAILABLE` without rows on a mismatch, expired authority or lack of a verifiable binding. A stale report matching the active policy only supplies history. For `push` this node sends to the peer. For `pull` this node requests generations from the peer. No addresses, private paths, raw errors or new peer requests are involved. A discovered generation does not establish a queued job, a complete copy or a restore.

## Pause one restore

The following contract is published ahead of the optional worker feature. Do not send the new fields until the command reader, reporting process and executor on the trusted node run the same supporting revision. An owner enables `enableRestoreControl` in their shared private worker bootstrap only after upgrading management, recovery tooling and report readers. It defaults to false. The feature applies to newly admitted restores. It grants no recovery keys or permission to start a restore.

Use the existing command endpoint with `kind` set to `pause` or `resume`. An owner or operator needs the matching signed grant and the usual tenant, domain, revision and expiry. Send **both** `restoreOperationId` and `restoreEnvelopeDigest` from the same current observation. Use a fresh `operationId` for the control. Do not include `job`, generation, preset, versions, a maintenance permit or a retention grant. A missing half, null, empty, malformed, repeated or incorrectly capitalized selector must be rejected. A request without selectors still controls the entire domain. A transfer job ID never selects a restore.

The service verifies a fresh matching signed observation, an unacknowledged original command on the same node, its envelope digest and active policy. An accepted control is a durable intent. Reconcile a lost reply using that same control ID and request. The worker verifies the target again and persists only that restore's desired state. The signed pause acknowledgement requires the selected attempt to have stopped. Sibling transfers, domain controls and their control revisions remain independent. An individual resume preserves any domain pause. It does not extend an expired grant. A resumed attempt starts its own block count.

| `restoreControl` | Action                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `AVAILABLE`      | Pause the identified restore. A separate domain pause may already apply.                                               |
| `PAUSING`        | Wait for this attempt to stop and check its acknowledgement.                                                           |
| `PAUSED`         | Request an individual resume. Check the domain separately.                                                             |
| `LOCKED`         | The reader committed the publication decision. Check the outcome. Neither pause nor resume can withdraw that decision. |
| Absent           | No individual controls. Refresh the original operation and check compatibility.                                        |

The worker records the publication decision under the same lock as the pause. It does so before making a directory visible. A crash in this interval can leave `LOCKED` without a visible directory. Only a verified restore receipt proves success. Keep the staging area, pin and journal until the result is reconciled. A terminal restore has no individual control.

### Report compatibility for restore controls

When `restoreControl` is present, a restore with zero attempts must be `QUEUED` and either `AVAILABLE` or `PAUSED`. Only a restore with at least one attempt carries `cleanupPending: true`. A positive `nextAttemptMillis` is required exactly in `RETRY_WAIT`. The timer never overrides a pause.

The signed `outpost-management-report-8` and projected `outpost-management-report-view-8` require at least one pending restore with `restoreControl` and a positive configuration revision. Older reports omit that property. Every command page of a v8 report uses `outpost-management-command-status-3`. A single page may contain no controlled restores. Generation pages keep version 2. External copies and audit bounds follow v7. Peer discovery is optional and follows v7 when present. The signed limit stays at 8 MiB.

Replay old pending reports byte for byte. Never feed an enabled queue or volume to an older command client. One unknown envelope may prevent that client from processing the rest of the page. Before enabling, retain a verified pre-upgrade snapshot of the worker state and management registry. Once a new intent, report or control has been recorded, keep a compatible reader. Do not downgrade in place. Reconcile queued deliveries, holds and visible outputs before using a coordinated rollback snapshot.

## Never-admitted request refusal

Owner-only POST `/api/v1/tenants/{tenant}/operations/{operation}/refusal-preview` verifies the retained original command or signed configuration. POST to the sibling `/refusal` confirms the separately identified resolution and atomically fences both IDs. This requires the admitted healthy registry journal copy;404 alone is not absence proof. Receipt reads and ordinary resolution retries support lost replies. See the [service contract](management-service.md#never-admitted-request-refusal) and [browser flow](management-ui.md#never-admitted-request-refusal).

## Pause under load

`TestWorkerPauseCompletesThroughBusyManagementAPI` holds both ordinary request slots open during a peer upload. Ordinary queries must return HTTP 429 before and after the command. The owner submits `pause` through the management API. The worker must cancel the active PUT, apply the pause and acknowledge that exact operation. After releasing the two slots, compare the final receipt with the worker's signed acknowledgement. HTTP 202 alone only confirms admission.

## Receiver report collection

The optional owner route `/api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/report-pull` reads local status with GET. POST accepts `outpost-report-pull-control-1` with `expectedRevision` and one action, `collect`, `enable` or `disable`. A stale revision or active attempt returns 409. A completed exchange can return HTTP 200 with phase `FAILED`. Check the phase before treating delivery as successful. Neither request accepts a destination or credentials. See [report collection](report-pull.md) and [the OpenAPI contract](../management.openapi.json).

For a local retention preview use a new operation ID. A closed retirement, an existing maintenance record or an already frozen plan prevents reuse of the ID. Resume the original operation with its original permit if needed.

## Source schedule assignment

The owner and source consoles implement this [opt-in workflow](source-scheduling.md#scheduling-from-the-management-service). An installation receipt records an event. Consult the source for any subsequent local hold and consult the catalog before claiming coverage.

This is the version 1 contract for one previously approved direct source in a receiver policy. Its [five management operations](../management.openapi.json) use `/api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/source-schedule`. The path names the receiver. The source opens the connection to the management service. All requests use mutual TLS. Writes require `X-Outpost-Request: 1` and the existing origin checks.

- **Owner.** GET returns `NONE`, `PENDING`, `APPLIED` or `REFUSED` for the active grant. POST carries a random operation ID, expected revision (initially zero), policy digest, source, profile, desired enabled state and interval in whole minutes from 15 to 525600. A matching replay of the current operation returns its status. A different body under the same ID or an obsolete revision conflicts. An assignment cannot specify paths, recipients, keys, shell commands or storage accounts.
- **Source.** GET `/assignment` returns the exact signed order as standard base64, or an empty document before the first assignment. PUT `/receipt` returns the installed local revision and the order digest. Only the matching active trusted source with an explicit relay permission for this receiver may fetch and acknowledge. Merely reading another node's policy gives no authority to schedule its work.
- **Binding.** The current owner-signed configuration, the exact ingress grant, both active enrollments and their matching tenant, domain, repository and writer epoch must permit direct transfer. Bind the order to the service identity, policy digest, source, profile, receiver and operation. Validity ends at the earliest applicable enrollment, configuration, domain or grant deadline. A changed policy requires a fresh assignment and local review. An offline source can continue only inside the last accepted window. A disconnected source may miss a pause until reconnecting.
- **Local decision.** The source owner explicitly selects the pinned service identity and a minimum interval for this profile. Local mode remains the default. Apply only increasing revisions or the identical current document. An enabled schedule waits one interval by default. An interrupted operation resumes under its own ID. Preserve an emergency local pause across new orders and restarts. On reconnect, repeat the same signed installation receipt after a lost response. An applied receipt only confirms schedule installation. Backup creation, destination verification and successful restore use separate evidence.
- **Start on application.** The immediate variant requires `outpost-source-schedule-control-2` with `enabled: true` and `startNow: true`. The service signs `outpost-source-assignment-2` and returns `outpost-source-schedule-status-2`. Ordinary orders use version 1 without `startNow`. Reusing the operation ID must also match the first-run choice. A new immediate order is eligible before the first assignment, after an applied pause or after refusal. The source console supplies local permission `allowImmediate` only for installation of this variant. Neither reviewing a revision nor receiving the order grants permission. Upgrade the dashboard, private source console and CLI together. Preserve all three states before upgrading. Old readers reject the new fields. Rollback requires a consistent snapshot from before the first such order and reconciliation of later generations.

A source that has verified the current order but cannot accept its interval sends PUT `/refusal` with format `outpost-source-assignment-refusal-upload-1` and the signed document in standard base64. The same relay permission as for a receipt is required. The signed reason `INTERVAL_BELOW_LOCAL_MINIMUM` requires `minimumMinutes` greater than the requested interval. A successful response echoes the order digest, revision and minimum. An exact retry leaves the audit and receipt state unchanged. A competing receipt or different refusal conflicts. The owner sees the requested settings plus `refusalReason` and `minimumMinutes`. GET `/assignment` returns 409 until a new order supersedes the refused one. The service records `SOURCE_SCHEDULE_REFUSAL` with the server's receipt time.

For `SourceAssignment`, `SourceAssignmentReceipt` and `SourceAssignmentRefusal`, serialize the exact fields in the [schema](../management.openapi.json) property order as compact UTF-8 JSON. Exclude `signature`, prefix the format string and one zero byte, then sign with Ed25519. The service uses its pinned TLS identity for the order. The source uses its enrolled TLS identity for the receipt or refusal. Public keys and signatures use padded standard base64. IDs and SHA-256 digests are lowercase hexadecimal. `orderDigest` covers the complete signed order bytes. A duplicate receipt cannot refresh the application time. Reject unknown fields, wrong identities, scope or content changes, and expired or conflicting input.

## Source schedule observations

The [observation API](../management.openapi.json) implements REQ-37, REQ-45 and REQ-49. The optional observation describes the source's local schedule after installation. `APPLIED` still confirms installation even if no observation arrives. Telemetry cannot admit a source, install or acknowledge an order, start a backup or prove coverage or recovery.

Use `/api/v1/tenants/{tenant}/nodes/{node}/domains/{domain}/source-schedule/observation` over the same mutual TLS channel. Keep the assignment's scope, policy, grant, identity, expiry and write checks, including both active enrollments. Only the scoped owner can GET. Only the exact assigned source with the `node` role and explicit relay permission for this receiver can PUT, and only for the current installed order. A local hold overrides the assignment. While held, the source does not poll for new orders.

The following PUT body and response are symbolic and shortened. The placeholders cannot be submitted.

```text
PUT .../source-schedule/observation
{"format":"outpost-source-observation-upload-1","document":"<base64>"}
{"format":"outpost-source-observation-view-1","tenant":"<id>","node":"<id>","domain":"<id>","source":"<id>","profile":"<id>","configurationDigest":"<hash>","revision":3,"orderDigest":"<hash>","state":"CURRENT","observation":{...}}
```

`document` is canonical padded standard base64 of the exact signed compact UTF-8 JSON without a trailing newline, at most 8192 decoded bytes. Omit local paths, unrelated identifiers, keys and raw error messages. Use this strict `SourceObservation` field order. A trailing `?` marks an optional field.

```text
format tenant node domain source profile operationId revision orderDigest
localRevision observedUnix updatedUnix enabled hold blocked phase nextUnix
retryUnix? lastSequence lastGeneration? lastCompletedUnix? attempts errorCode? signature
```

- Set `format` to `outpost-source-observation-1`. Bind the scope, assignment operation, revision and signed order digest to the installed order. Both the assignment revision and local schedule revision must be positive. IDs and digests use 64 lowercase hexadecimal digits. Reject extra fields. Sign the format string, one zero byte and the canonical JSON without `signature` using the source's enrolled Ed25519 key. Encode the 64 signature bytes in padded standard base64.
- `enabled`, `hold` and `blocked` are booleans. A hold requires `enabled=false`. The phase is `PAUSED` exactly when disabled, otherwise `READY`, `RUNNING` or `RETRY_WAIT`. `nextUnix` is positive. `lastSequence` and `attempts` are nonnegative integers. Include both `lastGeneration` and positive `lastCompletedUnix` exactly when `lastSequence>0`. If supplied, `retryUnix` must be positive. Times are Unix seconds.
- Omit `errorCode` when clear. Otherwise use only `CANCELLED`, `TIMEOUT`, `COPY_THRESHOLD_PENDING`, `AUTHORITY_UNAVAILABLE`, `CAPACITY`, `SOURCE_CHANGED`, `IO_UNAVAILABLE`, `SCHEDULE_CHANGED` or `EXPORT_NOT_ADVANCED`.

GET and PUT return the same view. The order revision is a nonnegative integer starting at zero. Include `orderDigest` exactly when there is a current order. For each installation, `observedUnix` must be at or after application and no later than the service clock. A later observation may replace the previous one. Reject earlier observations and different bytes for the same second. Replaying identical bytes preserves the original time. `updatedUnix` records the local schedule update.

`NONE` omits `observation` until evidence exists for this installation. `CURRENT` and `STALE` include the signed object. Age runs from `observedUnix` with the report's `maxAge` capped at 120 seconds. Show stale data as history with its time. Distinguish loading, denied access, offline and errors from `NONE`. Check the source locally if freshness is unknown.

The source console runs `source-schedule-observe --bootstrap FILE --input OBSERVATION` against an exact local schedule and the pinned policy. The command returns a signed document and performs no upload. The console sends it after the installation receipt is acknowledged. The service keeps one replaceable observation file per order under the registry lock. Each read verifies the signed document again. A later update cannot roll back the local revision, update time or completed generation. The same sequence keeps its original generation ID and completion time. Damaged evidence returns an error. This optional status is separate from the registry snapshot. If it is absent after recovery, wait for the source to report again.

Upgrade readers before enabling uploads. To roll back, stop observation uploads first, then revert readers. Keep schedules, installation receipts and local holds intact. Treat an unsupported endpoint as unavailable.
