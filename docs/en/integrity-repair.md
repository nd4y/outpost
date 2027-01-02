# Integrity and replica repair

[Русский](../ru/integrity-repair.md)

Fresh ciphertext verification records a missing or corrupt dependency in replica state 4 or later. A replica already using state 5 or 6 keeps that format. Every admitted generation referencing that object loses its complete publication status. Catalog export, independent kit export and healthy-source discovery reject affected generations. Existing generation, kit and restore pins remain retention roots. Detection does not erase damaged bytes or create a new file version.

Maintenance verifies every published generation before creating or resuming a deletion plan. If an object is missing or fails the size or digest check, the replica marks every dependent generation as damaged under the same lock. The newest healthy generation remains available. Pins, other objects and any pending plan stay intact. A failed metadata write reports both errors and stops deletion. A transient read failure also stops deletion and leaves the integrity verdict unchanged.

## Periodic ciphertext checks

The signed domain field `scrubIntervalSeconds` enables periodic local verification. Zero disables it; positive values are bounded from 1 second to 30 days. Operators should choose an interval appropriate to their admitted data volume and storage budget. The worker launches at most one batch per second, with up to eight objects and 8 MiB of payload. Scrubs use free slots in the same bounded queue as backup transfers and commands. A configured interval is a desired revisit time, not a promise that an arbitrarily large corpus finishes within it.

Each cycle gets a fresh durable verification window. Restart and cancellation resume the same window; a new cycle actually reads the payload again. Detected corruption revokes publication and lets explicitly authorized repair discovery act. After repair, a new window verifies that damage incarnation. Signed generation reports expose `CIPHERTEXT` and the oldest supporting read time only for a currently healthy generation with a matching completed scrub. Metadata polling never refreshes that time. Trusted decryption verification is a separate operation.

With periodic checks enabled, a worker can recover an older publication even when the donor only retains a newer generation. Once the newer generation repairs their last damaged shared object, the older one stays unavailable in `RECHECK_PENDING`. The worker rereads all its dependencies locally before publishing it again. The check is tied to the current damage record. A catalog conflict, a damaged catalog or another known bad dependency prevents publication. A reception that never completed cannot enter this recovery path.

The first scheduled check promotes local worker metadata to `outpost-worker-3`. Existing worker1/worker2 state remains readable; worker3 requires signed controls and a bounded scrub journal. Older writers reject it. Control migration preserves worker3, and rollback that would drop scheduled evidence is refused. The schedule journal admits at most 4096 generation entries. Pause, schedule withdrawal, configuration expiry and volume loss use the shared cancel-and-join lifecycle. Quota admission precedes payload reads; failed attempts retain progress and bounded retry deadlines.

When the scheduled verification journal is full, the worker reclaims entries for generations absent from a successful inventory of the same local domain, repository and writer epoch. It preserves entries for any recorded generation, including incomplete or damaged generations, and for checks that still have a result in flight. If all slots remain in use, existing windows can continue and new windows wait without interrupting other work.

A worker reading an object for peer transfer or external upload checks its identifier and length against the catalog first. A missing or corrupt object in a completed generation makes every publication with that dependency unavailable as soon as the worker persists the finding. The worker retains the pins and reports the latest unaffected complete generation. Reopening the replica preserves the finding. An invalid reference, cancellation before reading, or an object still expected during initial reception cannot trigger that transition.

If the worker cannot record the damage, the read fails with both errors. Treat the previous inventory as unconfirmed, restore the metadata write budget and repeat the read or run verification. Require current inventory and a successful repair before relying on the affected copies.

## Verified replacement

An explicit repair transfer accepts only the size and SHA-256 digest in an authenticated catalog. Before replacing an existing object, it persists a bounded repair intent and copies the original regular file into `quarantine/objects`. The quarantine copy is synced and checked before atomic replacement. Missing and empty originals have distinct records. Links, special files, oversized originals, changed evidence and quota denial stop the operation. Quarantine uses data capacity and is excluded from ordinary generation GC.

Replacement does not publish a generation. Each affected generation must complete a verification window over its entire dependency closure. Shared healthy objects need no network transfer. A durable repair record retains the original detection and completion times; replay does not refresh them. Quarantine and the repair journal survive restart and process termination. The current journal admits at most 1024 repair cases and fails closed at capacity. Automatic quarantine deletion is not implemented.

## Authorized autonomous repair

An owner-signed replication rule can opt into `repair: true`. This grants repair only along the existing domain, placement edge, direction and peer identity. Ordinary replication rules do not grant repair. The receiver creates an opaque incarnation token for detected generation damage. A new damage event after recovery changes that token, so an old repair cannot overwrite a later incident.

For pull, the receiver compares its local repair needs with the source's healthy inventory. For push, the sender reads bounded repair metadata from the receiver over its existing outbound HTTPS connection. The metadata endpoint requires the exact current push rule and mutual TLS. It exposes opaque generation IDs, sequence numbers and tokens; it creates no reverse connection and discloses no file names.

Discovery creates a separate immutable repair job bound to the rule, generation and token. Prior transfer jobs and their receipts remain unchanged. Both ends require explicit repair permission, and every incoming transfer must match the derived operation. Configuration expiry, withdrawal, pause and volume admission continue to apply. A push repair performs fresh readback; a pull repair verifies the local closure. A repaired object is not evidence that the underlying medium is healthy.

With `repair: true` the worker checks the receiver's needs before it reserves queue space. A need must match both the generation and sequence in the donor's current healthy inventory. Only new jobs consume slots. If the batch would exceed 4096 journal entries, the worker can store the matching repairs that fit and reports a capacity error for the remaining work. Ordinary new transfers are admitted together. A conflicting binding or obsolete authorization stops the write. Existing confirmations, pauses and in-progress attempts stay in place.

The needs request uses at most three quarters of the time remaining in the discovery attempt. If the request fails, the worker still tries to queue ordinary copies before the deadline and reports the failure. Check discovery again after connectivity returns. A queued repair still has to run and pass verification. A full journal has no free slot, even if some jobs are complete.

Each repair can involve several requests and durable writes. When diagnosing a deadline, check both the signed `attemptMillis` per request and `operationMillis` for the whole attempt. Omitting the latter gives the entire attempt the same time as one request. The two repair fixtures cover both settings with a five-second request limit and the same receipt checks.

## Unreadable catalogs

An unreadable or missing catalog isolates its generation, without hiding healthy history. Opening a replica performs no diagnosis writes: the first admitted operation persists the damage in `outpost-replica-state-5` or later. A recorded conflict or retired sequence stays in state 6. The original sequence fence and retention pins survive. Garbage collection refuses to infer dependencies from missing metadata and stops until catalog repair. Existing state4 remains readable; state5 must not be downgraded.

Authorized push/pull repair checks the previously accepted catalog digest, length, writer signature and current damage token. It preserves original regular bytes in `quarantine/catalogs`, records missing and empty originals separately, and rejects symlinks without following them. Catalog and object repair share a limit of 1024 durable cases. Restoring metadata does not make payload healthy: a fresh complete verification window must precede publication.

Reporting processes use the same shared write budget for new diagnosis. They do not clear another process's reservations. A generation with an unavailable catalog retains its opaque ID, sequence and pin status, with `metadataState: UNAVAILABLE`, `CORRUPT`, zero unknown creation/object counters and null logical size. It claims no verification. These records require signed report4, report view4 and generation page2; older formats reject the new field. Healthy entries keep their own metadata and original verification age.

## Read the local damage ledger

Run the following command on the worker host with its existing private bootstrap. The worker must be a current holder in the signed domain policy. The command reads the selected catalog and the recorded damage ledger without reading payload objects.

```sh
outpost worker-replica-damage-status --bootstrap FILE --domain DOMAIN_ID --generation ID
```

The command prints opaque file/version IDs for recorded damage in the selected replica. `CATALOG_UNAVAILABLE` has a null affected list because the catalog cannot supply that mapping. `RECHECK_PENDING` identifies a generation that still needs verification. `NO_RECORDED_DAMAGE` describes the ledger at read time. Scheduled scrubs and trusted content checks establish health. Permanent loss across holders requires separate evidence; offline holders remain unknown.

## Check retained media warnings

Run on a current holder. The worker checks the enrolled volume and signed policy before and after the read.

```sh
outpost worker-replica-media-status --bootstrap FILE --domain DOMAIN_ID
```

The `outpost-replica-media-status-1` result describes the retained history for one domain on this replica. It omits file names, identifiers and repair tokens. A missing or unreadable index fails the command. A relay without a holder role cannot read this report.

- `MEDIA_SUSPECTED` means at least one repair found different bytes on disk. A successful repair or removal of the affected generation does not clear the warning.
- `REVIEW_REQUIRED` means there is unresolved damage or evidence of a missing file, with no recorded mismatch.
- `NO_RECORDED_EVIDENCE` means neither condition is recorded. Use a fresh scrub and separate hardware diagnostics to assess the device.

`active` and `completed` count incidents by repair stage. The repair intent records the original condition, so `mismatches` and `missing` include active and completed intents. They exclude damage still waiting for a repair source. `lastDetectedUnix` is the latest detection time of any incident. `lastMismatchDetectedUnix` refers only to mismatches. Both use Unix seconds and zero for no observation. `signedIndex` tells you whether this index carries a node signature. The command reads the index without scanning stored files or changing the journal.

## Check a catalog conflict

Run this command on the holder with its existing private bootstrap. Select the domain, without a generation selector.

```sh
outpost worker-replica-conflict-status --bootstrap FILE --domain DOMAIN_ID
```

The worker checks the volume and the active signed policy before and after reading the local replica index. Only an assigned holder can read the result. Transit rights alone are insufficient. If the policy changes during the read or the index is unavailable, the command returns an error. It reads no payloads or catalogs, creates no missing lock and writes no diagnosis.

The CLI result uses `outpost-replica-conflict-status-1` and omits both catalog IDs.

- `CONFLICT` includes the `sequence` of the first recorded fork. Two different signed catalogs claimed that sequence in the same repository and writer epoch. The worker blocks new publication pending review. It does not choose a branch automatically. Restarting or submitting a higher sequence leaves the conflict in place.
- `NO_CONFLICT_RECORDED` omits `sequence`. It only describes the local index at read time. Other holders and payload integrity need separate checks.

An intact, previously published generation remains available for recovery by its accepted ID. The rejected catalog does not become a recovery source. The [worker report](management-api.md#durable-worker-reports) keeps the accepted history and marks the inventory `UNKNOWN`. This command cannot resolve the conflict.

## Assess loss across local copies

On the owner's trusted host, assess the exact generation against read-only materialized views whose underlying file contents stay frozen until the assessment completes. Each view needs the exact signed catalog at `catalogs/<generation>` and an `objects/` directory on the same mounted filesystem. Use the original signed catalog and generation trust. Before setting `exhaustive` to true, account for every possible holder and any separately retained copy or kit that could supply the generation. Include those copies as admitted materialized views when available. List a possible holder without a directory when its view is unavailable.

Use absolute paths and opaque holder IDs in the private scope file. Keep the field order in the example. Restrict the scope file, trust file and catalog to owner permissions.

```json
{
  "format": "outpost-replica-loss-input-1",
  "exhaustive": true,
  "catalog": "/private/original-catalog.json",
  "holders": [
    { "holder": "HOLDER_WITH_VIEW_ID", "directory": "/snapshots/holder" },
    { "holder": "HOLDER_WITH_UNKNOWN_VIEW_ID" }
  ]
}
```

Run the assessment with the independently retained scope digest and a new absolute private report path outside all declared views.

```sh
outpost replica-loss-assess --input PRIVATE_SCOPE --sha256 SCOPE_SHA256 \
  --trust TRUST --generation ID --output /private/new-replica-loss-report.json
```

The assessment authenticates the catalog and checks ciphertext object lengths and digests without decrypting file names or using the owner's decryption key. It reads up to 16 declared materialized views. The report lists affected files and versions by opaque ID and records the scope file's SHA-256 and the observation time. The new report is the only write.

- `LOSS_CONFIRMED_IN_DECLARED_SCOPE` means that a required object is missing or corrupt across the complete declared set. Read the saved report after exit code 4 (`UNRECOVERABLE_IN_DECLARED_SCOPE`).
- `UNKNOWN` means that unresolved objects could still exist in another copy or an unreadable view. An offline holder or a read error leaves its contents unknown.
- `ALL_REQUIRED_OBJECTS_FOUND` means that every required ciphertext object has a verified instance somewhere in the set. Different copies can supply different objects. Independent restore still requires a separate recovery check.

For synthetic acceptance, prepare a signed catalog with an affected version and an unaffected control. Use fresh isolated views to check three cases. The same required object is missing across the declared set. Each required object exists in at least one view, with damage varying between views. An unavailable view might contain the missing object. Check the report states and opaque affected IDs against the fixture. Record the evidence for the declared local set.

## Restore from complementary copies

Use a frozen local replica and one or more independent S3-compatible or WebDAV readers. Choose the exact signed catalog from a trusted source. Store this separate private scope in the field order shown. Use absolute paths and replace identifiers and hashes with the full lowercase SHA256 values. Hash the exact bytes of each ordinary `outpost-external-recovery-1` profile and then of the scope. Check the digests independently of the storage being examined.

```json
{
  "format": "outpost-external-loss-input-1",
  "exhaustive": true,
  "catalog": "/private/catalog",
  "holders": [{ "holder": "HOLDER_ID", "directory": "/snapshots/replica" }],
  "readers": [
    { "target": "TARGET_ID", "profile": "/private/reader.json", "sha256": "PROFILE_SHA256" }
  ]
}
```

List at most 16 distinct holders and readers combined. The local list may be empty. An unavailable local holder can omit its directory. Do not mix archive plans with this mode. Keep reports and output outside the views and use fresh destinations.

```sh
outpost replica-loss-check-external --input PRIVATE_SCOPE --sha256 SCOPE_SHA256 \
  --trust TRUST --generation ID --output NEW_PRIVATE_REPORT
outpost restore-external --bootstrap PRIVATE_SCOPE --scope-sha256 SCOPE_SHA256 \
  --trust TRUST --generation ID --key RECOVERY_KEY --version VERSION_ID --output NEW_DIRECTORY
```

The first command needs no decryption key. It checks ciphertext length and hash locally, requests missing objects only under the exact completed catalog and checks that catalog again before crediting the reader. A refused, missing or corrupt remote object never proves permanent loss. If any object remains unresolved the report lists the affected opaque versions under `unknownVersions`, sets `UNKNOWN` and exits with status 4. The local-only command `replica-loss-assess` cannot open these profiles or authorize HTTP.

The second command is independent. A report is no substitute for reading and verifying the selected bytes. Omit `--version` to restore the generation or pass the usual `--input` selection instead. Local copies have priority. Each remote reader must return the exact pinned catalog before supplying any objects. Missing or damaged parts can come from the next declared reader. An invalid profile digest stops the operation before HTTP. Unavailable credentials exclude only that reader. A pause is bounded by the credentials of readers that supplied objects. Recovery verifies the selected data and mandatory attributes before publication. It never advances to a later generation or repairs a source in place. Without `--scope-sha256`, the existing single-reader interface still applies.

The whole-generation case in `TestRecoveryFromDeclaredViews` restores two files and requests only the matching catalog and the one missing pack from the remote reader. Selecting just one version still excludes the other file even when all its objects are local.

## Evidence and remaining acceptance

`TestCLIReplicaLossAcrossMaterializedHolders` (AT-13) runs `replica-loss-assess` against two independently populated local copies. Together they initially cover all objects. If the second holder is offline or unreachable, the two versions sharing a missing block remain `UNKNOWN`. An incomplete scope cannot produce a report. Once the second copy of that block also fails its digest check, the command must return `UNRECOVERABLE_IN_DECLARED_SCOPE` with exit code 4 and identify exactly those two versions.

The test compares both copies before and after each assessment, rejects output inside the second holder and checks the report for path disclosure. It covers the command and its exit mapping. Discovery and repair over the network have separate tests.

Short isolated tests cover shared dependencies, pins, missing/empty/unsafe entries, quota denial, quarantine tampering, six actual SIGKILL boundaries, both HTTPS directions, stale-token rejection and independent restoration. A three-node worker scenario repairs both a relay and an outbound-only receiver after restart from unchanged signed configuration. Exact command/source evidence is retained by the owner; these checks do not establish large-scale or production acceptance.

[Trusted content verification and affected-version reporting](trusted-verification.md) are available as independent primitives. [Managed trusted execution](trusted-recovery.md) and local catalog repair have short integration checks. [Scheduled external repair](external-upload.md#enable-repair-of-missing-parts) covers confirmed missing parts of the latest complete generation when both the domain policy and the planner delegation allow it. Older generations can be audited. Conflicting content requires separate handling. The local warning alone cannot diagnose a physical device. Large-file results are tracked separately. Absence of an authorized healthy source leaves the damage unresolved. The current inventory bounds are 256 generations and 32768 dependencies per generation.

An explicit owner-approved upload plan can re-add missing immutable data after an external audit. The worker preserves conflicting bytes and blocks that operation. A separately admitted target can replace the damaged copy after independent restoration succeeds. Short tests cover both paths and preserve the original receipts. [Repair a selected external copy](external-upload.md#repair-a-selected-external-copy).
