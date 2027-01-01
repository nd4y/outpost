# Prepared application exports

[Русский](../ru/prepared-exports.md)

The source agent can capture a closed export created by a separately configured native application producer. The private `outpost-source-agent-prepared-1` bootstrap declares `profile.consistency: "application"` and binds the producer's public key, method, original timestamps and exact file inventory. The producer must finish its consistent export before signing it. `producer-signed` status identifies this attestation; a signature or matching file hash alone does not establish application consistency.

This provider consumes completed native views. The configured application producer creates its consistent export. The local Btrfs producer can create a read-only snapshot on an admitted staging tree. Shared configuration supplies signed policy, while the private source profile selects the local producer. The executable supports ordinary best-effort sources separately and refuses unsupported consistency providers.

## Local source console

Use [an existing profile](worker-install.md) in `source_console.py --config /absolute/console.json` with the verified CLI from the same commit. For this panel choose a single installed `outpost-source-agent-prepared-1` profile, direct HTTPS and one trusted receiver. Use one include rule for the entire export, no exclusions or native release tickets. For manual use, omit scheduling and the control endpoint. This profile does not support central assignment or renewal in the panel. The initial wizard cannot grant producer trust or change the method.

The operator installs the producer's public key and limits in the private bootstrap. Keep the signer separate. The inventory limit is at most 4,096 entries and the producer's byte ceiling must fit the source profile. Keep the private manifest pointer outside the data, runtime and console directories. The producer may replace it atomically between exports. An absent pointer can still allow inspection of a frozen operation. Finish the export before starting a new capture.

Select the profile and confirm the capture. After completion, compare the export sequence and original UTC times on the panel with the producer's record. Sequence numbers can skip. They are independent of backup generation numbers. The panel displays an attestation only after the agent has checked the durable checkpoint. It does not create an export, prove database consistency or release a snapshot.

If the producer has not advanced, `EXPORT_NOT_ADVANCED` keeps the last confirmed times and generation. An invalid signature, an ambiguous CLI result or inconsistent evidence cannot confirm a new copy. If the panel offers a status check, use it before another capture. `EXPORT_HEAD_CONFIRMED` confirms the previously recorded head only. Check the producer and explicitly authorize the next capture. Keep the producer's selected view until the source reports its release condition.

### Schedule a check for a new export

On one installed profile use `--config /absolute/console.json --control-endpoint HTTPS_ORIGIN --schedule-console` and [mount the pinned policy and source identity](source-scheduling.md#scheduling-in-the-source-console). Use the same options on restart. Keep one direct receiver. Leave central dispatch, standby receivers and renewal files out of this installation.

Review the profile and create a paused schedule. Select the interval, then enable it. The first check is due after one interval unless you explicitly request an immediate check. The application still prepares, closes and signs each new export separately. Keep the last view available until the agent confirms release.

When the signed sequence is unchanged, `RETRY_WAIT` with `EXPORT_NOT_ADVANCED` keeps the last generation, checkpoint and original observation time. No new history entry is due. Check the producer and the next retry time before considering a manual intervention. Publishing a later valid export allows the next authorized pass to advance. A signature, policy or checkpoint mismatch must be resolved separately.

## Private enrollment

Keep the source-agent bootstrap, volume binding, HTTPS identity, recovery owner and writer authority described in [source-agent.md](source-agent.md). Use a new runtime directory for this provider; changing an existing best-effort bootstrap is not a migration. Enroll the existing private parent containing immutable export directories with `source-probe`. It must be disjoint from runtime storage.

Change the bootstrap format to `outpost-source-agent-prepared-1`, set `profile.consistency` to `application`, and add:

```json
{
  "prepared": {
    "trust": {
      "profile": "PROFILE_ID",
      "origin": "ORIGIN_ID",
      "method": "native-application-export-v1",
      "producer": "BASE64_ED25519_PUBLIC_KEY",
      "maxBytes": 1073741824,
      "maxFiles": 4096
    },
    "manifestFile": "/private/current-export.json"
  }
}
```

These are placeholders within the complete private bootstrap. Profile/origin must match the source profile, and the producer byte limit cannot exceed `profile.maxSourceBytes`. The method is a locally agreed identifier, not an executable name. The manifest is bounded to 1 MiB and 4096 regular files. Paths remain relative to the enrolled producer parent; source filenames stay private.

The selected export must contain only the signed regular files and their necessary parent directories. Missing or extra files, extra empty directories, symbolic links, hardlink aliases, mount crossings, traversal, changed identity or changed content are refused. All selected entries must belong to the source's admitted domain. Split application exports into separate explicitly consistent profiles if their placement policies differ; silently excluding part of an admitted export is not allowed.

## Required file attributes

On a new private enrollment you may set `prepared.trust.requiredFileXattrs` to a sorted array such as `["system.posix_acl_access","user.backup"]`. Use the same trust settings on the native producer. Omit the field for the v1 contract. An empty list, null, duplicates, unknown namespaces and different ordering are refused. List 1 to 64 names in ascending ASCII order. Each name is at most 255 bytes. Use the exact Linux access ACL name shown above or `user.` followed by one or more letters, digits, dots, underscores or hyphens.

Every regular file must expose every listed attribute. A mode alone cannot replace a required extended ACL. The producer uses `outpost-prepared-export-2` and signs the hash of the ordered list and a separate metadata digest for each file. The digest covers mode bits, numeric UID and GID, nanosecond mtime and **all** visible attributes and values, including optional ones. Inspection uses the open file descriptor and checks inode stability. The existing inventory and manifest size limits still apply. The rule does not require attributes on ancestor directories or cover values hidden from the reader. Both accounts need consistent filesystem views and identity mappings.

A missing required attribute stops production before publication. A changed metadata digest stops consumption before seal. The CLI reports `REQUIRED_FILE_METADATA` for these conditions with exit code 4. A scheduled attempt records this reason in `RETRY_WAIT`. The previous completed checkpoint remains separate from the incomplete attempt. Keep the frozen export and restore the exact required view before retrying. Changing the live manifest pointer cannot repair an admitted operation. An unreadable source, lost authority or unstable inventory can stop verification earlier with a different error.

Finish pending work before changing enrollment. Keep the old profile, producer and reader available for existing operations. Do not remove the field to retry a v2 operation with a v1 reader. New exports under the old profile still use the old contract. This change adds producer evidence only. Independent recovery uses the existing encrypted file metadata and still requires a destination capable of restoring it.

## Producer and capture

The native producer creates and durably finishes a new immutable directory, such as `export-42`. It records an increasing `sequence`, the original `snapshotUnix`, `completedUnix` and relative `root` in a private claim. Completion cannot precede the snapshot or lie in the future. The private producer signing file contains a `privateKey` field; it is separate from source writer and recovery keys.

```sh
outpost source-prepared-export-create --bootstrap /private/source.json \
  --key /private/producer-key.json --input /private/export-claim.json \
  --output /private/next-export.json
```

The command measures the exact closed inventory, checks stable identities, signs the enrolled manifest version, and creates a new private output without overwrite. It uses only the producer key. The producer then atomically publishes this manifest at its configured `manifestFile` and retains the selected export until release. Establish producer retention before enabling capture.

```sh
outpost source-init --bootstrap /private/source.json
outpost source-next --bootstrap /private/source.json
outpost source-run --bootstrap /private/source.json
outpost source-status --bootstrap /private/source.json
```

The first manifest must already exist for initialization. `source-next` archives the exact signed manifest under its digest before committing the immutable intent. Once that intent is durable, retries use only the frozen manifest, even if the producer publishes a newer pointer. A missing frozen manifest stops recovery; it is not reconstructed from the current pointer. A crash before the intent can leave bounded retained manifest metadata without an admitted operation.

Successful captures retain the producer's original snapshot time. A subsequent export must advance its producer sequence and cannot move either original timestamp backwards. An unchanged export returns `EXPORT_NOT_ADVANCED`; the scheduler waits using its configured retry interval without refreshing the last completed generation or its age. Regular artifact names have stable keyed lineage within this provider binding, so recreated export inodes do not break file version history.

Full byte verification occurs on admission and before sealing. This deliberately adds source reads; low memory use does not imply low read amplification or proven large-file throughput. Native export creation, retained export bytes and snapshot churn need separate capacity/performance accounting. Runtime metadata uses the existing shared quota, volume identity and authority guards.

## Read-only Btrfs snapshots

For filesystem consistency, use the same prepared bootstrap with `profile.consistency` set to `filesystem`. Set `prepared.trust.method` to `btrfs-readonly-snapshot-v1` and `prepared.trust.snapshotOrigin` to the source subvolume UUID as 32 lowercase hex digits. Enroll the private snapshot parent as the source tree. Keep the source subvolume and its snapshot directories accessible to the enrolled source user with private permissions.

The method and the source subvolume UUID must match. A profile using `btrfs-readonly-snapshot-v1` requires a nonzero `snapshotOrigin` in the canonical format. Omit that field for application exports. A mismatch stops creation and verification, including when a previously signed manifest is opened. Correct the enrollment before retrying.

The trusted producer runs `btrfs subvolume snapshot -r LIVE SNAPSHOT` on the source host, with `SNAPSHOT` below the enrolled parent. It uses the existing manifest command with an increasing sequence, the relative snapshot root and `completedUnix`. Omit `snapshotUnix` to use the snapshot creation time returned by the kernel, or supply that exact time. The signed manifest carries the snapshot UUID. Admission and pre-seal verification check the native read-only flag, original transaction, enrolled parent UUID, snapshot UUID and creation time. An ordinary directory, writable snapshot, changed snapshot or snapshot of another source is refused. These checks use an unprivileged consumer.

Keep the closed-inventory limits above. Btrfs snapshots do not include nested subvolumes. Enroll each required nested subvolume separately. Snapshot creation and retention remain with the producer. The filesystem profile establishes a filesystem view and makes no application-consistency claim.

### Native Btrfs producer

Use a private request with a `profile` of format `outpost-btrfs-producer-1`, an opaque `operationId` and `sequence` starting at 1. The profile includes `source` and `staging` tree bindings from `source-probe` with the same opaque origin. The trees must be disjoint and on the same Btrfs filesystem. The original source must be a subvolume with the UUID in `trust.snapshotOrigin`. Match `staging` to the prepared source agent's tree. Include the exact prepared `trust` object, a separately admitted `stateVolume` with `trust.profile` as its scope, a pre-created private `stateDirectory`, and `maxRetained` from 1 to 16.

```sh
outpost source-native-btrfs-export --input /private/snapshot-request.json \
  --key /private/producer-key.json --output /private/manifests/next-export.json
```

The producer persists its signed operation before the native snapshot call and verifies the resulting read-only subvolume, parent UUID and creation time. A repeated request reopens the same snapshot and returns the exact signed manifest. An unrecorded destination or a changed acquired UUID blocks the operation. The next producer operation advances the sequence by one and is refused when the retained count reaches its limit. Keep the producer journal in its original admitted directory and select a private manifest parent disjoint from the source, staging and producer state. The manifest includes source names and stays in the trusted zone.

This profile snapshots one subvolume. Btrfs snapshot boundaries and the prepared export's regular-file restrictions apply. The source agent consumes the manifest through the ordinary prepared workflow.

#### Check capacity for one more snapshot

Use the same `profile.trust.producer` public key for capacity and export. A null value makes the request invalid (`INVALID_ARGUMENT`) before any quota lookup. A decoded request can still fail the profile check, for example when the profile format is unsupported. In that case check the profile before interpreting the error as damage to a backup.

Set optional byte limits `minFreeBytes` and `maxSnapshotReferencedBytes` in the private profile before its first export. Changing a limit changes the journal binding. Keep the exact profile with its journal. The first export requires zero retained snapshots. A missing or zero `maxSnapshotReferencedBytes` preserves the count and free-space checks. In that mode `budgetMeasured` is false and zero quota fields mean usage was not measured.

On the authorized producer, use the same private request file as for export. Supply an absolute path, an `operationId` of 64 lowercase hexadecimal characters and a positive `sequence`.

```sh
outpost source-native-btrfs-capacity --input /private/snapshot-request.json
```

The only additional option is `--require-isolation`. The command calls `BtrfsSnapshotCapacity` without a signing key or output file. It checks the disjoint source, writable `staging` and state directory bindings and takes the same staging lock as export. It never opens the producer journal, creates a snapshot or changes quotas. It cannot confirm sequence continuity or predict a replay.

A positive `maxSnapshotReferencedBytes` requires readable full [Btrfs quota groups](https://btrfs.readthedocs.io/en/latest/Qgroups.html) on the shared filesystem. Linux amd64 and arm64 producers need existing access to `BTRFS_IOC_TREE_SEARCH`. The following conditions apply together.

- Each measured level-zero group `0/<subvolume-id>` needs a subvolume ID from 256 through `2^48 - 1`. The source group must have a positive `MAX_RFER` limit. The only optional flag is `RFER_CMPR`. Current references must fit the limit.
- All `outpost-native-` entries in the staging directory count across journals. Both modes scan at most 4096 directory entries. Measured mode accepts at most 16 snapshots. Each matching name needs a valid operation ID suffix and a distinct read-only snapshot on the same filesystem, with readable level-zero usage.
- For the source and each snapshot, `rfer > 0`, `excl <= rfer`, `rfer == rfer_cmpr` and `excl == excl_cmpr` must hold. Quota status must be version 1 with only `ON` set. Its generation, the source limit and its flags must match on recheck. Missing or inconsistent data, a rescan, simple quotas, incompatible units or arithmetic overflow block admission. There is no fallback to count alone.

Read `result.state` and `result.budgetMeasured` in the `outpost-btrfs-capacity-1` result even on exit 0. Keep byte counts as exact integers. `R` (`referencedBytes`) and `E` (`exclusiveBytes`) sum references and exclusive usage over retained snapshots. Shared extents count once per snapshot. `L` is `sourceLimitBytes`, the full enforced source limit to allow for concurrent writes. The growth allowance `G` is `growthReserveBytes = R - E + L`. The producer uses `freeBytes = Bavail * Bsize` on the held staging filesystem. With valid measurements the first matching rule applies.

1. `RETAINED_LIMIT` when `retained >= maxRetained`.
2. `SNAPSHOT_LIMIT` when `R + L > maxSnapshotReferencedBytes`.
3. `FREE_RESERVE` when `freeBytes < minFreeBytes + G`.
4. `ADMISSIBLE` otherwise.

Export checks before recording a new intent and again immediately before each attempt to create a missing snapshot, including a resumed intent. A blocking state causes export to return `CAPACITY_BLOCKED` (exit 6). A source already over its limit also returns this error during measurement. If a quota read fails with `EPERM` or `EACCES`, the CLI returns `DENIED` (exit 3). Missing or unusable quota accounting returns `CAPABILITY_UNAVAILABLE` (exit 5). Measurement errors can prevent any report. Preserve the refusal and treat capacity as unverified. An acquired snapshot remains available for exact replay and authorized release.

Participating producers serialize checks and creation even across journals. The lock wait is cancellable and limited to 30 seconds. The check reserves no blocks. Older producers and unrelated writes can still change occupancy. Compare reports during source changes and a receiver outage in an isolated admitted environment. Measure actual copy-on-write growth, metadata pressure and reclaimed space separately. The [earlier kernel run](../native-btrfs-evidence.json) does not establish quota-based admission.

Run `TestNativeBtrfsMeasuredBudgetAndReplay` only on a disposable Btrfs filesystem. Set `OUTPOST_BTRFS_MEASURED=1`, `OUTPOST_BTRFS_MEASURED_ROOT` to an absolute fixture path and `OUTPOST_BTRFS_MEASURED_LIMIT_BYTES` to the source qgroup’s existing decimal limit in bytes. Use a dedicated `source` subvolume containing just a regular file `sample` with the ASCII text `outpost-btrfs-measured-v1` and one LF. Provide an empty sibling directory `staging` and a separate temporary directory on admitted storage outside both trees. Exclude concurrent writers. The test checks refusal of a second snapshot while a count slot remains, then replays the first export. It leaves one read-only snapshot on the disposable filesystem.

For AT-29 use the [isolated pressure guest](virtual-powerloss.md) to compare
`boots[0].measurements` before capture, during the outage, after overwriting
the live file and after release. The four keys are `before`, `held`, `changed`
and `released`. Each records R, E, G and free space in bytes, plus the
filesystem's logical metadata usage from [Btrfs filesystem df](https://btrfs.readthedocs.io/en/latest/btrfs-filesystem.html).
The final sample follows [subvolume sync](https://btrfs.readthedocs.io/en/latest/btrfs-subvolume.html)
and a fresh capacity check. Free space includes journals, restores and
other filesystem activity. Its change alone cannot identify bytes reclaimed
from a particular snapshot.

#### Release a native snapshot

For a new filesystem runtime, set `prepared.nativeReleaseTickets` to `true` in the private source bootstrap. After the configured complete-copy or staged-coverage checkpoint is durable and the view is released, the source signs a ticket for the exact generation, operation and snapshot. `source-status` reports the digest and issue time alongside the separate provider release observation. Read the exact ticket with `source-native-release-ticket --bootstrap FILE --operation ID --output TICKET`. The operation is the SHA-256 of the signed manifest. This lookup can run while the capture process holds its execution lease.

The producer runs `source-native-btrfs-dispose --input PRIVATE_REQUEST --trust SOURCE_TRUST --key PRODUCER_KEY` in a separately authorized local context. Its request has format `outpost-btrfs-disposal-request-1` and contains the original `profile`, `manifestFile` and `ticketFile`. Use the source writer's independently retained public generation trust. The producer verifies both signatures and records a disposal intent before deleting by the kernel subvolume ID on the admitted staging filesystem. Keep the producer's disposal records and permissions separate from the source runtime.

The signed disposal result distinguishes `removedUnix`, observed after a successful kernel reply, from `pathAbsentUnix`, observed on the admitted staging filesystem. If the kernel reply is lost, replay can confirm absence without inventing a removal time. These observations measure the snapshot reference, while reclaimed bytes need separate filesystem accounting. An abandoned capture records a logical view release and leaves the producer's snapshot for separate retention handling.

## Recovery and compatibility

The checkpoint, required-copy threshold, consumer release and acknowledgement follow the same durable order. The producer handles physical disposal separately using its signed ticket. After sealing, receipt and checkpoint recovery use retained metadata. Independent file and generation recovery uses the encrypted format and recovery material.

Previous executables refuse the prepared bootstrap without changing the journal. They can still recover compatible ciphertext. Preserve runtime state and use a compatible executable instead of changing the bootstrap format or discarding journals. Producer signing-key rotation, a different source root/method, and conversion of existing profiles require separate migration work.

Short tests cover closed-inventory refusal, current authority/quota/volume guards, unchanged-export scheduling, pointer changes, old/new file history and actual SIGKILL after manifest freeze, intent commit and provider release. The selected CLI test creates two real SQLite exports using the [Online Backup API](https://www.sqlite.org/backup.html) through [Python's SQLite backup interface](https://docs.python.org/3.11/library/sqlite3.html#sqlite3.Connection.backup), with a conflicting uncommitted WAL transaction left open. After the original application and export paths become unavailable, previous/current recovery executables restore the generations; SQLite checks integrity and exact committed records. This is synthetic application evidence, not acceptance of other applications or production sources. Full source-provider, scale and product gates remain open in the [completion map](../product-status.json).

### Recorded native kernel check

The [scoped native receipt](../native-btrfs-evidence.json) records five actual, non-skipped test executions on source `1cb174ef12357c288233e9d3cf4e887d55b1ed05`. They verify read-only kernel snapshot identity/reuse, wrong-origin and substituted-path rejection, retention bounds, signed kernel removal and its interrupted-result readback, two independently recovered versions without source access, and replay-stable source release tickets under the execution lease. Consumers run without root; native disposal is tested separately with producer privileges.

The isolated run with 1 CPU and 768 MiB completed in 50.679 seconds, with peak cgroup memory of 76,902,400 bytes, zero swap and zero OOM events. A new 1 GiB sparse image supplied filesystem capacity for small synthetic files; it is not a native 100 GiB scale measurement. The owned loop/mount and introduced modules were removed, global mounts/module names matched the initial state, and no host package was installed. Actual source-profile admission, large snapshot retention/performance, application consistency and cold-boot acceptance remain open. G1's separately recorded physical 100 GiB file-kit acceptance is unchanged.
