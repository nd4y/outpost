# Trusted recovery executor

[Русский](../ru/trusted-recovery.md)

The local executor restores selected retained versions from a worker replica into a separately admitted output tree. It uses the existing independent file reader and encrypted metadata. An ordinary worker stays keyless; membership in the trusted node class does not give it a recovery key.

The owner prepares a private `outpost-trusted-recovery-1` profile containing `node`, an absolute `directory`, a separately enrolled `volume` binding, `limits` and `presets`. Each preset binds an opaque `id` to one `domain`, `repository`, writer `epoch` and private absolute `ownerFile`. The profile and owner files must have private permissions. Paths and keys are never accepted from command envelopes or included in reports. The enrolled volume scope must match the worker identity. Source replica and output tree must be disjoint in both directions.

```sh
outpost recovery-init --input /private/recovery-profile.json
outpost trusted-worker-run --bootstrap /private/worker.json   --input /private/recovery-profile.json
```

Initialization requires a new output directory. Profile contents are bound to its journal; changing them requires a defined migration, not silent reinitialization. The normal `worker-run` command never loads this profile. A separate command poller can use the normal worker bootstrap while the trusted runtime owns the execution lease.

A signed `restore` command selects a preset, generation and up to 256 exact version IDs. The authority must permit restore for this trusted node, tenant, domain, repository and writer epoch. The exact accepted configuration revision and envelope digest fence execution. A keyless runtime can durably queue the command, but makes no decryption attempt. Admitting restore promotes the local journal to `outpost-worker-4`; older journal formats cannot carry restore state. Scrub scheduling preserves this fence, and control rollback refuses it.

Metadata and names are authenticated before output admission. `limits` contains `bytes`, `entries`, `freeBytes` and `freeInodes`; it applies to the entire output tree, including retained attempts, published results and journals. The executor reserves conservative bytes and entries before writing, checks physical free space/inodes and the enrolled volume during work, and checks measured growth before publication. Multiple processes share the same admission lock. Limits and volume enrollment are immutable for this output tree. At most 64 presets, 1024 operation journals and three copying attempts per operation are admitted; exhaustion is explicit, without erasing older output.

By default, set `freeInodes` to at least 32. A volume reporting zero free inodes cannot satisfy that reserve. For a new output directory on Btrfs with no fixed inode pool, set `"inodeMode": "btrfs-dynamic"` and `"freeInodes": 0` together in `limits`. Each space check then requires Btrfs with both inode counts zero. The entry and byte limits, free-byte reserve, volume identity and measured growth checks still apply. The mode cannot promise a numeric inode reserve. Select a volume with a reported pool if you require one.

Data and an opaque `receipt.json` are published together as `results/OPERATION_ID/{data,receipt.json}` by a no-overwrite rename. Final publication holds the accepted policy and durable operator-control locks: a saved pause or withdrawn configuration cannot race that rename. Pause cancels and joins active work; resume retains its operation identity and starts a new staging attempt if necessary. Unpublished stages are retained for investigation. A new operation never overwrites an existing bundle.

A restart after publication reconciles the prepared receipt digest, preserves its original verification time and releases only the matching source pin and reservation. Replay does not reload the data key or copy plaintext again. Terminal cleanup fences further copying and retains staged/output bytes. `cleanupPending` remains explicit if the enrolled destination or matching domain replica is unavailable; cleanup resumes under an active matching view. An expired command without a confirmed worker result is reported as failed with an unconfirmed effect where an attempt ran. A retained bundle must then be inspected using its original local receipt; expiration cannot certify absence of output.

Signed `outpost-management-report-3` and report view 3 carry restore observations. `DECRYPTED` applies only to the requested selected result, not the whole generation or current health of already restored files. Reports contain opaque IDs, counts and original times, without names or local paths. Command-status pages use version 2 for report view 3; older reports keep their existing versions. ACK replay is historical and never refreshes the result's age.

Short isolated checks cover actual restored bytes after source/cache loss, keyless admission, local key removal before replay, pause/publication ordering, policy withdrawal, foreign pin preservation, quota and inode exhaustion, volume/path replacement, tampering and process SIGKILL across admission, executor and worker-result boundaries. Installation, output retention/migration, key lifecycle, unavailable-domain cleanup, full-scale restore/repair and the remaining main-profile gates are still open. No live storage or service acceptance is implied.

The [owner recovery package](owner-recovery-package.md) keeps read-only decryption material, original checkpoint age and selected offline tools in private owner storage. Export, digest-anchored inspection and atomic extraction leave signing authority out of the package. Selected-file and complete-replica recovery have separate small process checks; key lifecycle and full-scale acceptance remain open.

## Add recovery presets

When a new domain or key epoch needs a restore destination, the trusted operator can extend the existing profile. Finish or stop outstanding restores, settle reservations and stop every executor using this output first. Keep a consistent private backup of the current profile, journal and output. A reader from before this feature cannot follow the updated journal.

Copy the current private profile. Append one or more entries to `presets`, up to 64 total. Keep all earlier entries in order, including their IDs and owner file paths. Use a fresh ID and a new combination of domain, repository and epoch. Do not share an owner file across domains. The node, output directory, volume identity and resource limits must stay the same. Supply both profiles as private regular files at clean absolute paths.

```sh
outpost recovery-append-presets --input /private/current.json --next /private/expanded.json
outpost trusted-worker-run --bootstrap /private/worker.json --input /private/expanded.json
```

The first command validates local bindings, free space and the terminal operation history under the output admission lock. A pending reservation, an unfinished restore, a changed volume or a damaged record blocks the transition. A single atomic replacement of `.operations/profile.json` commits `outpost-recovery-profile-history-1`. The private document stays in `outpost-trusted-recovery-1` format. An existing journal stays readable without rewriting until an explicit append.

Save the `outpost-recovery-preset-append-1` receipt. It identifies the node, both profile digests, operation, commit time and counts, without owner paths or keys. `added` counts new presets. `preserved` counts completed or stopped recovery operations across all earlier profiles. On a freshly initialized executor this count is zero. After a lost reply repeat the same pair of profiles. If this is the latest transition, it returns the same receipt. Overlapping requests for that same change also return the original receipt. A competing successor is refused. A private regular file left in the reserved write namespace by a crash before rename still counts against local limits and cannot become an operation. Unrecognized entries block the transition. Point the stopped service at the expanded profile before starting it again. The old profile no longer admits work. Earlier complete or stopped operations remain bound to their original request, profile and record digests. A duplicate operation cannot select a new key. This action neither issues restore authority nor reads, copies or retires a key. Verify each new key and its data through a separate restore.

To roll back, stop the executor and recover the consistent pre-change set only after accounting for later results. Replacing just the profile file or reinitializing the directory can strand the history.

## Pause one restore

Upgrade every management reader, command poller and executor that shares the worker directory before enabling this feature. [Check the version lists](release-notes.md) and retain a consistent rollback snapshot of the registry and worker state first. Set `"enableRestoreControl": true` in the shared private worker bootstrap. It defaults to off. This setting affects newly admitted restores only. Leaving it out later does not remove a pending hold or make the queue readable by an earlier release.

In the web console, open the trusted node and domain. Choose the individual pause or resume action, select a pending restore by its operation ID and check the original envelope digest in the preview. The [command contract](management-api.md#pause-one-restore) lists the required roles, states and grants. An empty or stale choice cannot become a domain pause. If a response is lost, check the saved operation using the same account. Retry only the original command. A different request digest is a conflict.

The worker stops the selected attempt before signing a successful pause. A second control waits for the current one. Sibling transfers keep their execution context. A resume keeps any domain pause and the original expiry. If that expiry passes before the worker confirms its action, check the signed result and the actual hold separately. On `LOCKED` the publication decision is durable. Inspect the output and verified receipt before deciding how to proceed. A visible directory alone is insufficient proof.

Each interrupted copying attempt still consumes one of the three allowed stages. After `RESTORE_ATTEMPTS_EXHAUSTED` the worker stops retrying that operation. Check retained stages, free space and any prior output, then request a new restore with a fresh ID if needed. No earlier stage is deleted. A matching published result from the third attempt still takes precedence over exhaustion.
