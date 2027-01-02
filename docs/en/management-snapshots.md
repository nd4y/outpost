# Private management snapshots

[Русский](../ru/management-snapshots.md)

`management-snapshot` writes a consistent private copy of the administrative journal and its referenced metadata. It preserves policy and authority fences, original receipts, signed command requests/envelopes, the current report slots, configuration caches and unpublished-intent abandonment evidence. It does not contain backup payloads or signing, TLS or recovery private keys. Retain the private service profile and key material separately under the owner's recovery procedure.

## Export and independent inspection

Choose a new file inside an existing private directory (mode 0700) outside the live management directory. The management process must already be stopped: export acquires its execution lease and never stops another process. Deployment authorization still governs service stop/start.

```sh
outpost management-snapshot --input /private/management.json --output /private/exports/checkpoint.ops --max-bytes 16777216
outpost management-snapshot-inspect --input /private/exports/checkpoint.ops --trust /private/checkpoint-trust.json --max-bytes 16777216
outpost management-snapshot-stage --input /private/exports/checkpoint.ops --trust /private/checkpoint-trust.json --output /private/exports/history --max-bytes 16777216
```

The first command returns a checkpoint digest, registry revision, original observation time, admitted profile revision/digest and exact byte/file counts. Save that receipt separately from the export. The private trust JSON has `format: outpost-management-snapshot-trust-1`, the expected base64 owner and service public keys (`owner`, `signer`) and the exact receipt digest (`checkpoint`). Use the keys from independently retained enrollment material. Choosing a digest supplied only by the archive itself does not establish that this was the selected checkpoint.

Inspection needs only the selected snapshot and that public trust record. It does not load any private key, contact the center, source or peers, create a live registry, change authority or reconcile operations. It returns original audit records and effective receipts, including `ABANDONED`. Results always say `state: HISTORICAL`, `currentState: UNKNOWN`, `replayAllowed: false`. An admitted or published command remains unconfirmed without its original node acknowledgement.

Staging uses the same checks to write the authenticated registry and its referenced files into a new directory under a private parent. It publishes that directory without replacement after verifying the entire stream and syncing the files and directories. Its receipt retains the historical status and replay restriction. Keep the staged directory outside the live runtime. An interrupted or rejected run may leave a private `.partial-management-*` directory for inspection.

If the receipt was lost, repeat the command with the same snapshot, trust record and output path. The command returns the original receipt after validating the complete private output tree against the authenticated stream and syncing its directory entry. A changed, missing, additional or linked entry causes a conflict. The existing tree is preserved for inspection.

## Durability and limits

The versioned binary stream contains a canonical service-signed manifest followed by the exact ordered file bytes, with no compression. The registry determines all output paths. The manifest binds all sizes, SHA-256 digests, dependency paths and explicitly absent first-use caches. Inspection independently derives the complete dependency set from the verified registry and rejects missing, duplicate, additional or renamed dependencies, incorrect trust, truncation and trailing bytes. A cache written before its registry receipt is preserved as evidence of the original effect; it is never replaced by an older pointer.

Export holds the registry lock and reads each dependency twice, rejecting change between planning and writing. It never follows symbolic links or copies live locks, temporary files, unreferenced report slots or arbitrary files from the runtime. Memory is bounded by one metadata file plus the registry/manifest. The manifest limit is 8 MiB, each metadata file is bounded by its existing format limit, and the entire export has an explicit maximum of 1 GiB (default CLI limit 16 MiB). Larger supported-scale admission remains to be measured. This manual export is not an automatic retention policy or a reservation against other applications' writes to the export filesystem; filesystem exhaustion fails the export.

A new private `.partial-snapshot-*` file receives the stream and is synced before publication. The requested name is published without replacement and its directory is synced before success. Existing files are never overwritten. Failed/interrupted prefixes may remain under their private partial names and are not accepted snapshots; inspect the exact owned export before any cleanup. A successful retry uses a new partial file and preserves earlier evidence. A result lost after publication can be verified against the independently retained checkpoint; the existing file is not replaced by a retry.

## Recovery boundary

These commands recover administrative history for review. They do not activate an old runtime. Snapshot integrity and selection do not prove global freshness, fencing of an old service instance, or absence of later commands. Never copy an old registry or its predecessor checkpoint over current format2/3 state: doing so could forget abandonment fences. Active control-plane recovery, identity transition and bounded audit retention remain separate implementation/acceptance work. Old backup data remains independently readable through the existing recovery tools.

## Repair an enrolled local registry

For a new management runtime, set `registryJournalCopy` to `true` in the private profile before `management-init`. Each registry write stores a service-signed copy, an anchor for the exact bytes and then the primary. Allow space for the additional copy and temporary writes under the management volume budget. Existing profiles without this setting keep their original layout until explicitly converted.

For a stopped existing runtime, prepare a private copy of the admitted profile with `registryJournalCopy: true` and `revision` increased by one. Keep its other settings identical. Run `outpost management-registry-copy-enable --input /private/management-next.json`. The command matches the exact previous signed profile, verifies the registry and its dependencies, enables the signed copy, and then admits the new profile. Existing operations and original receipts are preserved. After an interruption, repeat with the same candidate. Recovery of an interrupted conversion checks the exact predecessor and admits only the journal-mode change. Once the converted state exists, keep a binary that supports it.

With the service stopped and its original private profile, identity and bound volume available, run `outpost management-registry-recover --input /private/management.json`. The command takes the service and registry locks. It verifies the current anchor, signed state, and retained command, configuration and report dependencies. It can restore a missing primary or finish a write if the surviving primary is the exact signed predecessor. Repeat the command to verify the same state. Then run the ordinary status and startup commands under the usual deployment authorization.

This repair covers single-file loss on the original volume and interruption between durable writes. The copy and anchor share the same volume. Missing or inconsistent support files, a stale copy and a changed profile require separate investigation. Whole-volume loss and takeover by another identity remain open.

## Never-admitted request refusal

Registry3 adds terminal never-admitted request fences. Its independently derived snapshot closure contains the exact registry1/2 predecessor, original command requests or signed configuration candidates, both receipts and the refusal audit. An omitted or corrupt dependency is rejected. Inspection stays historical and keyless; activating a predecessor would forget later fences and is unsupported. An old reader must reject registry3 without changing its bytes.

## AT-33 registry compatibility check

The amd64 and arm64 checks in the [distribution workflow](../../.github/workflows/distribution.yml) use synthetic registries. Each builds the previous reader from a `git archive` of `fe64d6a0394a06e3c869e9a1d9e326544b29054d` with the test file `scripts/testdata/registry/predecessor_linux_test.go`. The same binary must open registry2 and reject registry3. Opening registry2 rules out a reader that fails on every input.

On both architectures the same runner also interrupts the new writer at five durability points. Reopening must preserve the refusal of the superseded command at every point. A skipped case or missing child result fails the job.

`TestManagementUnseenPreviousReaderRefusesWithoutChangingState` requires proof that `TestPredecessorRefusesRegistry3` ran and passed. A zero exit code alone is insufficient. `TestManagementUnseenPredecessorRequiresExecutionProof` checks that missing proof prevents a pass. The parent compares the signed registry3 file byte for byte before and after the old reader runs, then reopens it with the current reader.

This check covers one format boundary. Keep the workflow result for the exact revision with the migration evidence. Full AT-33 acceptance, deployment and rollback require separate decisions. Replacing the current registry with its predecessor would discard later refusals.
