# Owner recovery package

[Русский](../ru/owner-recovery-package.md)

`outpost-owner-recovery-1` carries the material and selected tools needed to read independently retained ciphertext. It contains a read-only file-kit owner, public generation verification keys, supported file-kit formats, the last saved completed source checkpoint when available, the selected distribution manifest and Linux amd64/arm64 archives, and offline instructions in both languages. It contains no backup payload, cloud credentials, control-plane account or private signing key. Exporting it does not rotate or revoke any key.

The package contains **plaintext decryption secrets**. Keep it in owner-controlled private storage, separately from sources and replicas. It is not an artifact for untrusted nodes. Retain the package's SHA-256 separately in a trusted location; a digest calculated from an unknown package is not an independent trust anchor. Private permissions and disjoint directories do not prove separate hardware, media durability or an offline copy.

## Source export

Prepare a private `outpost-source-recovery-export-1` profile with these fields:

| Field                | Meaning                                                                     |
| -------------------- | --------------------------------------------------------------------------- |
| `format`             | `outpost-source-recovery-export-1`                                          |
| `volume`             | Separately enrolled owner-volume binding; its scope matches the source node |
| `directory`          | Existing absolute private directory inside that volume                      |
| `toolsDirectory`     | Existing distribution directory, outside the output directory               |
| `toolManifestSHA256` | Independently selected SHA-256 of that distribution's `manifest.json`       |

The owner volume root must be disjoint from both the source tree and the entire source runtime volume root. The output must be a new file directly in `directory`. All path components reject symbolic links. The profile, output directory and package are private; directories use mode 0700 and package files use 0600. The selected tool revision must equal the exporting CLI's embedded revision. The current distribution format, its declared architecture set, archive and member hashes, static Linux ELF headers and exact file set are checked before writing recovery secrets.

```sh
outpost source-recovery-export --bootstrap /private/source.json \
  --input /private/owner-export.json --output /owner/private/recovery-001.tar
```

Save the successful JSON result, including the complete package SHA-256, separately. The source snapshots decryption material, public trust and its last completed checkpoint under the execution lease, then releases that lease before copying tools. An already pending next capture does not replace the completed checkpoint. Volume and private path admission are checked again before publication. No source, policy, key or checkpoint is modified by export.

The operation currently requires the admitted source runtime and the enrolled source-tree identity to remain available. Prepare and retain packages before losing that runtime. Once exported, inspection, extraction and explicit offline restoration do not require the source volume, account or journal.

## Offline inspection and restoration

Use a previously trusted compatible executable and the separately retained package digest:

```sh
outpost recovery-package-inspect --input /owner/private/recovery-001.tar \
  --sha256 EXPECTED_PACKAGE_SHA256
outpost recovery-package-extract --input /owner/private/recovery-001.tar \
  --sha256 EXPECTED_PACKAGE_SHA256 --output /owner/private/unpacked-001
```

The whole artifact is authenticated before parsing secrets or creating an extraction candidate. Extraction validates the bytes again and publishes a new private directory only after all files and directories are synced. It does not unpack or execute the nested tool archives. Select and unpack the matching architecture archive into another private tools directory. If no compatible executable is installed, first verify the whole package with a separately trusted SHA-256 utility, then use the system archive utility to bootstrap those tools in a new private directory. Never bootstrap an unknown package merely by trusting the hashes written inside it.

For a complete materialized replica, use the extracted keys, an explicit retained generation and a new output directory:

```sh
/owner/tools/outpost restore-replica \
  --key /owner/private/unpacked-001/recovery-owner.json \
  --trust /owner/private/unpacked-001/trust.json \
  --store /ciphertext/replica --generation GENERATION_ID --output /restore/new
```

For a separately exported file kit, use `restore-kit --key ... --store ... --version VERSION_ID --output ...`. Verify selected-file and complete-replica recovery separately. Both use the read-only recovery material.

### Record an offline restore

For an audited restore, provision an existing private directory owned by the account running Outpost (mode `0700`). Keep it separate from the kit or replica, the output tree and the keys. Do not nest the journal and either data tree. Check that the volume has free space and keep the directory stable during recovery. Retain the records privately according to your audit policy. No server, signing key or write access to the backup is needed for this journal.

Append the following three arguments together to `restore-kit`, `restore-replica`, `restore-external` or `list-external`. A list operation records the generation and `METADATA` scope. Use a fresh opaque operation ID consisting of 64 lowercase hexadecimal digits, independent of the file name. Use absolute paths. For example, for a drill with a detached kit run

```sh
/owner/tools/outpost restore-kit --store /ciphertext/kit \
  --key /owner/private/unpacked-001/recovery-owner.json \
  --version "$VERSION_ID" --output /restore/drill \
  --audit-dir /owner/restore-audit --operation "$OPERATION_ID" --reason RECOVERY_DRILL
```

The independent `outpost-kit` reader accepts the same three arguments. Use `restore` for a detached kit or `restore-store` for a version in the original file store. Both use the trusted version ID, a recovery key and a new destination. A shared journal rejects a duplicate operation ID across both tools. For a second drill, choose a new ID and a separate output directory.

```sh
/owner/tools/outpost-kit restore --store /ciphertext/kit \
  --owner /owner/private/unpacked-001/recovery-owner.json \
  --version "$VERSION_ID" --dest /restore/drill-kit \
  --audit-dir /owner/restore-audit --operation "$SECOND_OPERATION_ID" --reason RECOVERY_DRILL
```

Other reasons are `OPERATOR_REQUEST` and `INCIDENT_RESPONSE`. Partial, repeated or invalid arguments are refused. Without these three flags, the standalone reader retains its previous behavior and produces no local audit record. Use all three whenever an audit is required.

Before loading the key or fetching any objects, Outpost persists `<operationId>.json` with `result=ADMITTED`. If admission fails, recovery does not start. A used ID in that directory cannot be replayed, even for a different destination. The journal stores the effective process UID (`actorUID`), command, reason, operation ID, opaque version or generation ID, scope (`KIT` for a detached kit, `STORE` for a file-store version, `WHOLE` or `SELECTED` for a generation) and Unix times in seconds. A shared account identifies only that account. The record omits names, paths, selection contents, credentials and raw error text. It is local evidence under the operator's control.

A completed attempt replaces the admission with `COMPLETE` or `FAILED`. Failures include a bounded `failureCode`. An interrupted operation may remain `ADMITTED`. If the final entry cannot be confirmed, the CLI returns `AUDIT_UNCONFIRMED` (exit 7) even when output already exists. In either case inspect the destination, confirm the expected version and verify its data and attributes before deciding whether to try again. Preserve the original record. A new attempt requires a new ID and a new destination.

### Cancel a file restore

Press Ctrl+C once and wait for the command to exit. The commands `outpost-kit restore`, `outpost-kit restore-store` and `outpost restore-kit` check for cancellation again just before renaming the verified directory. If they observe the interrupt by that check, they discard the temporary output and leave the destination untouched. You can retry with the same unused path. With auditing enabled, choose a fresh operation ID.

If the rename wins the race, the directory is already visible. The reader completes the parent directory sync. Check the exit status and any audit record before deciding whether to retry. Keep an existing result and use a new path for another attempt.

### Find a version by name

Use a verified checkpoint kept separately from the replica. If `recovery-package-inspect` reports `checkpointPresent=true`, check the domain, repository, epoch and sequence before setting `GENERATION_ID` to `generation`. Otherwise obtain the ID from another trusted checkpoint. `verifiedUnix` records copy verification. `snapshotUnix` dates the source snapshot. Switch to a newer generation only after explicitly checking and selecting its checkpoint.

Choose one command. Write a new **plaintext** file (0600) in an existing directory you own (0700). The directory and replica must be separate, with neither inside the other. Keep paths and contents out of shared logs. For online S3-compatible or WebDAV storage use a private reader profile without `archive`. Neither listing accepts `--archive-plan` or `--version`.

```sh
key=/owner/private/unpacked-001/recovery-owner.json
trust=/owner/private/unpacked-001/trust.json
/owner/tools/outpost list-replica --store /ciphertext/replica \
  --key "$key" --trust "$trust" --generation "$GENERATION_ID" \
  --output /owner/private/local-list.json

/owner/tools/outpost list-external --bootstrap /owner/private/reader.json \
  --key "$key" --trust "$trust" --generation "$GENERATION_ID" \
  --output /owner/private/external-list.json
```

The CLI `result` contains only `generation`, `listed` and `metadataOnly=true`. No file payload is read. A listing cannot establish payload availability.

In the private file check `format=outpost-recovery-list-1`, `generation`, `epoch`, `sequence`, `snapshotUnix` and any `parentCheckpoint`. Each item in `entries` has `file`, `version`, `names`, `kind` (`file`, `directory` or `symlink`) and `size`.

Find the name in `names`. Hard links can give one version several names. To narrow either listing, add `--input SELECTION` with a private JSON file such as `{"directory":"reports"}`. For an exact restore, save `{"versions":["VERSION_ID"]}` in `/owner/private/selection.json` (0600), replacing the placeholder with the matching `version`. Include the same `directory` field to omit hard links outside that directory. Use the same generation and copy source.

```sh
/owner/tools/outpost restore-replica --store /ciphertext/replica \
  --key "$key" --trust "$trust" --generation "$GENERATION_ID" \
  --input /owner/private/selection.json --output /restore/selected
```

For the external copy use `restore-external --bootstrap /owner/private/reader.json` in place of `restore-replica --store /ciphertext/replica`. Always choose a new output directory and verify the restored data and attributes.

### Choose an external version in the browser

Use a trusted Linux workstation with the verified CLI and `scripts` from the same revision. Select one online S3-compatible or WebDAV reader and an independently recorded generation. Provision read-only credentials for this namespace. A local `noDelete` setting cannot restrict permissions on the storage account. This console issues only list and restore reads. For archived objects follow the separate retrieval procedure.

Protect the reader, trust file, recovery key, credentials and any custom CA with mode 0400 or 0600. Create empty private directories `/owner/web` and `/owner/external-session` and a separate output parent `/restore` (0700). Keep the inputs outside these session directories. Choose a recognizable label and an absent destination.

```sh
python3 -I -B /owner/tools/scripts/external_recovery_console.py \
  --directory /owner/web --state /owner/external-session --port 39876 \
  --outpost /owner/tools/outpost --bootstrap /owner/private/reader.json \
  --trust /owner/private/unpacked-001/trust.json \
  --generation "$GENERATION_ID" --key /owner/private/unpacked-001/recovery-owner.json \
  --destination 'Recovery station' --output /restore/fresh
```

The listener is `/owner/web/management.sock`. The port sets the expected browser origin. From the operator's private machine run `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:39876:/owner/web/management.sock "$READER"` and open `http://127.0.0.1:39876/setup?lang=en`. Anyone with access to this tunnel can use the session. Close it and stop the console after use. The CLI has a one-hour deadline for each read by default. To set a different limit, choose `--timeout-seconds` between 1 and 86400 before starting the session.

1. Check the target identifier, domain, generation and destination. Confirm the metadata read and select a reason. The storage operator may charge for requests and downloads. The private file `versions.json` contains decrypted names. A list alone cannot establish payload availability.
2. Select one version and check every name, including any hard links. Confirm the destination and reason again. Only the dependencies of that selection are fetched for restore. A separate local audit entry covers each operation. The restore entry identifies the generation. The private session binds the selected version to that operation.
3. Refresh after an interrupted response. Restart with the same arguments and unchanged inputs to inspect a completed session. An interrupted or inconsistent result stays unconfirmed. Keep the session, audit records and any output, then inspect the destination independently. There is no automatic retry, overwrite or release step. For another attempt use new empty session directories and a new destination. A verified result records the original restore. It does not recheck later changes inside the output tree.

### Pause without reading earlier blocks again

When restoring a selected version from a holder, S3 or WebDAV, choose **Pause reading**, then refresh the status. The panel distinguishes a queued request, a sent request and a confirmed pause. The final block might finish first. In that case check the restore outcome.

Once paused, the reader keeps verified blocks in staging and waits before reading the next block. Choose **Resume reading** in the same session. The operation ID is unchanged. Each change needs a fresh form. Stop remains available. A pause does not extend the operation deadline, credentials or holder reservation. On expiry or process exit, check the result and reservation release before trying again. Block-level continuation does not survive process restart.

For matching CLI and panel versions, select `--restore-control-fd FD` instead of `--restore-progress-fd FD` for a single version. The same private socket rules apply. In control mode each progress sample also reports `control` and `paused`, initially `0` and `false`. Send separate ASCII datagrams `pause 1`, `resume 2` and so on with no newline. Retry the same number until confirmed. Stale commands have no effect. Advance one number only after confirmation. The observation-only mode accepts no commands.

### Watch or stop a private recovery read

Use matching versions of the CLI and the private scripts, including `recovery_child.py`. Both the holder and external-storage panels support the same procedure.

1. Choose **Refresh status** to check the current read. While restoring a selected version, the panel shows checked blocks and the block count when measurements arrive. Metadata, directory work, aliases and the final rename do not add blocks. A full bar alone cannot prove publication. An empty file may have no block samples.
2. To interrupt a list or restore, confirm **Stop** in the busy panel. The request names only the current read. Wait for the child process to exit and refresh. A second stop or an old form cannot start, stop or repeat a later operation. Releasing a holder reservation has its own confirmation.
3. On `STOPPED` the read either never started or the command returned `CANCELED` (130) and the matching audit record confirmed cancellation. The destination must be absent. Review the list again or confirm a fresh metadata request. A new restore requires a new selection and confirmation, with a different operation ID. It starts at the beginning. External reads can incur charges again.
4. A late stop cannot undo publication. Trust only a verified receipt and the checked destination. For `UNCONFIRMED`, preserve the session and audit directory and inspect the destination before any new attempt. If the holder reports a pending release, use the separate release procedure. Closing a browser tab does not cancel the reader.

For integrations, `restore-peer` and `restore-external` with `--version` accept `--restore-progress-fd FD` on an inherited connected unnamed Unix datagram socket. Check `restoreProgress` in `outpost help` first. Each `outpost-restore-progress-1` datagram contains only `format`, `checked` and `total`. Samples are optional, cannot grant consent and carry no file names. The reader can drop them under backpressure. The command result, audit and receipt remain authoritative.

### Save one version for offline recovery

Both `verify-kit` and `restore-kit` require one `--version` with the exact 64-character lowercase hex version ID. Supply absolute paths to `--key` and `--store`. Only `restore-kit` takes a new absolute `--output` path. The optional `--require-isolation` flag is available on both. Repeated, empty or unrelated options stop the command with `INVALID_ARGUMENT` (exit 2) before opening the kit.

While the catalog and data are available, set `VERSION_ID` to the exact `version` from the listing above (64 lowercase hex digits). Keep the same `GENERATION_ID`, `key` and `trust`. Export takes one version with all its names, including hard links. It accepts neither `--input` nor archive storage.

Choose **one** source. Use a new directory under a separate private parent you own (0700). To reserve extra free space beyond the kit, add `--min-free-bytes N` (default 0).

**Local replica**

```sh
/owner/tools/outpost export-replica-kit --store /ciphertext/replica \
  --key "$key" --trust "$trust" --generation "$GENERATION_ID" \
  --version "$VERSION_ID" --output /kits/private/chosen
```

**Online S3-compatible or WebDAV storage**

```sh
/owner/tools/outpost export-external-kit --bootstrap /owner/private/reader.json \
  --key "$key" --trust "$trust" --generation "$GENERATION_ID" \
  --version "$VERSION_ID" --output /kits/private/chosen
```

Export copies the encrypted dependencies and verifies the contents from the new local copy before publishing the directory without overwriting existing data. Check `generation`, `version` and `exported=true`. An interrupted export may leave a private `.outpost-kit-*` directory. Do not use it for recovery.

Keep the recovery key separately from the kit. With the saved version ID and trusted reader, verify the kit and restore into a new directory. No source, index, catalog, other replica or control plane is needed.

```sh
/owner/tools/outpost verify-kit --store /kits/private/chosen \
  --key "$key" --version "$VERSION_ID" &&
/owner/tools/outpost restore-kit --store /kits/private/chosen \
  --key "$key" --version "$VERSION_ID" --output /restore/from-kit
```

## Read one version from a holder

Use a separate trusted machine when the owner knows the checkpoint but the original source and management service are unavailable. One authorized holder must still be reachable. For recovery without a network, use the materialized replica or file kit above.

Prepare a fresh reader volume, bootstrap and mTLS identity, a current owner-signed trusted enrollment, the signed reader policy and a **decryption-only** owner file. Keep all private files outside the worker directory. Install no listener, control client or storage credentials. The policy must contain one domain and one explicit PULL of the chosen generation. Both nodes must be named holders with the permitted direction. The holder must authorize the matching operation and revision. Autonomous replication, extra jobs, repair, upload, ingress and management grants do not qualify. Check the tenant, repository and epoch independently.

The private `request.json` is a local selection. It grants no permissions. The following shape is illustrative. Encode compact JSON in this field order, replace every placeholder with the corresponding lowercase 64-digit hexadecimal ID or digest, and replace `{}` with the complete original signed enrollment object. Hash the exact signed policy bytes accepted by `config-apply`. Keep the request private (0600, at most 128 KiB). Supply the pinned checkpoint separately.

```json
{
  "format": "outpost-peer-recovery/v1",
  "tenant": "<tenant>",
  "domain": "<domain>",
  "peer": "<holder>",
  "operationId": "<signed-pull-id>",
  "generation": "<checkpoint>",
  "policySHA256": "<signed-config-sha256>",
  "enrollment": {}
}
```

Initialize once on a new volume. **Do not run the scheduler** with this bootstrap. The first valid read admission sets `peerRecoveryOnly` in signed local controls before contacting the holder, even if it is offline. The reader then rejects `worker-run` and controls rollback. Keep its state for pending releases. To change roles, provision a separate installation. Ordinary worker records retain their encoding.

Prepare separate private directories for the view and audit (0700). Choose a different fresh 64-digit lowercase hexadecimal audit ID for each command, distinct from the signed PULL ID. Select `VERSION` from the private report only after the listing succeeds and its hold is released.

```sh
outpost worker-init --bootstrap /owner/reader.json
outpost config-apply --bootstrap /owner/reader.json --input /owner/reader-policy.json
outpost list-peer --bootstrap /owner/reader.json --input /owner/request.json \
  --generation "$CHECKPOINT" --key /owner/decrypt.json \
  --output /owner/view/versions.json --audit-dir /owner/audit \
  --operation "$LIST_AUDIT" --reason RECOVERY_DRILL

outpost restore-peer --bootstrap /owner/reader.json --input /owner/request.json \
  --generation "$CHECKPOINT" --key /owner/decrypt.json --version "$VERSION" \
  --output /restore/new-selection --audit-dir /owner/audit \
  --operation "$RESTORE_AUDIT" --reason RECOVERY_DRILL
```

The listing reads signed catalog and encrypted descriptors, without file payloads. Only the private 0600 list includes names and hard links. Check all names before restoring one exact version to a new directory. No overwrite or fallback is allowed. The local audit records `METADATA` or `SELECTED` and the effective user. An admitted audit ID cannot be replayed. Keep an interrupted output for inspection. Neither the list nor the local restore creates a replica completion receipt, changes the holder assignment or updates the management recovery history.

A successful restore identifies the verified version and checkpoint. `objectBytesReceived` counts verified object bodies only. If `cleanupPending` is true or the command reports `PEER_RELEASE_PENDING`, retry **only** the release with the same active authority. Check the original audit and destination separately. An unknown restore result cannot be inferred from a released hold. A failed initial lease request that never reached the holder may leave no remote binding. Only a read still pending before any GET can retry that lease with a fresh audit ID. If the grant expires, stop and obtain a new authorized recovery path.

```sh
outpost release-peer-restore --bootstrap /owner/reader.json \
  --input /owner/request.json --generation "$CHECKPOINT"
```

### Select a version in the owner browser

Use the trusted reader and signed inputs described above. Run `worker-init` and `config-apply` on that reader first. Use the CLI and the `scripts` directory from the same verified revision. Run the console as the reader operator on Linux. Keep the bootstrap, original policy, trusted enrollment and decryption file private (0400 or 0600). Create separate empty `/owner/web` and `/owner/session` directories and a private output parent `/restore`, all mode 0700. Keep them outside the reader volume. The output `/restore/fresh` must not exist. Give the destination a label the operator can recognize.

```sh
python3 -I -B /owner/tools/scripts/peer_recovery_console.py \
  --directory /owner/web --state /owner/session --port 39876 \
  --outpost /owner/tools/outpost --bootstrap /owner/reader.json \
  --policy /owner/reader-policy.json --enrollment /owner/enrollment.json \
  --generation "$CHECKPOINT" --key /owner/decrypt.json \
  --destination 'Recovery station' --output /restore/fresh
```

The console listens only on `/owner/web/management.sock`. The port declares the browser origin. From a private workstation, run `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:39876:/owner/web/management.sock "$READER"`. Open `http://127.0.0.1:39876/setup?lang=en`. Anyone who can reach the forwarded port can use this session. Keep it private and close the tunnel and console after use. The management server and backup agent need no access to the console or the decryption file.

1. Check the tenant, holder, domain, checkpoint and destination. Choose a reason and confirm reading the catalog. Outpost prepares its own private request and audit ID. It fetches metadata without the file contents.
2. Review one entry. Check every name, including hard links, and the version ID. The list admits up to 4 MiB and 4096 entries, 20 per page. Changing the selection, going back to the list or refreshing the session invalidates the previous confirmation.
3. Choose a reason for the restore and confirm. Refresh the status if a reply is lost. A verified result includes the operation ID, original verification time in UTC and byte count. Preserve the private `session/audit` records. The list in `session/versions.json` contains decrypted names.
4. If release is pending, confirm that action separately before any further read. It needs the original authorization and no output files. Restart the console with the same inputs to inspect a previous action. It never repeats a read after an interruption. If the result is unconfirmed, check the destination and audit before starting a new session. Keep the session and reader until outstanding holds have been resolved.

## Prepare a new key epoch

For the first installation, [create the owner and planner pairs separately](worker-install.md#first-signing-keys-and-receiver-policy) with `outpost signing-keygen`. Use the owner response’s `publicKeySHA256` for the volume scope. Keep the two signing authorities separate from the recovery key and the TLS identities.

On an offline owner host, enroll an owner-only volume with the SHA-256 of the raw Ed25519 authority public key as its scope. Create a private output parent on that volume. The private request `outpost-owner-epoch-request-1` contains the `volume` binding, the absolute `directory` of the parent, an opaque `operationId` and a `reason`. Use `initial` for a first epoch. For `scheduled-rotation`, `key-compromise` or `placement-change`, include `prior.path` and the independently retained `prior.sha256` of the previous recovery package with its verified checkpoint.

Run `owner-epoch-create --input PRIVATE_REQUEST --key OWNER_AUTHORITY --output NEW_PRIVATE_DIRECTORY`. The authority file contains `privateKey`. The command publishes a new independent data domain and repository, separate data, writer and maintenance keys, `trust.json` and an owner-signed `preparation.json`. The receipt records the old checkpoint and age, operation and actor. The private files are written with mode 0600. Keep the maintenance key on the owner's host and provision only the keys each authorized component needs.

If the reply is uncertain, verify the existing result with `owner-epoch-inspect --input PREPARATION_RECEIPT --trust OWNER_PUBLIC_KEY` and compare the operation. The trust file contains the independently held `publicKey`. A `PREPARED` receipt precedes the separate policy and source enrollment steps. Keep the previous recovery package and its ciphertext through the old epoch's full retention period. Before retiring its recovery material, restore retained versions from both epochs with the matching kits and verify the intended old writer fence.

## Fence the previous source writer

After the successor source has a verified full checkpoint and independent restoration, the old source's owner can sign an exact local fence. Use `outpost source-writer-fence-sign --key OLD_SOURCE_OWNER_KEY --input PRIVATE_REQUEST --output NEW_SIGNED_FENCE`. The `outpost-source-writer-fence-1` request contains `operation`, `source`, `profile`, the SHA-256 of the exact old checkpoint in `previousCheckpoint`, the base64 `preparation` receipt and `successorCheckpoint`, the independent recovery evidence hash in `restoreEvidence`, `notBefore` and `expiresUnix`. If the preparation signer is a different approved authority, pin its raw public key in `preparationAuthority`. The owner supplies the independent recovery evidence. The old source verifies the signed preparation and successor checkpoint and checks the configured minimum copy count.

Apply it with `outpost source-writer-fence --bootstrap OLD_SOURCE_FILE --input SIGNED_FENCE`. The source requires its exact complete head and settled reclaims, then durably records the fence under its capture lease. `source-status` shows the original installation time and evidence hashes. Capture, schedule execution and authority renewal return `WRITER_FENCED`. An identical retry returns the recorded result. Historical checkpoints and recovery exports remain available. The fence has no local undo and requires a compatible executable to read the journal. Revoke old credentials at the relevant holders and apply the new policy as separate operational actions. Retain the old recovery kit and its ciphertext for the agreed retention period.

The bounded owner-procedure test connects the actual CLI preparation receipt, the successor's signed checkpoint and bytes restored by the packaged reader to this fence. After reopening, the old source rejects another capture and preserves its original checkpoint. Both epochs are then restored again with their matching packages after the sources and receivers are shut down. Bounded holder-side revocation and persistent epoch fences are covered by the holder receipt below; retirement of old key material and full-scale lifecycle acceptance remain separate gates.

`checkpoint.json` preserves the original signed checkpoint and verification time. Export time does not renew copy health or establish the newest existing version. A missing or old checkpoint limits freshness knowledge without preventing decryption of an explicitly selected valid version with matching keys. The result reports only opaque identities, versions, sizes, hashes and that original checkpoint time.

## Interruptions and bounds

No existing package or extraction result is overwritten. A private `.partial-recovery-...` candidate remains after an interrupted or rejected write. At most four candidates per exact output name are admitted under an interruptible directory lock; parent enumeration is bounded to 4096 entries. Failed candidates are retained for owner inspection, not reused or automatically erased. Package input is limited to 256 MiB, each compressed tool archive to 64 MiB, its expanded members to 128 MiB, and manifest input to 2 MiB. Only the fixed names, regular files and declared architectures are accepted. These are operation bounds, not a total owner-storage retention policy or proof of sufficient physical space.

After an uncertain reply, a final result may already exist. Inspect it only if its expected digest is independently known. If the export receipt was lost, preserve the uncertain result and export to a different new name from still-trusted source material; retain that new digest. Do not replace an existing package or manufacture trust by hashing the uncertain result.

Short HDD checks cover private admission, tampering, malformed archives, static tool validation, concurrency, lost replies, original checkpoint age, owner-volume loss, actual process kills, and independent old/new file and complete-replica restoration with a selected packaged executable. Exact execution records and current-tool acceptance remain separate from symbol links. Full-scale restoration, physical media loss, key lifecycle and full product acceptance remain open in [product status](../product-status.json).

The [holder epoch receipt](../g2-history-evidence.json) complements the owner CLI procedure: actual worker TLS transfers, durable epoch rollback fences and independent restoration of both retained epochs passed on the isolated HDD fixture. It does not authorize or implement destruction of superseded key material.
