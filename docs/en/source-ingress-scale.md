# Retained 100 GiB capture and independent recovery

[Русский](../ru/source-ingress-scale.md)

The [source-bound receipt](../source-ingress-scale-evidence.json) records an incompressible, physically allocated 100 GiB source, a contiguous 8 MiB replacement and an unchanged capture. Four fresh standalone reader processes recover the full old/edited versions after source and operational-key loss. The combined edited request bodies total **33724819 bytes**, below 128 MiB; the unchanged capture sends zero file payload. The largest measured source-state checkpoint is **4042752 bytes** under the declared 2 GiB source-state admission budget. This checkpoint measurement is not an independently sampled all-time peak; source-file and source-view space are accounted separately.

## Actual failure and recovery chain

The original `7eec7ff` driver reached a complete base generation and durable edited progress, then failed its 36-hour alarm. The `9f0f712` driver resumed the same sealed edit with unchanged identities, authority, certificates and original counters, and completed the unchanged capture. It then failed the private recovery export guard. Both drivers remain FAIL.

The [owner export correction](owner-export-mount.md) at `8c78370` admits an unchanged enrolled filesystem/root after a namespace-local mount ID change while retaining a fresh complete observation during export. Actual CLI export, package inspection and extraction succeeded on the retained corpus. Their wrapper then failed because it expected a loose executable instead of the verified native tools archive. A separate readback verified that existing effect and extracted the pinned reader; the export was not repeated. That wrapper also remains failed. This is an explicitly composed workflow, not a fabricated successful original Go test.

All three capture observations below are carried from those recorded drivers. The edited totals include the prior stable counters. Their lost old file/descriptor split stays unknown (`-1`); it is never replaced by zero. Edited time starts at the original snapshot and includes stopped intervals. Object bodies include encrypted descriptor/root objects; other PUT bodies are counted separately. HTTP/TLS headers, response readback, logical references and raw channel throughput are not these counters.

| Capture   | Object request-body bytes | Other PUT body bytes | Allocated source state at checkpoint, bytes |
| --------- | ------------------------: | -------------------: | ------------------------------------------: |
| base      |              107395477507 |              1336854 |                                     1359872 |
| patched   |                  31103221 |              2621598 |                                     2703360 |
| unchanged |                       820 |              1311521 |                                     4042752 |

## Four full independent restores

Only the owned synthetic source tree, source runtime and seven operational-key/context files were removed after the trusted owner package was verified. The retained package contains the separately required decryption material and public trust, without a signing key. Ciphertext generations and failure logs remain available.

Two fresh CLI processes use the actual selected packaged reader `8c783708704dbf55cbf05a2472be3436bc4a6d15`; two more use the independently selected previous reader `0ad4d17f51f7dfd334eae02eb9cfc3bc06bc72c6`. Each process mounts only immutable ciphertext objects/catalogs, two read-only owner/trust files, its pinned executable and a fresh output. It has no source, mutable holder index/runtime, operational credentials, endpoint configuration or network. Separate deterministic oracles read every byte, compare old/edited hashes and verify the declared mode, ownership, nanosecond timestamp and hardlink identity. The same retained versions pass in both reader versions.

These immutable views share ciphertext inodes. They prove independent process recovery, not extra physical replicas or failure domains. The receipt keeps every reader/oracle log hash, actual memory peak and memory-limit event count; no zero limit-event count or quiet-machine performance claim is invented.

The first previous-reader controller exited with code 1 after its base restore and independent oracle both returned 0. Its exception was not retained; that failed driver remains recorded. Only the not-yet-started edited restore and its oracle were continued with the same binaries, namespace and resource/deadline limits. The base pair was not replayed. The continuation stores controller diagnostics and each phase receipt before reporting success. The base CLI duration is a wall-clock observation, and its oracle reports its own elapsed time, as distinguished in the receipt.

## Resource and profile boundary

The source driver used one CPU, 768 MiB memory, no swap, 30-second requests, 8 MiB catalog batches and the 2 GiB source-state budget. Its recorded memory peak was 805572608 bytes with 99998 limit events and no OOM/swap. Source timing includes cohosted/stopped intervals. Fresh reader/oracle processes run sequentially at one CPU/768 MiB/no swap with an eight-hour deadline per phase and admitted HDD reserve. No live service, network rule, storage capacity or authority was changed to obtain success.

This accepts one retained complete receiver and the composed recovery chain. It does not establish fresh initial capture under current source code, the separate matched asymmetric 100 GiB profiles, full three-holder S3-compatible/WebDAV upload/recovery, current installation or complete product acceptance. Real profile/account admission, physical failure domains and RPO/RTO remain separate.

## AT-03

Each capture emits `INGRESS_AT03_HTTP_TIMING` with counts and summed handler nanoseconds for object PUT, GET and HEAD, catalog PUT and GET, and other requests. `catalog-resume-hints` counts response headers set by the server. It cannot establish that the client received them. Totals include errors, may overlap and exclude connection setup and client-side verification. The timer keeps no request paths. A timing line alone cannot confirm capture or recovery.

After the last capture the progress log distinguishes recovery export and extraction, export of the two detached kits, source removal, then restore and verification for each of the five versions. The renamed file uses the patched byte reference. Short phases may finish between 30-second samples. Count completed versions using the five distinct `INGRESS_AT03_RESTORED` records and the final pass receipt.

The opt-in `TestSourceIngressAT03RetainsEditedAndRenamedVersions` links REQ-09 and REQ-44 to a single history of six captures. Each starts from the preceding generation. After the initial capture, the fixture replaces 8 MiB, repeats the capture unchanged, renames the same file within its domain, edits scattered regions and inserts 1 MiB. The repeat keeps the version. The rename changes the version while keeping the same file identity. Both must reuse the entire payload and send zero file payload bytes. Record source reads, new payload references, descriptor bytes and other request bodies separately. The 128 MiB limit on traffic applies only to the contiguous replacement.

After removing the source and operational credentials, the packaged reader restores the initial and renamed versions from exported file kits. It restores the other three distinct versions from the replica. An independent verifier checks each file, and the test rejects a name from a different version. The replica remains mounted during kit restoration. AT-04 requires separate evidence of recovery with access restricted to the selected dependencies.

Run this profile on a fresh admitted test volume with `OUTPOST_INGRESS_SCALE=1` and `OUTPOST_INGRESS_AT03=1`. The runner must supply the pinned fixture and recovery distribution, filesystem ID, a new test root and the exact byte count. Keep the 20% reserve and budget for both exported kits and all five outputs. A 128 MiB rehearsal checks the workflow. Section 20 requires a separate 100 GiB run.

## Counting the blocks affected by an edit

Run `TestIngressAT03RetainedBlockMeasurements` only after a successful history and five independent restores. Match each capture to its restore by generation and version. The unchanged capture uses the digest from the patched restore. Keep the generation IDs, file digests and recovery material private. Use a disconnected reader with a new scratch directory under `OUTPOST_TEST_ROOT`.

Set `OUTPOST_AT03_BLOCK_INPUT` to an absolute, read-only directory with four entries.

- `selection.json` contains compact JSON with keys `format` (`outpost-at03-blocks-1`), `sourceBytes` (the original length) and `points` in that order. Each point gives `phase`, `generation`, `version` and `sha256` in that order. Use the six phase names `base`, `patched`, `unchanged`, `renamed`, `scattered`, `inserted`. Pin the SHA-256 of these exact bytes in `OUTPOST_AT03_BLOCK_SELECTION_SHA256`.
- `reader` contains the recovery owner, trust and final checkpoint from the matching recovery package.
- `catalogs` and `objects` come from the retained replica. The verifier reads only signed catalogs, version envelopes and encrypted descriptor parts.

Require six ordered `INGRESS_AT03_BLOCKS` rows, `INGRESS_AT03_BLOCKS_PASS` and a successful exit. The first row counts every block as added. Each later row counts occurrences against the preceding version. First match the same content and encrypted location, regardless of file position. Then count identical content stored at a new location as repacked. The remaining occurrences are additions or removals. Check that the added, reused and repacked counts sum to the new total and that the removed, reused and repacked counts sum to the previous total. Check both identities in logical bytes too. Compare these numbers with the separately recorded request bodies. One transferred object may contain several blocks.
