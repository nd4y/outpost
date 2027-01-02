# Delayed archive recovery candidate

[Русский](../ru/archive-recovery.md)

The separate M5 candidate retrieves a file version or a complete generation from an admitted S3-compatible delayed-access tier. Each deployment must pass AT-28 with its actual class, retention rules, measured retrieval time and cost. Until then its production status is unavailable and it has no ordinary-storage RTO.

Both `archive-external-status` and `archive-external-request` report `profileAdmission: "NOT_ADMITTED"` and `ordinaryRTO: "NOT_APPLICABLE"`. The value of `progress.ready` applies only to the selected parts during their retrieval window. An open window leaves the admission decision unchanged.

## Prepare the target

Use a separate namespace and first publish the complete generation through the ordinary upload and readback path. Keep the immutable completion marker, catalog, blob descriptors, kit roots and encrypted file descriptors online for the full retention period. For every retained generation, keep the exact independently verified checkpoint, original planner-signed upload plan and plan SHA-256, public generation trust and the owner recovery kit. The planner must sign the physical part list. A worker-derived plan signs its delegation and does not meet that requirement.

Add an `archive` object to the [external recovery profile](external-upload.md#independent-external-recovery). Include the base64 Ed25519 public `planner` key and the following `policy` settings.

- `class` identifies the delayed storage class reported by HEAD. The admitted online response is a missing class header or `STANDARD`.
- `tier` is `Bulk`, `Standard` or `Expedited`, subject to target capability. `days` is the requested temporary availability period, from 1 to 30.
- `minimumWindowSeconds` is the minimum remaining time for starting recovery. Choose it from measured transfer and restore times. The reader checks the exact time at each HEAD and checks the earliest expiry again after scanning all parts. Exactly the configured duration is sufficient. Even a fraction of a second less blocks the start. If access lapses during a read, repeat the status check before requesting a new window.
- `maxParts` and `maxBytes` bound the entire selected physical closure, including metadata. One operation admits up to 32768 physical parts.
- `quote` contains `currency`, `requestMicros`, `gibMicros` and `maxBatchMicros`. Prices use millionths of one currency unit. The estimate rounds the data charge up per part and covers the retrieval request and retrieved bytes. Actual charges for metadata reads, temporary storage and egress are measured separately.

Configure and validate transitions separately. Use the `metadata` flag in each status result to protect the union of online parts across retained generations, together with the completion markers and blob descriptors. Move only eligible ciphertext payload parts. Use namespace-scoped credentials that permit read and retrieval initiation. Archive commands issue HEAD and explicit retrieval POST requests under the no-delete policy.

## Retrieve and restore

For both archive commands, `--input` names the signed plan. Omit `--version` only when you intend to process the entire generation. To limit status or retrieval to one version, supply `--version ID` once alongside the plan. Empty or repeated flags, including duplicate plan hashes or request limits, return `INVALID_ARGUMENT` (exit 2) before any storage request.

1. Run `archive-external-status --bootstrap PRIVATE_READER --trust TRUST --key OWNER --input SIGNED_PLAN --sha256 PLAN_SHA256 --generation ID`. Add `--version ID` for one file version. The command authenticates the checkpoint, physical part map and readable kit metadata before inspecting the selected parts. It reports pending, available, expiring and expired parts, the earliest temporary expiry and the estimated cost of parts requiring a request.
2. Run `archive-external-request` with the same inputs and a positive `--max-requests COUNT` to approve a batch. It reads current provider state for the whole selection before sending requests. It rejects a batch over the private cost cap. An accepted request can still be pending. If the response is lost, run status again before approving another batch. The client sends no automatic retry of a paid request.
3. For a restore that uses `--input SELECTION_FILE`, prepare the required versions individually with `--version` or prepare the complete generation. Wait for fresh `ready: true` status with sufficient remaining time for every required version or for the complete generation. Run `restore-external` with the same reader, trust, owner key and generation, then specify the desired restore selection. Supply `--archive-plan SIGNED_PLAN --archive-plan-sha256 PLAN_SHA256` and a new private output path. The archive reader rechecks the current window of every selected physical part before restoring. It issues no retrieval requests and refuses to start while any required window is too short. The reader still verifies hashes and ciphertext before publishing the output. If the window expires, repeat status and approve retrieval again for expired parts. Ordinary S3 and WebDAV readers continue to use the same restore command without the archive flags.

## Native CLI restart check

Native distribution CI selects `TestCLIArchiveRetrievalRestartsExpiresAndRestoresSelectedVersion` on amd64 and arm64 and supplies the selected current executable through `OUTPOST_EXTERNAL_RECOVERY_CLI`. After the synthetic target accepts a retrieval request and drops its response, a separate CLI process reads the exact generation/version status. The fixture checks that reconciliation does not repeat the accepted paid request. Its later phases reject an insufficient availability window, refuse expired payload without publishing plaintext, and restore the same bytes after a second retrieval.

Without that executable, the ordinary package test calls the status handler in the same process. That result establishes component behavior; the native job's named test result and executable revision are required for the separate-process assertion. Neither mode admits a real archive class or establishes its retrieval time, cost or RTO.

The [native receipt](../archive-cli-evidence.json) records that case on `056661c`: 0.39 seconds on amd64 and 0.40 seconds on arm64, with both selected-CLI revision fields identifying the exact commit and all six required checks successful. The independent process reconciles status; the other request and two 116 KiB restore phases call the handler inside the test process. Real archive-class and complete-generation admission remain separate.

The short HTTPS fixture covers authenticated metadata, a selected multipart file, a lost accepted request, a fresh status read, the cost cap, temporary expiry and a byte-for-byte second restore. A current HEAD response is an availability observation. Use a successful ciphertext audit and restore for integrity evidence. The current client creates no lifecycle rules, lists or deletes no remote objects, and does not extend a temporary window automatically.

The same fixture also requests the full two-file generation. A payload part becomes inaccessible after its successful HEAD. The failed GET must leave no output and no completion receipt. Check status again, explicitly request the one expired part and wait until it is available. The final restore uses the original destination and compares both files byte for byte.

The fixture checks the selected file before and after the availability window expires, then checks a directory selection and the complete generation. For each restored file it compares the regular file type, permissions, numeric owner and group, link count, nanosecond modification time and a user extended attribute against the source before backup. The two inputs have different permissions, timestamps and attribute values. These checks cover the synthetic Linux fixture. The earlier receipt for `056661c` predates the attribute checks.

For the synthetic tariff, each part costs 30 micro-units for the request and one for the rounded data charge. A budget of 30 blocks the request. A budget of 31 admits one part. After a lost reply, the next status check excludes that pending part from both the remaining bytes and the estimate. A separate clock-controlled test checks both orders of two availability windows. If the shorter window falls below the requested minimum while metadata is being read, the whole recovery stays unready.
