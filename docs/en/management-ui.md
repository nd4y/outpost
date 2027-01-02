# Management interface

[Русский](../ru/management-ui.md)

The domain view shows the effective deadline and the transfer authority observed when the policy was fetched. An open tab also warns when its device clock reaches that time. Refresh the policy after a signed renewal. If the service omits both fields, the interface marks the domain window as unknown and uses the existing command grants. See [domain deadlines](management-api.md).

The management service serves its embedded interface at `/`, with `/ui/app.js`, `/ui/locales.js`, `/ui/journal.js`, `/ui/recovery-list.js`, `/ui/retention.js`, `/ui/retention-panel.js` and `/ui/app.css`. These are exact, authenticated GET routes on the configured management origin. The same client-certificate identity and local role/scope assignments apply to the interface and API. No external scripts, fonts, analytics, payload proxy or decryption keys are involved. Direct API authorization remains authoritative.

Update the private web gateway before or together with the control plane. Earlier gateway route lists do not serve the language module. If the panel fails to load, restore the previous matching pair.

Choose an enrolled node and domain to inspect sources, placement, routes, storage targets, signed reports, generations, queues and space. A report's original observation time remains visible. Missing values mean unknown, not zero. The job table can show part bytes confirmed by the reporting worker against the full signed external upload plan. Copy readiness is shown by the job phase and separate target evidence. A completed transfer is not proof of target readback or trusted restore. Refresh after an outage; changing scope clears the previous view.

Open **Selected identifiers** to read or copy the full tenant, node and domain IDs with the keyboard. Clearing the tenant also clears its node, domain and paging state. Changing the selection cancels any action still waiting for a permission check. Review the new scope before trying again. For a request already sent, follow the original receipt in the journal.

The node picker preserves the selected node when loading another page. The list and its notice accept replies only for the current cursor and scope. If the focused More nodes button disappears, focus returns to the node picker. A response leaves focus on any other control where the operator has moved it.

For an assigned trusted holder, a complete generation can show the original report time beside its status. The selected report must be current and include observed local inventory under the same configuration revision as the displayed active policy. The timestamp identifies the report that described the copy as complete. It does not show the first completion time, current disk health or the ability to restore independently. An unavailable or stale report, unmatched policy or a copy outside that assignment has no such timestamp.

Read **Measured progress** in the command results by operation. A scrub reports verified objects against its known total. During a restore, the counter advances after each authenticated data block has been written to staging. It counts repeated blocks each time they are written and excludes metadata and extra names for a hard link. The worker samples intermediate progress at most once per second. A retry restarts the count. During a retry wait the worker has saved the next attempt and has yet to issue a final receipt. Even at 100%, wait for the final receipt before treating the restored data as available. Withdrawing authority before publication leaves the staged data unpublished and preserves unrelated pins. A verified restore reports the bytes it actually restored, including zero for an empty selection. A selection does not inherit the size of the whole generation. A count above the browser's safe integer range needs an exact decimal measurement for that operation, generation and verification time. A completed retention or maintenance operation reports elapsed seconds from the worker's start and finish timestamps. If no reliable measurement exists, the cell reads **Unknown**. The status column separately shows whether the command succeeded.

For a completed restore with a matching verified receipt, **Worker time** is the interval from the worker accepting the command to finishing it. It includes retries after acceptance. The panel subtracts `startedUnix` from `finishedUnix` at one-second resolution. A zero means both timestamps fall in the same second. The receipt must belong to this operation and generation, and verification must fall within the interval. Missing or contradictory evidence leaves the measurement unknown. To measure total recovery time, also record the original incident, dispatch delay and successful application checks.

The generation table shows the original time of the most recent verified restore for that node and generation. It labels the whole generation or selected file versions according to the admitted command. For older reports that contain only a restore time, the interface identifies the node as its source and labels the scope as unavailable. Copy completeness, backup creation and target readback remain separate. A historical restore can still be shown when the current copy is damaged.

The [management API](management-api.md) checks the writer epoch of each restore against its original command. A result from a different epoch cannot replace the verified restore time, scope or logical size from a matching result in the same report. After a rotation, historical evidence can remain visible in a report marked `STALE`.

The logical size column shows restored file bytes and the dated measurement from a verified whole-generation restore. Selected-file restores leave that measurement unchanged. The size stays unknown until the selected report and command journal contain matching whole-generation evidence. The measurement applies to that generation and node. Physical volume usage is measured separately.

In the capacity view, read **Logical bytes in this domain’s latest complete version** for the selected holder and domain as of the last report. This line uses the full restore of that exact generation, even after a more recent selective restore. It counts hard-linked content once. A measured zero is valid. An unknown value can mean that the newest complete generation has no full measurement, that the report is stale or ambiguous, or that its policy or writer epoch has changed. Refresh before making a capacity decision. Do not extrapolate this value to other domains, retained versions, or physical use of the shared volume.

An owner selects an already signed configuration file, reviews its exact digest and changes, then applies that preview against the observed revision. The browser does not sign policy. An operator chooses an available command and exact target. Restore requires an exact generation, a locally admitted recovery preset and an [explicit choice of versions or the whole generation](#choose-what-to-restore). A maintenance command requires a separately signed permit.

For explicit full uploads in the signed candidate, the policy preview shows the declared ciphertext parts and catalog bytes by target and generation. The table covers each plan across all its workers. Observed capacity stays in its own field. A repeated request keeps the original configuration preview and signed apply input.

To estimate all retained generations on a route, choose the signed configuration under **Policy**. Select the sending and receiving nodes in **Estimate retained history on a replication route**. Attach all signed catalogs from the sender's current inventory together and leave the operation ID empty. Select **Preview changes**. Check the recipient, report time and generation IDs before using the estimate. The panel counts shared objects once and displays catalog bytes separately. It cannot certify free space on the receiving node.

If the set is incomplete, refresh the sender report and supply matching catalogs. The combined limit is 8 MiB for up to 256 files. If the set is larger, leave the history estimate unknown. Subsets cannot establish the total. Changing the route, files or scope invalidates the review. A saved operation can only replay its original preview without this estimate.

To size one generation, select its writer-signed catalog and enter the operation ID from the signed job. For an autonomous PUSH or PULL, use the operation derived for this catalog by [the route audit](peer-transfer.md). The trusted sender must have a fresh report of the complete local generation. Use an owner-held copy of the exact signed file, stored as `catalogs/<generation>` in the replica. The preview shows sending and receiving nodes, direction, unique ciphertext objects and catalog bytes. The catalog is used only for a fresh preview. A retained preview displays that peer volume is unavailable and preserves the original configuration digest and revision for retry. Changing the catalog, operation or scope cancels the superseded preview.

The browser assigns an operation ID and saves the request before sending it.
Each actor has 16 ordinary slots and one additional slot reserved for `pause`.
The entire journal must fit in 3 MiB. The browser keeps it across tabs and
restarts. Web Locks serialize updates and limit the wait to send a request
for the same actor to 15 seconds. Concurrent matching drafts use the same
saved ID and request bytes. Coordination covers one browser profile and
origin. Other devices have their own journals.

Old session-storage records migrate only after the merged persistent journal is written and read back. A missing lock API, corrupt/full storage or interrupted migration blocks admission. Uncertain records cannot be removed; a terminal receipt can be removed locally without deleting its remote operation. A stale tab cannot resurrect a removed record. After capacity changes, review the draft again.

When you submit a command or apply a configuration with the keyboard, the button
is disabled while the request is pending. Focus returns to that button after a
reply or a connection failure if you are still on the same action. If you use
Tab, switch windows or select another control, the response leaves focus alone.

Read the receipt after a lost reply; retrying configuration requires selecting the identical signed file. Current session roles/scopes are checked before dispatch, and saved configuration previews require an authorized receipt lookup or fresh preview. Role/scope changes clear the old view. Original signed grants and permits remain in the browser journal, so use a private browser profile on a controlled device. Browser storage can be cleared or evicted and is not the authoritative audit. Retain operation identifiers independently; the service's audit and receipt API remain the recovery path. Local removal and clearing browser data do not cancel remote work.

The English/Russian interface uses native controls, explicit labels, visible keyboard focus, status text, bounded tables and a narrow-screen layout. Loading, empty, missing, forbidden, offline, stale and invalid states remain distinct. Automated browser checks, manual accessibility inspection and installed-service acceptance are separate gates. This document defines the interface contract before its implementation and does not grant permission to expose a port or change a working service.

Selecting a generation moves keyboard focus to the exact generation field when it is enabled. If the field is disabled, focus moves to the Operations heading and Tab advances to the available controls.

Navigation is named “Sections” and the selection region is named “Scope”. Generation buttons and worker result disclosures include the row number in their accessible names. Numbering continues across pages, so the first control on the second page identifies row 51.

When you switch languages in an open configuration preview, the labels, table headings, page controls and missing values update in place. The preview keeps its data, page and keyboard focus without another preview request.

An operator can still read a receipt if the policy request succeeds but the node report fails. While the report is loading or unavailable, the interface disables new commands and retries for the selected tenant, node and domain. Refresh the view after connectivity returns. A delayed permission response cannot dispatch a command from the previous view. A successful read restores the actions allowed by the policy. A missing report and a report marked `STALE` remain distinct from a failed read. Only HTTP 404 with `format: outpost-management-error-1` and `code: UNAVAILABLE` confirms absence. An unrecognized error page, an incomplete JSON response or a different status keeps the selected commands blocked.

Under **Copies**, an owner can [request a receiver report or change its schedule](report-pull.md) when a collector is installed for the selected scope. The last delivery time describes the exchange. Use the original observation time to judge freshness. A failed delivery leaves the previous signed report visible. Refresh after an interrupted request before deciding whether to retry.

## Navigate the Carbon console

Choose a tenant, node and domain. Use the section links to jump to copies, placement, operations, policy or activity. The highlighted link follows the visible section without moving keyboard focus or changing a pending request. The first Tab lets you skip to the main content.

The console embeds its stylesheet. It needs no CDN, remote fonts or runtime Node.js. For design changes edit [console.scss](../../scripts/carbon/console.scss). With the standard tools installed, run `npm ci --prefix scripts/carbon --ignore-scripts` and `npm run build --prefix scripts/carbon`. Commit the generated CSS with its source. IBM Carbon Styles is distributed under the [Apache 2.0 license](../../scripts/carbon/LICENSE).

## Check the source schedule

If the source reports `REFUSED`, compare the requested interval with the local minimum in minutes. This applies to pause requests too. Check the source console before assuming that work has stopped. Refresh the same pair, select the desired mode and an interval at or above the minimum, then review and confirm a new revision. If the response is lost, refresh before deciding whether to send another request. A refusal supplies no installation time or backup result.

1. As owner, select the receiver and domain. Under **Placement**, find **Source backup schedule** for the [approved direct profile](source-scheduling.md#scheduling-from-the-management-service). Check the tenant, domain, source, receiver, profile and configuration digest in the schedule itself. A profile ID may be the same for another pair. Changing the receiver or domain clears unsent choices and confirmation. Any order already sent still belongs to the original pair. Reselect that pair to check its outcome. Compare the requested interval and mode with the installation time and local revision. A pending order has no observation.
2. After **The source confirmed schedule installation**, select **Refresh schedule**. This reads the status without issuing another order. Under **Local schedule on the source**, check whether the schedule is enabled, on local hold or blocked. Check the phase, next run or retry, attempts, error code and last completed generation. A scheduled time shown during a pause does not promise a start.
3. Check the observation time and age at read using the browser device clock. The service applies its report age limit, capped at 120 seconds. Treat stale observations as history. If no observation has arrived, access is denied or the reading fails, check the source console before acting. A completed run alone cannot establish copy coverage or recoverability.

## Loading the console in several tabs

The two-tab check records a single successful request for the initial node list in each tab. It reads a copy of that same response to the end and verifies that the expected node appears in the list and the selector. A duplicate request, an HTTP error or a truncated response fails the check. A late browser transport event for a response already verified in full does not trigger a retry.

A browser requests several scripts together. When all ordinary request slots are in use, up to 12 requests for the embedded interface can wait within the original timeout. Only configured users with an interface role can wait, and only for exact GET routes without a query string or a body. The limit on active requests stays the same. Ordinary API calls still return HTTP 429 immediately when busy. Submitting or delivering a command uses separate capacity.

If the page stops loading, wait for the busy period to end, then reload it. After an interrupted operation, inspect the original receipt before submitting anything else. The console reads plan status and step receipts in sequence because both share the same large-response slot. If their registry revisions differ, refresh the plan.

## Before a transfer enters the queue

Select a worker and a domain. Under **Peer discovery**, look for the peer and direction on each replication rule. PUSH sends to that peer. PULL receives from it. The time is the last check saved by the worker. A pending rule has no check time or count yet. A retry or a blocked check shows the reason and may include generations found before the error. A successful scan can find zero generations.

An empty queue can mean the scan has yet to finish. Check the jobs for transfers and check complete copies for the generation you need. A discovery count certifies neither. The console hides routes when the report and policy no longer match. Missing or older reports and unavailable journals leave discovery unknown. Refresh a stale report before using the historical rows to decide what to do.

## How much space did a transfer lack?

On the current queue page, find a peer transfer blocked for space. The details below the table show its direction, attempt, time and the shortfalls for data, temporary files and the shared limit. For example, a shortfall of 1 MiB for data and 1 MiB for the shared limit may describe the same 1 MiB. Never add them. A zero applies only to that particular limit.

An unknown amount can mean that the worker has no matching measurement or that reporting is disabled. A stale report describes an earlier attempt. Check the receiver again before retrying. Do not remove backups on the strength of a historical value.

## Read a transfer counter

In the job table a running peer transfer shows the confirmed ciphertext bytes and the bytes missing when this attempt began. For example, 7 / 32 means 7 bytes confirmed out of 32. A new attempt can start at 0 / 25 because the receiver kept the first 7 bytes. A full count still leaves publication and verification to check. A missing measurement appears as unknown. Check the report age and the matching generation before using a number from an earlier observation.

## Why a transfer between nodes stopped

Check the report age and job phase in the queue. For a transfer between nodes the last column keeps the worker's error code and explains the next step.

- `BLOCKED` requires attention before retry. For `UPGRADE_REQUIRED`, verify the reader version and preserve existing copies during the upgrade. For `DATA_INCOMPLETE`, check the source copy. For `POLICY_BLOCKED`, check the allowed route and permissions on both nodes.
- `RETRY_WAIT` means the worker can retry automatically when conditions allow. Authorization must be valid. This report does not give a retry time.
- `PAUSED`, `QUEUED` and `RUNNING` can carry a previous error. A new attempt can already be in progress.
- If the report is stale or no longer matches the current policy, refresh before acting. For an unknown code or inconsistent phase, check the node log.

These explanations do not change job eligibility or trigger a retry.

## Why an upload stopped

Check the observation time, then the job’s error column. For `TARGET_CREDENTIALS_MISSING`, configure credentials locally on the worker assigned to that target. For `TARGET_AUTH`, check permissions. For `TARGET_CAPACITY`, check the target quota and object size limit before changing local storage. For conflicts or failed integrity checks, keep the existing copies and verify which objects the plan requires. The code remains visible alongside the explanation when you change languages. A queued retry clears the old error. Only a later observation can confirm completion.

## Which local copy is the latest?

Read **Latest known complete version** for the selected trusted node. The panel shows the highest complete generation number, its ID, snapshot time and original report time. Two snapshots can have the same timestamp. A later scrub of an older copy or an unfinished transfer cannot move the number forward.

During a connection failure, use these values only as the last observation on that node. Another node may have a newer copy. If the inventory is absent or ambiguous, the panel shows **Unknown**. Check the generation ID across the assigned holders before choosing a restore source.

## Review a node registration

1. As an owner with access to every domain of the node, select its tenant, node and a domain. Use **Reload node registrations** to read the current revision. The action affects the entire node, including the other domains listed in the review.
2. Follow the [signing procedure](management-api.md#enroll-the-first-node) offline. Keep the node key, class, domain set, repositories and writer epochs. Increase the registration revision. For extension, sign an active interval with a later end date. For revocation, sign `revoked=true`. Choose **Extend registration** or **Revoke registration**, select the signed JSON file of up to 64 KiB, then select **Review registration**. Keep the signing key offline.
3. Compare the node, action, revisions, lifetime, every domain and file SHA-256. Save the operation identifier. Check the acknowledgement and select the action button. Cancel or change the selection to discard the review without sending a change.
4. If the reply is lost, the panel reads the receipt once. Use **Read registration receipt** if it is still unknown. The browser keeps the operation identifiers, scope, revision and digests for a pending request. It keeps no signed file. Reattach the exact same file and action to explicitly retry the original request. A missing receipt alone cannot establish failure. `SUPERSEDED` means a newer registration fences the missing request. `ABANDONED` means the owner stopped an unpublished operation. Neither is confirmation of the proposed change.

`COMPLETE` confirms the recorded revision. Check the refreshed list for current registration. A new revision can invalidate assignments tied to the previous registration. Review their status before resuming automation. A registration does not renew a source grant or a transport certificate. Central revocation does not erase backups or guarantee immediate shutdown of a disconnected node.

## Which destinations have this generation?

For a complete copy reported by its own trusted holder, choose **Prepare restore from this node**. The console rechecks owner access, the holder's restore grant, its report and the original coverage. If a node has not loaded yet, load more nodes, check copies and choose again. A changed or expired report requires a fresh check. External storage and untrusted copies have no direct restore action here.

When the checks pass the form selects the holder and generation. It clears the previous preset, version selection and confirmation. Choose an output preset on that holder, review the restore scope and confirm separately. Choosing the source sends no restore command. A complete copy alone does not establish a successful restore.

As the owner, select a node and domain. Under **Copies of one generation**, enter the generation ID or use the action in its table row. Choose **Check copies**. The result uses the selected node's policy at the displayed evaluation time. Changing the ID or refreshing clears the result.

For two assigned holders, **Confirmed copies 1/2** means one confirmation is missing. **Older copy** identifies a holder that has an earlier complete generation. **Unknown** can mean that the report expired. Check its time and refresh before deciding to transfer data. A claim from an untrusted holder or an old external receipt cannot increase the count. The [coverage response](management-api.md#check-the-assignments-of-one-generation) distinguishes stored data from additional verification.

With [audit history](management-api.md#scheduled-external-audits-across-generations-v10), compare results by both target and generation. A missing part in an older generation can appear beside a successful check of a later generation on the same target. Match the ID when choosing a restore point. An expired check, a receipt alone or an older configuration cannot confirm current coverage. Refresh the report and use **Check copies** for the selected generation. A missing result does not mean the target lost a copy.

## Choose what to restore

With the owner or recovery role, choose **Restore**. Check the node, domain, exact generation and local recovery preset. An empty version field alone cannot start a restore.

For online S3-compatible or WebDAV storage, open the [private external recovery console](owner-recovery-package.md#choose-an-external-version-in-the-browser) on a trusted workstation. Use a generation ID you have checked independently. The operator confirms a metadata read and then a separate restore. Do not send the key or file list to the management server.

During a read from a holder or external storage the private panel can show verified blocks, pause before the next block, resume the same read or request a stop. A late stop may still result in a verified file. Check the [recovery instructions](owner-recovery-package.md) before requesting another read.

**Check all names before selecting a version.** A list filtered by directory can hide hard links outside that directory. A restore by version ID includes all eligible names, even those missing from the filtered list. Ask the owner to generate a full list for the same source and generation without `--input`. In that trusted file, find each exact `version` in `entries` and check every value in `names`. If you cannot confirm the full set of names, stop before submitting.

1. To choose by name, have the owner use a verified CLI and a [separately verified checkpoint](owner-recovery-package.md#find-a-version-by-name). Run `outpost list-replica` with `--store` for a local replica or `outpost list-external` with `--bootstrap` for an online reader. Supply the owner's key, trust file and exact `--generation`. Use the private JSON file written by `--output` (mode `0600` in an owner-only `0700` directory). The console summary has no names.
2. On the trusted device, set `LIST` to the path of the original JSON file. Run `sha256sum < "$LIST"` before copying it. Keep the 64 hexadecimal digits in a separate trusted record. Preserve every byte, including the final LF. Do not reformat the JSON or convert line endings. A digest calculated only from the received copy cannot establish its origin.
3. In a private browser profile, select the file and enter the independently recorded SHA-256. Choose **Check and open locally**. The tab checks the digest, generation and exact `outpost-recovery-list-1` format (up to 4 MiB and 4,096 entries). It does not verify signatures. The list contains plaintext names. The panel keeps the list in this tab and sends only the selected version IDs from it. Neither the names nor the list digest enter the command journal.
4. Search by name or version. Select up to 256 distinct versions. A directory selects only its own entry. Clear the search and use **Show selected only** to review the selection across pages.

To enter IDs manually, choose **Clear local list and its selection** if a list is open. Enter trusted version IDs for this generation, one per line. If verification fails or the list exceeds the limits, use independently checked IDs or obtain a new trusted list.

For the whole generation, clear the list and any manual IDs, then check **Restore the whole generation to this preset**. Choose **Review operation**. Check the scope, generation, preset and selected IDs or whole-generation label before you choose **Submit reviewed operation**. The list describes metadata only. It cannot confirm key or file availability, or a successful restore.

A change of policy, generation, preset or scope cancels the previous review. If the reply is lost, expand **Check the original restore request before retrying** in the operation history. Check the original node, generation, preset, configuration revision and scope, including the version IDs for a partial restore. Use the retry button there only for this exact request. It reuses the saved operation ID and requires no local list.

## Find out what happened to a command

Choose **Refresh receipt** on the saved operation, or enter its identifier and choose **Read receipt**. Both actions read the original operation without issuing it again. The row and receipt area show the last observed stage when available.

- **Publication pending** means the service has admitted the command and has yet to publish the envelope. Check its current state before deciding whether to abandon it.
- **Published** means the service made the command available. The receiver may still be offline or may already have applied the command. Keep the operation ID and refresh the receipt after reconnection. Do not send a replacement solely because the reply is missing.
- **Acknowledgement received** means the service accepted the signed response. Check whether the receipt says `COMPLETE` or `FAILED`.
- If the owner abandoned the unpublished command, the receipt says `ABANDONED`.

Stage details are temporary. Read the receipt again after closing the page or changing scope. A legacy service or gateway may return only `ADMITTED`. This leaves publication and execution uncertain. To confirm a backup, check generation coverage and recovery separately.

## Pause while reports are slow

At 16 saved operations a new pause can still be recorded before sending.
Other new commands, including `resume`, must wait. When all 17 slots are
occupied, check the original requests and retry the same ID if needed.
Only remove a local record with a terminal receipt. A saved request does not
prove that the worker stopped. Check the acknowledgement and the latest
worker report. The reserve does not provide extra local storage, extend an
authorization or guarantee delivery while offline.

Before opening a build that only understands 16 records, refresh all tabs
on the current build and reduce the count to 16 by removing a completed
local record. If all records are unresolved, keep using the current build.
The older client refuses to open a 17-record journal.

Keep the selected node and domain in view. Choose Pause and confirm the scope. The private management socket can refresh your identity and send the command while three ordinary API requests are still waiting for replies. The browser checks the current session first. The service still checks your role, scope and the signed policy. `ADMITTED` records acceptance by the controller. Check the original operation for the worker's acknowledgment before assuming that transfer has stopped.

The proxy accepts up to ten concurrent clients. It has independent limits of one command POST and one session GET. At most one ordinary request can read more than 1 MiB at a time. The command limit is 2 MiB. A busy request class returns `429 BUSY`. A connection beyond the client limit closes before parsing. A full command slot, a blocked transport or an offline worker can still delay a pause. If the reply is lost, look up the original operation before trying again. Setup and recovery listeners remain serial.

## Check the scope before pausing or resuming

Choose pause, resume or retry. When the current report lists eligible jobs, press Tab to reach the queue selector. Use the arrow keys to select a job. Compare its identifier with the row in the queue. Press Tab to review or edit the full **Job identifier**. Changing the selection discards a previous review. A selection does not submit a command. You can also enter the identifier directly.

Leave **Job identifier** empty to pause or resume the selected domain on the selected node. Enter a job identifier to affect only that job. In the review, compare the node, domain and any job identifier with the intended target. The Submit button has an accessible description of this scope. To make a correction, press Tab and Enter to return to the operation selector.

Resuming a domain leaves individual job pauses in effect. Resuming a job while its domain is paused leaves the job waiting until the domain resumes. Both actions still depend on current policy. In the offline exercise, try each scope as the owner. Final submission is disabled.

## Check copies without the selected node

Choose a trusted holder and a domain in **Copies** as an owner or operator. Under **Copies after excluding this node**, check the excluded identifier and the minimum from its signed policy. If the policy sets no minimum, the inventory is stale or no other trusted holder is available, refresh or review the policy first.

Select up to seven other holders and 64 complete local generations. Each list starts fully selected when it fits. For a longer list, choose the entries to include. Use Space to toggle an item and Enter on **Check remaining copies**. A smaller selection can undercount the available copies. A missing observation does not prove that the copy is gone.

Check the evaluation time and registry revision. Each generation shows the number of qualifying holders. Open **Show holder reports** to compare the report digest, sequence, policy revision, observation time and original ciphertext check. If reports disagree about the catalog, investigate before relying on any count. A change to the selection clears the results. After a scope change or failed refresh, repeat the check with current evidence.

A positive result records an observation only. The check neither reserves a copy nor checks whether holders share a physical failure domain. External targets do not count. To protect a surviving copy during removal, review the separate signed retention steps.

## Review a retention plan and its signed steps

Count one hold command per generation and required surviving copy. For two generations with a minimum of two other copies, supply at least four distinct command IDs. The signed placement must name at least two other trusted holders. An offline holder can be included, but the plan waits for confirmation. If the count is too small, correct the plan before saving it. Registration alone never authorizes deletion.

Choose the tenant, node and domain with an owner certificate. Under **Retention plans**, use **Load plans**. The list includes plans for the full selected domain. Check the retiring node before selecting a plan. The status shows the generations, the requested window, missing evidence and any closure or release proofs. The plan and step receipts must describe the same registry revision. A newer consistent pair can replace the listing's older observation. If the registry changes between reads, reload.

1. Prepare the [signed request](management-api.md) outside the browser. Use the original compact UTF-8 `outpost-retention-step-request-1` JSON in field order, up to 96 KiB, with at most one final LF. Do not select a signing key. Keep the approved file until the receipt is checked.
2. Select **Signed request**, then **Review step**. Compare the actor, command ID, node, configuration revision, generations, expiry and digest. A `HOLD` protects a survivor. The signed retirement permit is separate. A `CLOSE` can wait for an outcome or expiry. For `RELEASE` also compare the exact outstanding hold and closure digests. One node can have several holds.
3. Confirm only the reviewed action. **Store reviewed step** authorizes subsequent automatic execution under the worker's checks. You can cancel review until dispatch. After dispatch, wait for the receipt. Registration and storage alone do not prove execution.
4. If the reply is lost, the page reads the index once without repeating the submission. A matching actor, command, plan, target and digest establishes storage. If the result remains uncertain, reload the plan and compare the original file and receipt. Do not issue a replacement command on that basis alone. The local review does not verify signatures. The registry performs that check.

### Prepare a retention step offline

Select the intended node and plan. Under **Prepare a step offline**, choose an action and a command expiry in whole UTC minutes. The download rechecks the owner, active configuration, plan and receipts. Save **Download selection** as `selection.json` in a private directory. This is a local input for the builder. Downloading it does not sign, submit or schedule an operation.

Use an independent, trusted copy of the domain trust record and the owner's public key. Supply a separate, already signed protection grant for `HOLD`, `CLOSE` or `RELEASE`. For `RETIRE` use the signed retirement permit. Keep signed bytes unchanged. For `RELEASE` also pass `--hold /private/original-hold.json` with the signed original hold, even if it has expired. Check the exact hold and closure digests. Never supply a private key to the builder or browser.

```sh
outpost retention-step-build \
  --input /private/selection.json \
  --trust /private/trust.json \
  --owner-public /private/public.json \
  --signed /private/approved.json \
  --output /private/new-step.json
```

Use absolute paths, a protected output directory (mode `0700`) and private regular input files (for example `0600`). The compact `outpost-retention-step-input-1` selection is limited to 256 KiB. The builder checks signatures, identity, scope and deadlines offline. It creates a new file with mode `0600` and refuses to replace an existing one. Compare the printed `digest` with **File SHA-256** in the review. The separate **Request digest** binds the operator to the command and is used to match the receipt.

A stored step can expire without execution. If another `CLOSE` is needed, first check whether the previous request took effect. Preserve the original file on any uncertain outcome. Reload the plan to make a new selection only after resolving that uncertainty.

## Review a maintenance permit

As an owner, choose the node and domain, select maintenance and load the signed permit (up to 64 KiB). Compare the operation ID, repository, writer epoch, replica revision, generation IDs and any time window with the intended cleanup. The configuration revision identifies the policy. The replica revision identifies the state used to select generations. Shared objects make the freed space unknown until cleanup. If the permit requires other copies, review the minimum and the number of witnesses. The service and the worker validate the original signed file.

The command uses the permit's operation ID. A new request needs a window that overlaps its lifetime. If the reply is lost, retry the same saved request or read its receipt. A receipt must match the request digest, including the actor, node, grant, expiry and signed file. If another profile used that ID for a different request, inspect the service record and keep the local entry for reconciliation. Clearing browser data does not free the ID. An older entry with a browser-generated ID can still be inspected or explicitly refused before publication. To authorize another cleanup, obtain a new signed permit.

## Isolated checks

The browser check reads a copy of the exact JSON response consumed by the page. It verifies the requested scope, HTTP method and status, including missing receipts. It never issues a second lookup to reconstruct the first result. The generation table must discard results with a different policy digest, duplicate destinations or inconsistent counts.

During a delayed authority check the browser test pauses one session GET. It changes scope or refreshes the report before letting the original request continue. The test reads a clone of the same response inside the page, checks its status and identity, and waits for that exact request to finish. A second request, an unreadable reply or a cancellation fails the check. The test separately verifies that an obsolete review cannot write the journal or submit a command.

The schedule test keeps the first assignment response pending while the owner switches domains. It reads a copy of the exact HTTP 404 document for the second domain and checks the full delayed reply against the original request. The new domain must keep its own state. The browser test uses the same fetch as the page and issues no additional read to obtain the body.

The missing-report scenario selects another domain and observes one authenticated GET. The browser checks a clone of the response the page received, including its type, HTTP 404 and the exact error document. The application reads the original response. Neither a second request nor a synthetic reply can stand in for it. The view must clear the previous generations, show the currently assigned target as unknown and disable commands.

At a viewport of 320 × 800 CSS pixels the browser checks both pages of the jobs table in English and Russian. On each page it compares Chromium’s accessibility tree with the visible table and the expected localized headings. It uses arrow keys to bring each cell and its column heading into view together and Tab to leave the region. The [visual evidence](component-acceptance.md) records `tableAccess` counts per language, including 61 rows, 14 headings across two pages, 427 named and visible cells and two keyboard exits. It excludes cell contents and raw accessibility data. Listening to a screen reader and reviewing the other tables remain separate manual checks.

When the keyboard moves focus from a page button into a clipped table, the page scrolls to show the table region. If the region is taller than the viewport, it starts at the top. Background updates do not move focus. The keyboard check revisits a column group with single arrow presses if a fast scroll skipped a row. It still requires every line and the matching heading to be visible together.

During keyboard scope changes the browser waits for each selected node or domain to finish loading before moving on. A single-domain node can start a policy and report read on selection.

The [browser suite](../../scripts/browser/check.mjs) runs a real loopback mTLS management fixture with disposable identities. The 45 browser scenarios cover original report age, unknown space, bounded tables, keyboard focus, English/Russian accessibility scans, 320-pixel reflow and 200% text size, scope changes, offline/forbidden/empty states, role isolation and storage failure before mutation. It drops responses after actual command/configuration admission, reloads the page and verifies identical request bytes and operation identifiers. A competing signed policy publication rejects a stale browser preview.

At 200% text size, keyboard navigation must expose the full outline of the actions for rows 50 and 51 in the generation and worker result tables. The browser checks that the viewport, scroll area and sticky header do not clip it. At three points along each straight edge, it compares painted pixels on the outline with pixels immediately inside and outside. All eight English and Russian cases require at least 3:1. The log reports the lowest sampled ratio per case. Whole-screen zoom, other controls and assistive technology still require separate review.

With the text size still doubled, the test narrows the viewport to 320 × 800 CSS pixels. It uses Tab to reach row 51, opens the worker result with Enter and checks the full text against the synthetic command. It then uses the arrow keys to bring each rendered line into view below the sticky header. It checks for covering elements at three points on each line. Space closes the result and Tab moves to the previous-page button. Repeat this with a screen reader and record what it announces.

In tables with more than 50 rows, activate Next page or Previous page to move focus to the new table region. Its accessible name includes the current page and page count. In the audit view, only the most recent request for the current scope can change the rows or report an error. When a page replaces the focused results region, a focused disclosure inside it, or a Next page button that disappears, focus moves to the new region. An empty page returns focus to Load audit in those cases. A control outside the results keeps focus while it remains available. Each disclosure includes the entry number in its accessible name, for example “Details for audit entry 17”.

Playwright and axe versions and integrity hashes are pinned in the [test lockfile](../../scripts/browser/package-lock.json); the [CI job](../../.github/workflows/browser.yml) pins its browser image by digest. These are test-only dependencies. The product embeds static files in its Go binary. Earlier automated scans reported no violations in either language. Contrast in partially visible table cells still needs manual review. Screenshots and scripted focus/text-resize checks do not claim full WCAG conformance or screen-reader acceptance. The recovery journey checks exact admission and receipt display; actual recovered bytes are covered by the separate trusted recovery checks.

Never-admitted request refusal is a bounded implementation candidate below; registry lifecycle, full manual accessibility and installed-service admission remain open. A report with no target evidence does not certify a cloud copy.

A local storage failure after remote admission reports that a receipt was received; the original request remains retained. Manual receipt lookup preserves its original replay metadata across reload. Local removal affects only a completed tracking record, never the remote operation.

In the two-tab pause test, the browser copies the second tab's reply before the application consumes it. After reopening the journal, the test compares the saved receipt with the original 202 response and a fresh receipt lookup. It checks every audit page for a single matching action. Observing a response issues no extra request.

Browser lifecycle checks additionally cover simultaneous tabs, actual persistent-profile Chromium restart after lost admission replies, migration, authorization loss, missing Web Locks, corrupt storage and terminal-receipt protection. The [Web Locks API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) provides origin-scoped mutual exclusion; [localStorage](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage) and its [storage event](https://developer.mozilla.org/en-US/docs/Web/API/Window/storage_event) provide persistence and cross-tab refresh. No mutation is automatically retried on a storage event.

An owner can review abandonment from a retained operation row. The service checks the original request digest and proves no published effect again at confirmation. A published or unknown effect disables confirmation. Resolution has a separate identifier persisted inside the original record, so a full 16-record journal still permits it. Lost resolution replies reuse that identifier and exact bytes; `ABANDONED` means confirmed refusal before publication, not cancellation of already running work. Only then may the local tracking record be removed.

Buttons in the operation journal include the row number in their accessible names. When another tab inserts a row or a receipt changes, focus follows the same action on the same operation. If that action disappears, focus moves to the table region. If no rows remain, it moves to the Activity heading. A refresh leaves controls outside the journal alone.

When the abandonment review opens, focus moves to its heading only if the initiating action still has focus. Press Tab to choose an available action. Closing the review or receiving a successful confirmation returns focus to the Activity heading if focus is still in the review or on the page body. Focus on another control is preserved when the reply arrives.

Version5 [external-copy observations](external-copy-reporting.md) now carry original-age S3-compatible/WebDAV readback receipts. Unknown/missing proof and legacy-report support remain explicit; these observations do not assert current cloud health.

## Never-admitted request refusal

An owner first requests a resolution preview. Only confirmed absence permits another configuration preview or a separate refusal preview for an unseen request. Ambiguous HTTP 404 replies, HTTP 503 and transport errors preserve the unconfirmed record. The original command bytes remain in the journal. For a configuration, select the same signed file again. Its SHA-256 and the retained expected revision must match. Changing the file invalidates its preview.

Explicit confirmation first saves the same resolution identifier inside the existing browser journal record, even when every slot is occupied. If the refusal reply is lost, reload reads the durable server fence and retries the ordinary resolution route with the identical resolution fields; it does not submit a new command. The service repeats current authority and ID checks under lock. Only a confirmed terminal receipt permits local removal. These bounded browser checks do not establish whole-environment recovery freshness or installed-service acceptance.

## Interactive keyboard review

When **Refresh** has keyboard focus, a status change keeps the message and the focus outline in view together when they fit. In a short window the button takes priority. If you have scrolled away from the button, a late reply leaves your reading position alone.

The [scoped keyboard receipt](../manual-keyboard-evidence.json) supplements the automated browser checks with observed keyboard use of the recorded frontend: skip-to-content, node/domain selection, language switching, exact restore review and return to editing in English and Russian. The final English and 320px Russian confirmation frames showed a visible focus ring; the narrow button text wrapped without page-level horizontal overflow. No operation was submitted in this sample.

This uses synthetic data through a fixed loopback test-client adapter with verified upstream mTLS; it does not certify product authentication or worker execution. The first controller reached its unchanged time budget and retained exit1; cleanup still closed the owned processes/listeners. A separate short control verified normal owner-requested stop, process join and tunnel closure without changing the helper or deadline. Native screenshots stay in the review chat; the receipt records measured DOM observations and five frontend hashes. Screen-reader use, signed-policy upload and wider device coverage remain separate.

A keyboard page turn within a table moves focus directly to the new region. A table that fits is centered. A taller table starts with its header in view. The region reserves space for the outline and contains vertical scrolling while keyboard focus is visible. Use Tab or Shift+Tab to leave it. Programmatic page changes made while another control has focus leave that control selected.

Before creating the browser evidence archive, the packager checks all five
screenshots. Each PNG must have valid chunk checksums, a complete compressed
stream, the expected number of rows with valid filters and a final end marker.
The archive contains the same bytes that passed validation. A valid image
still requires visual review.

## AT-31 manual checklist

### Offline keyboard exercise

In the Owner exercise, check the first upload on the first jobs page. It starts at 8 of 32 bytes in report 2. Choose **Offline** and refresh. The same upload and count should remain visible with a warning and disabled commands. Choose **Available** and refresh. Report 3 should show 16 of 32 for the same job and generation. Reload to reset the exercise. In each language, choose a generation with Pause selected, tab from the Operations heading to Operation, review a restore, return to editing and open audit entry 17.

With Node.js and Git installed, run `node scripts/browser/review-sample.mjs /absolute/path/to/new-folder` from the checkout. Use a new directory outside the repository. Open `outpost-review.html` as a local file in a clean Chromium profile. The page uses the checkout's interface with a synthetic API. It needs no server, accounts or network. Its content policy blocks connections and form submission. The last three confirmation actions are disabled by the exercise.

At the bottom of the page, use **Offline review** to switch roles, copy the recovery preset and version, choose the next report response or request an empty second audit page. Changing role reloads the exercise. After changing a report response, return to **Refresh**. For **Preview changes**, select only the accompanying `review-policy.json` and use **Count previews** after changing the language twice. The signed test policy is valid for one day. Regenerate all three files together if needed.

The table contains synthetic volume estimates for pagination. They do not describe the contents of the example policy. Its signing key is discarded. `manifest.json` records the public key, source hashes and hashes of the two exercise files. Record those hashes with the manual results. Automated checks of this exercise cover preparation and navigation only. Use the separate mTLS tests for authorization, publication and replay.

For an unresolved contrast check, choose **Contrast tables** at the bottom of the file. Set the language and viewport to match the report (English 1280 × 900 or Russian 375 × 900). Use page one of the queue. Number tables, rows and columns from one. The header counts as row one. Tables 1 through 4 are generations, external copies, jobs and sources. A final index of zero identifies the cell itself. Choose **Owner** to return to the exercise.

CI checks the table order, translated headers, row counts and reported cell positions against the authenticated view. The values are synthetic. Font metrics, clipping, focus and actual speech still need inspection. This view refuses configuration previews and changes.

### Manual observations

Use an isolated fixture with synthetic reports and a signed test configuration. Prepare 51 rows each in Generations, Worker results and Declared external upload volume. The browser suite injects these rows for its own scenarios. Repeat each step in both languages, first by keyboard alone and then with a screen reader. Keep a separate [acceptance record](component-acceptance.md#at-31-manual-acceptance-record). Stop before submitting or applying any change.

1. On a freshly loaded view, press Tab once. Check that the entire focus outline of **Skip to content** is visible. Repeat at 320 × 800 CSS pixels with 200% text and check that the brand and language selector fit the header. Press Enter. Focus must reach the main content. Distinguish the **Scope** region from **Sections** navigation by ear. Choose **Tenant**, **Node** and **Domain**. Check visible focus in both directions with Tab and Shift+Tab. When the focused **More nodes** button disappears, focus must return to the enabled **Node** selector.
2. With command access, open **Copies**. In **Generations** and **Worker results**, tab to **Next page**. Shift+Tab from it must reveal the rightmost action in row 50. Activate **Next page** and listen for **Page 2 / 2** and the column names on the new region. Tab to **Use this generation, row 51** or **Worker result, row 51**. Open the result with Enter and close it with Space. Check the spoken expanded and collapsed states. **Previous page** returns focus to the table region on page 1.
3. As owner or recovery user choose **Restore**. Select a generation and check focus and value in **Exact generation**. Repeat as owner or operator with **Pause** selected and that field disabled. Focus must reach **Operations**, then Tab to **Operation**. Return to **Restore** with the appropriate role and supply a **Local recovery preset** and one test version. Choose **Review operation**. Verify the summary and focus on **Submit reviewed operation**, then Tab to **Return to editing** and press Enter. Focus must return to **Operation**.
4. As owner choose **Preview changes** under **Policy**. On page 2 of the upload volume table, use **Language** to switch languages and back. Check the selector retains focus, the preview retains page and data, and the heading, table name, controls and **Unknown** change language. Confirm a single preview request. A viewer must have no enabled mutation controls.
5. Use **Refresh** with delayed, empty, stale, offline, forbidden and invalid responses. Listen for status changes without moving focus. Read the report state and time separately. Offline data must be marked last known, commands unavailable and forbidden data cleared. Check the next step is understandable without color.
6. In **Activity** choose **Load audit**. Check the spoken entry number on **Details for audit entry 17** using a test entry with that number. From **Next page**, request a delayed reply and tab into the old results. When the reply arrives, focus must move to the new region, or back to **Load audit** if empty. Repeat with focus outside the results on a control that stays available. It must keep focus.
7. Scroll tables horizontally and vertically. Check cells cut off at each edge and under the sticky header. Reveal each cell fully and read it with its column heading. Check that the page itself stays within the viewport, focused actions remain visible and keyboard focus can leave the table. Measure rendered foreground and background colors in normal and focused states, including muted values, notices and controls. Record both colors and the unrounded contrast ratio. Check at least 4.5:1 for ordinary text, 3:1 for large text (at least 18 pt or 14 pt bold) and 3:1 against adjacent colors for essential enabled control boundaries and custom focus indicators. Record any clipping separately from contrast.
