# Durable source scheduling

[Русский](../ru/source-scheduling.md)

Implemented for bounded private source profiles; full product and scale acceptance remain open. Scheduling is private source configuration; a shared worker/control job cannot select source paths, keys, providers or commands. The schedule uses the enrolled source profile, writer authority, data volume and budgets. It does not extend an expired grant or lower a copy/consistency requirement.

`source-schedule-set --bootstrap FILE --input SCHEDULE` explicitly installs or updates a versioned interval schedule. `source-schedule-status --bootstrap FILE` reads its durable state. `source-loop --bootstrap FILE` runs it in the foreground until cancellation; an installer may later supervise that executable. None of these commands installs a host timer or changes another service.

The input has format `outpost-source-schedule-1`, a strictly increasing revision, enabled flag, interval, retry delay, attempt deadline and initial due time. Values have explicit bounds. Equal revision with identical input is an idempotent retry; changed content at the same revision or a lower revision is rejected. Schedule state is bound to the source bootstrap and authenticated with the source writer key. Unknown or corrupt state is preserved and blocks execution. Status contains opaque IDs, phase, due/retry times, accepted sequence and stable error codes, without source names or secrets.

To offer each scheduled capture to an additional [relay recipient](peer-transfer.md#staged-objects-across-two-authorized-hops), set `relayAuthorityFile` to the absolute private path of its owner-signed authority and `relayAuthoritySHA256` to that file's SHA-256. The source verifies both when applying the schedule and at each due attempt. Replacing the file requires a new schedule revision with its new digest. A mismatch stops the attempt before it prepares a new capture or submits an offer. The source uses the same signed capture on retry. To downgrade, first apply a newer schedule revision with both fields omitted.

Only one scheduler may execute against a runtime at once. Schedule updates and status do not wait for a whole file capture. Each attempt freezes the schedule revision; disabling or replacing it cancels and joins that attempt. Source capture has its own lease, shared with manual `source-next`/`source-run`, so concurrent clients cannot admit competing generations. Volume loss and SIGINT/SIGTERM preserve existing cancellation and progress rules.

A pending source intent is resumed before another generation is prepared. Completion advances the durable source head before the schedule records its next due time. If the process dies between those writes, reopening recognizes the accepted sequence and schedules from the recorded completion; it does not capture the same due event again. Missed intervals coalesce into one current capture instead of an unbounded catch-up queue. A manually completed generation likewise advances the next due calculation. Failed attempts preserve the same pending source operation, record a bounded retry time and never report a successful backup.

Pausing leaves pending work, provider views, source pins and completed data intact. Resuming continues the same operation. Expired authority, missing copies, capacity limits and unsupported consistency remain visible failures/waits; scheduling does not repair or bypass them. A new grant or provider requires its separate validated transition. A capture attempt deadline must cover the configured source workload; resumable encrypted output does not mean the source can skip all earlier disk reads.

Short native/race checks cover actual capture and independent recovery of successive generations, lost completion acknowledgement, schedule restart without duplicate capture, revision conflicts, cancellation while network IO is pending, private-state corruption, quotas and clock rollback. Small fixtures do not prove long-outage or large-file capacity.

An independent OS process opens the restricted schedule-control interface without taking the capture lease or reconciling active capacity reservations. Its status/pause check completes within a 500 ms test deadline while another process is waiting on HTTPS. Normal execution still performs reconciliation. A real SIGKILL after the source head is durable is recovered without a duplicate generation. These are isolated fixtures, not deployed service or long-outage evidence.

For one locally owned direct schedule, use the [paired renewal procedure](receiver-renewal.md) in the source panel. A fresh online comparison of the exact signed replacement is mandatory. A successful renewal leaves the schedule paused. An assignment from the owner service cannot use this local route.

[Explicit source-authority renewal](source-agent.md#renewing-source-authority) preserves schedule state and its accepted head. Pause and stop the loop, complete pending work, renew, then reopen the process and resume the schedule. Expired pending work cannot be bypassed with a renewal.

## Scheduling in the source console

For [a prepared application or snapshot](prepared-exports.md#schedule-a-check-for-a-new-export), review the producer and its limits first. Only the local schedule is available. If no new export is ready, check the last verified version and the next retry separately.

For a single direct receiver, start the [local source console](worker-install.md#local-source-console) with both `--control-endpoint HTTPS_ORIGIN` and `--schedule-console`. Keep the same options on restart. The wizard and each preflight use the exclusive `offlineUntilUnix` deadline of the matching domain. Omission or zero inherits the node expiry. Invalid or ambiguous windows stop admission. The [management contract](management-api.md#source-schedule-assignment) defines a separate, optional assignment channel. The operator supplies the policy at `/policy.json` and the private grant, CA and source identity under `/private`. The console must remain running. It needs Linux with `renameat2(RENAME_NOREPLACE)` support in libc and on the checkpoint filesystem. Keep one process per job. Do not start a parallel `source-loop` or configure a separate schedule for that source.

1. Choose the approved profile. Once it is ready or has a completed backup, open **Backup schedule**. Choose an interval from 15 to 525600 minutes and confirm creation. The schedule starts paused. This hands the manual start action over to the scheduler, including while paused.
2. Review the interval and enable the schedule separately. The first run waits one interval unless you explicitly request an immediate start. If a job is pending, enabling resumes the same operation immediately. A pause preserves the pending work. Wait for the pause to finish before enabling again.
3. Refresh the page to see the last completion, next attempt, retry time and history. Each attempt defaults to a ten-minute budget and retries use a one-minute delay. A policy disagreement blocks new work across restarts until a matching response arrives. During an outage, previously permitted work can use the unchanged local policy within its validity period.

The console saves a random `passID` before invoking `source-schedule-pass --bootstrap FILE --input PASS`. The request (`outpost-source-schedule-pass-1`) binds the profile, exact schedule, sequence, generation and any pending operation. The agent records the ID with its signed attempt count. After interruption, the console compares that ID, the source head, the signed schedule and the verified checkpoint. If the schedule is one generation behind, `reconcileOnly` acknowledges that generation without starting another capture. Unrelated or ambiguous progress blocks the job. Keep the console directory and the agent state together. Use a compatible reader after the first pass, as older readers may reject the additional signed field.

`TestSourceConsoleScheduleProcessRestoresBothGenerations` runs the form handler and a selected native CLI against an isolated receiver. It interrupts the console before history updates, reopens it and restores both versions after removing the synthetic source. Policy refresh is a fixture in this test. The next scenario covers central dispatch. Production connectivity and long outages require separate checks.

### Time available for a large source

The console defaults to 10 minutes per attempt. A locally prepared profile with a source limit **above 64 MiB** can offer 10 to 1440 whole minutes. For a manual start or resume, confirm this limit each time. For a schedule, select it once when creating the paused schedule or allowing central management. Subsequent orders, policy review, retries, pauses and restarts keep that local limit. The service cannot increase it. The interval between starts and the budget for a single attempt are separate settings.

The web console includes `deadlineUnix` in the private input of each enabled `source-schedule-pass`. It uses the earliest of the pinned receiver policy, the domain's offline deadline, the ingress grant and any active assignment. This absolute time can only shorten the pass. It covers waiting for both leases, reading the source and sending data, even at the default ten minutes. The CLI may use up to one more minute of process supervision for local result handling. This margin grants no additional transfer time. An expired request cannot start a capture. A paused reconciliation needs no new transfer window.

If the deadline interrupts an upload, read the durable head and operation before retrying. An already accepted receiver write may need reconciliation. Resume the same authorized operation with a fresh window. Update the CLI together with the console, since older strict readers reject the new field. Omission retains legacy direct CLI behavior.

The earliest authority deadline still applies. Increasing the limit does not renew the ingress grant, pending intent, policy or assignment. An expired deadline can still interrupt the operation. Check free space and the receiver limits separately. The setup wizard keeps its existing size cap. Test the browser and CLI from the same revision. An older console can refuse the longer schedule. Keep the matching version and its private state together when recovering.

The native check uses a 100 GiB profile and a small source. It reads the 120-minute setting back after three launches and independently restores two generations. It does not measure large-file throughput.

## Progress during a scheduled backup

Open the schedule in the local source console. While the current attempt runs, the panel can show its phase, file counts and bytes read. Bytes read measure source work. They do not measure traffic to the receiver or the amount safely stored. A second attempt can start with smaller counters. Samples can be missing or delayed.

After capture, wait for the console to verify the signed state. A full bar or a final sample cannot advance the generation. Local reconciliation can go directly to verification without reading files. A restart clears the live counters. It keeps the durable schedule and the last confirmed generation.

The console checks whether the selected CLI advertises `scheduleProgress`. Older versions without it still run without counters. An unknown format stops the launch before capture. The collector does not send samples to the management service.

## An installed source grant has expired

Restarting the console can open a [read-only view](worker-install.md#expired-source-grant) for an already selected direct source. No schedule starts and no request goes to a receiver or the management service. A signed local checkpoint can be one generation ahead of the saved console history after an interrupted confirmation. The diagnostic only displays that generation for an admitted attempt. It leaves the history unchanged. Resolve the cause before trying to resume.

## Transfer a paused local schedule

Use this for an existing local schedule owned by this console, including one with completed backups. The source must use the same profile, private state, installed policy and pinned service as in [central scheduling](#scheduling-from-the-management-service). Use the same CLI and console revision. A renewed local-only policy, a prepared export or a schedule owned by another process is outside this procedure.

1. Pause the local schedule and wait for any active or pending pass to settle. Refresh the source. Check the last generation, the attempt limit and the service ID. The current interval becomes the minimum the service may request. Until confirmation, the local enable action remains available.
2. Select **Transfer control to the management service** on the source and confirm. The source compares the scheduler and verified checkpoint with the console, checks the current policy and asks the service for its order. It must receive an authenticated empty assignment or a valid signed revision within the permitted interval. Unreachable management, changed local state or invalid authority prevent the transfer. No order is installed by this action.
3. Refresh the source after a lost response. A committed transfer shows the local hold even after a restart. The signed local configuration, attempt limit, checkpoint and history remain in place. Preserve the private state together with the agent journal. Do not delete the state to regain local control.
4. Release the local hold separately. The source checks the latest order again. Any revision already reviewed at transfer or release stays ineligible to start work. Then approve a **higher** revision at the service. Check the installation receipt and the later observation before relying on the schedule. The local hold remains available after transfer.

## Scheduling from the management service

This optional mode covers one direct grant from a trusted source to a trusted receiver. Both nodes must be enrolled in the same scope. The service must explicitly authorize the source to read the receiver policy through `relays`. Use the same signed policy and ingress grant on the source. Keep its credentials and writable state private. A scheduler and a manual job cannot share this profile.

1. In the management UI, choose the receiver and its domain. As owner, verify the source, profile, configuration digest, service ID and expiration. Verify the service public key fingerprint independently before pinning it on the source.
2. Run the existing source console with `--control-endpoint HTTPS_ORIGIN --schedule-console --schedule-authority SERVICE_SPKI_SHA256`. The last argument is the lowercase 64-digit fingerprint of the service public key. Keep these options on restart. The operator must install `source_dispatch.py` with the other console modules from the same revision as the CLI.
3. Before creating a local schedule, review the service ID on the source, set the shortest permitted interval (15 to 525600 whole minutes) and select **Allow schedule management**. Consent creates a paused schedule. To keep an existing local schedule, use the transfer procedure above. A previously issued valid order may apply at the next poll.
4. In the management UI, set the desired interval and enabled state and confirm. Use at least the local minimum even when requesting a pause. The service cannot change source paths, recipients or keys. Reload after an uncertain response and compare the operation ID. The source checks the service approximately every 30 seconds. By default the first new capture waits one interval.
5. Check `PENDING`, `APPLIED` or `REFUSED` in the management UI and review actual progress on the source. The signed installation receipt only proves which revision was installed and when. A later local hold, a disconnected source or an unsuccessful backup can coexist with that receipt. Verify generation coverage and recovery separately.

When the requested interval is below the local minimum, the console blocks starts before asking `source-schedule-refuse --bootstrap FILE --input REQUEST` to verify the order and sign the refusal. The source saves the verified revision and digest before sending the refusal. It can repeat the same refusal after a lost response. An older or different order at that revision cannot restart the cached schedule after a registry rollback. A local hold remains in effect. If either side lacks support, keep the source blocked and inspect its console. The service may still show `PENDING`.

**First run on application.** When delegating a new schedule or releasing a local hold, explicitly allow immediate starts on the source. This option starts unchecked. Earlier consent and transferring an existing schedule do not grant it. Releasing a hold checks the current revision. A newer owner instruction is needed to start.

In the management panel, enable the schedule, choose **As soon as the source applies the schedule**, check the interval and confirm. This choice is available before the first assignment, after an acknowledged pause or after a refusal. If an order is pending or already enabled, get the pause acknowledged first. Check local consent on the source. Without it an immediate order can remain `PENDING`. Send a new revision with the ordinary delay, or grant permission when releasing a hold and then issue a new revision. Changing the interval or mode clears confirmation.

**Start after an interval.** Check the first possible **new** backup before confirming an interval. The panel estimates it from this device's clock and the chosen interval. A warning appears if that time falls at or after the current authorization deadline, including while the form remains open. Allow for delivery time and clock differences. If a new run is required, review the deadline or choose a permitted shorter interval before sending.

After `APPLIED` the panel shows when the assignment first permits a capture. Immediate orders use `appliedUnix` at the source. Ordinary orders add the requested interval. The panel shows the request time for immediate orders. The source still observes the local minimum since the last completion and any unexpired retry deadline, even after a pause or restart. Check the source observation for its actual next due time. Repeating an acknowledgement after a disconnect does not reset application time. After a successful backup the ordinary interval runs from completion. Pending work keeps its original operation. Confirm the outcome with a report and generation coverage on the receiver.

On `REFUSED`, review the minimum on the source, then confirm a new revision with an acceptable interval. This applies even to a request to pause. A refusal neither installs a schedule nor confirms the source has stopped. Preserve the registry and private source state together, back them up and upgrade readers before accepting refusals. Older readers may reject the additional fields. Do not remove the recorded refusal to downgrade.

The source calls `source-schedule-assignment` with the signed order and the exact installed configuration, stores the returned receipt before sending it, and repeats the same bytes after a lost response. Every step uses the existing profile. The local service can continue a reviewed schedule offline only until the earliest policy, enrollment, domain or assignment deadline. A mismatch or rejection blocks further starts across outages. A remote pause can be delayed by loss of connectivity.

Use **Place local hold** on the source for an immediate local stop request. Wait for any active operation to settle. The hold survives remote changes and restarts. To release it, restore connectivity and select **Release local hold**. The console verifies the current assignment through `source-schedule-review` without installing or acknowledging it. Issue a higher revision in the management UI after release. No waiting order starts a backup merely because the hold was lifted.

If the center did not receive the installation receipt before a local hold, leave the source paused. The console records the stop before contacting the scheduler and retains the signed receipt with the original local revision. The local pause may add one revision. When the pinned policy matches again and the authorization is still valid, the console can repeat the receipt without fetching or enabling a different order. A conflicting response leaves the hold in place. At expiry the console stops retrying. Review the current order before releasing the hold.

`APPLIED` confirms the installation. Use the separate signed source observation to see the later pause and the last completed backup. For example, installation at local revision 2 and a hold at revision 3 can both be current. An older reader that cannot interpret `heldRevision` must stay stopped. Preserve the private state and use a compatible reader.

The registry, signed agent journal and private console state must be preserved together. Earlier readers may reject the additional fields after first use. Before updating, retain compatible binaries and a consistent private snapshot. Do not remove the service pin, reset revision counters or replace a managed profile in place. A changed policy or service identity requires a separate local review. A new document alone cannot migrate an existing delegation.

The console hides the schedule panel when the service confirms that the selected scope is unsupported. It reads the complete HTTP 404 response and checks the management error format and `UNAVAILABLE` code. If a proxy returns HTML, a partial response or an unknown document, the panel shows a read error. The owner can refresh without sending an order.

#### Exercise assigned backups through a control outage

Run `TestSourceAssignedOfflineConsoleProcessRestoresBothGenerations` separately in a private Linux test directory and an isolated network with loopback. Select a CLI and scripts from the same commit using `OUTPOST_FLOW_CURRENT_CLI`, `OUTPOST_FLOW_CURRENT_SHA256`, `OUTPOST_FLOW_REVISION`, `OUTPOST_SCHEDULE_SCRIPTS` and `OUTPOST_TEST_ROOT`. Set `OUTPOST_ASSIGNED_OFFLINE_LONG=1` only for this check and allow 45 minutes. Keep the fixture port available for reopening the local management listener. A skipped case provides no evidence.

The owner sends one enabled assignment over mutual TLS. The source accepts local delegation through its web form and issues one installation receipt. Four console processes cover installation, the first scheduled capture, restart during the outage and reconnection. The receiver stays reachable. The test changes the input between two real 15-minute intervals, leaves the clocks and signed state intact and checks the owner observation before and after the return. After both listeners close and the input is removed, each version must restore independently with a matching checkpoint and exact bytes. This covers one valid offline interval. Longer outages and operation after policy expiry have separate checks.

`TestSourceAssignmentDispatchConsoleProcess` covers owner requests, authenticated policy and assignment delivery, ten console starts, a lost receipt response, a local hold and a later remote pause. It also checks review of a new policy, receipt recovery after restart and the revision barrier after release. It compares the signed observation with the owner's readback, checks rejection after a revision change and expects zero capture attempts. The separate two-version recovery test above checks actual backup and restore.

### An accepted copy is ahead of the paused schedule

Keep the local hold in place. If the receiver accepted a generation and the source saved its signed checkpoint before the scheduler stopped, the console can record that completion locally. Both sides of the comparison must identify the same pass, operation and direct profile. The agent checks the parent, generation, signed intent and receiver receipt. The source must have advanced by exactly one. Verify the last generation and the attempt count after reloading the console.

An expired assignment still permits this local check. The check cannot start or resume a transfer, acknowledge a different order or lift the hold. A pending transfer, a changed writer, an unrelated ticket or incomplete evidence requires operator review. Preserve the source and schedule journals together. Older clients may leave an accepted generation waiting until a compatible reader returns.

### Renew a policy under local hold

Use this procedure only for a managed direct profile whose last assignment is installed. It supports a higher signed policy revision with a new validity window. The start of the window may stay the same or move forward. The owner, grant, source, receiver, service, domain, destinations, permissions, limits and keys must stay the same. A service key change or a new grant needs separate provisioning. Extending the document alone cannot extend the grant or the domain's offline deadline.

1. With the old policy still in place, let the current backup finish. Check that the signed local schedule and source agree on the last completed generation, with no pending pass. Place a local hold and verify **Paused**. If the last operation is unresolved, reconcile it under the previous policy before publishing a change.
2. Keep the original read-only policy mounted. Have the owner publish the new signed policy and a higher **paused** assignment for that exact policy. Verify acceptance of the policy on the receiver separately.
3. In the private source console select **Check new policy**. Compare the old and new revisions and full digests with the owner, then check the paused assignment revision and deadline. To install, confirm **Apply new policy**. The console downloads both documents again and rejects a different choice. A restart loses an unsubmitted review. A failed reply after submission requires a readback before another change.
4. Wait for the service to confirm the new policy and acknowledge the paused installation. Check local status as well. If the signed order expired before a lost reply could be recovered, the console can recognize the exact paused installation without sending a late receipt. Verify a fresh assignment before resuming.
5. Release the local hold only after checking the receiver and service. Orders seen during the hold cannot start a backup on release. Issue a higher enabled revision afterwards and verify the next backup and restore.

The local adapter uses `source-schedule-policy-preview` and `source-schedule-policy-apply` with private files. It binds consent to the previous schedule, both documents, the minimum interval and the current source checkpoint. The agent rechecks the signatures under both locks. If a submission stopped before installation, the console requires another review. If the exact successor is already durable it can recover the same receipt without reinstalling. The two private policy slots rotate under the console lock. Preserve them with the console, the original policy, scheduler journal, source state and registry. Older consoles cannot open the changed plan. Use a consistent snapshot and compatible readers for recovery.

### Independent schedules with one management service

For two independent pairs, enroll each source and receiver separately. Give each receiver a signed single-domain policy with one direct ingress grant. Authorize its source to fetch only that receiver's configuration. Run one source process per pair with its own local hold, writable state, credentials and verified settings. Never point two processes at the same writer state or give two writers authority for one epoch.

Select a receiver and domain, check both node IDs and the configuration digest, then send the assignment. Repeat for the other pair. A profile identifier can repeat across pairs. The tenant, receiver, domain, source and profile together identify the revision stream. Requests use a unique operation ID across the registry. The 256-assignment history bound is shared. An acknowledgment or observation from one pair cannot install or update the other pair's schedule. A receipt proves installation only.

This layout does not multiplex multiple writers into one domain. A source fetching a full configuration must have permission for every scope in it. Keep separate receivers when their policy scopes must stay private.

### Schedule status delivery

On the source, check **Schedule status delivery** separately from **Installation receipt**. While the installed assignment is valid, the console normally signs a fresh observation about every 30 seconds and sends it over the same mutually authenticated HTTPS channel. **Last accepted observation time** shows when the source observed the schedule (UTC). Check the delivery message as well. A previous time may remain visible after a failed attempt.

A local hold stops polling for orders. The source can still report the hold for the installed revision. If the owner has issued a newer order, check the hold locally. The [management view](management-ui.md#check-the-source-schedule) does not carry observations across revisions.

If **Service does not support status updates** appears, the observation upload returned HTTP 404, 405 or 501. Check the service version and route. An older service may still accept installation receipts. An observation failure alone does not pause or resume the schedule. Restore connectivity or update the service first, then check for a new observation without reissuing the order.
