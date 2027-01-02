# Autonomous replication contract

[Русский](../ru/autonomous-replication.md)

This development contract extends the concrete-job worker with explicit owner-delegated discovery. The implementation and acceptance map remain separate; signing a rule does not itself prove a running scheduler or complete retained history.

An optional configuration `replication` list contains domain, from/to nodes, push/pull mode, a positive route epoch and the peer's minimum accepted configuration revision. Each rule must match an existing placement edge and involve the configuration recipient. Two active incarnations of the same edge are rejected. Placement without this rule does not start work. Changing a route epoch creates different operation identities; removing a rule withdraws its authority.

The stable operation binds the rule, domain trust and exact generation digest. It is independent of unrelated configuration edits. Push discovery reads the local complete inventory. Pull discovery uses the allowed source endpoint, so the recipient can be outbound-only. Only current, mutually authenticated rule participants can use inventory. Metadata permission never implies an unapproved payload route.

## Inventory protocol

`GET /v1/DOMAIN/inventory` carries `Outpost-Replication` (the exact rule ID) and `Outpost-Required-Revision`. It has no body, query or alternate encoded path. Only the peer of an admitted pull rule serves it. A lower peer revision returns 503; denied identity or rule returns 403. Replies are bounded to 64 KiB and at most the admitted generation count. The `outpost-inventory-1` reply binds domain, repository, writer epoch and rule ID, and lists unique generation IDs with increasing positive sequences.

Inventory is a discovery hint about recorded COMPLETE publications, not a fresh verification receipt or proof that no newer generation exists elsewhere. The receiver still verifies the signed catalog, every dependency and complete publication. No redirect, proxy fallback, private source name or credential belongs in this protocol.

Durable derived jobs retain exact operation binding, retries, receipts and current-rule checks across restart. Independent routes may progress while another is unavailable. Revocation cancels and joins discovery and transfers before a replacement view starts. [Historical admission](generation-replicas.md) preserves highest-sequence fencing and signed retirement evidence; older history cannot silently change the current head or resurrect locally retired IDs. Capacity or missing retirement evidence remains explicit rather than dropping history and calling the result complete.

`worker-discovery-status --bootstrap FILE` reports the configuration revision and each route's `PENDING`, `DISCOVERED`, `RETRY_WAIT` or `BLOCKED` observation separately from transfer receipts. Unchanged observations are persisted at most once per 30 seconds; their timestamp is the last persisted observation. A discovered generation is not automatically a verified target copy.

Short checks cover two-generation catch-up through an intermediate, independent old/new recovery with the original sender offline, unchanged receipts after restart, denied reverse inventory, route withdrawal and peer configuration lag. A slow authorized request body is interrupted on withdrawal before the replacement view starts. Race checks cover the discovery/queue/request lifetime. Long outage and final-scale acceptance remain open.

Optional `repair: true` separately authorizes [detected-damage repair](integrity-repair.md). Pull receivers inspect their local needs; push senders use `GET /v1/DOMAIN/repair-needs` under the exact current rule. Its bounded `outpost-repair-needs-1` response binds domain, repository, epoch and rule, and lists generation, sequence and an opaque damage token. Derived repair operations bind that token as well as the rule and generation. They preserve previous transfer receipts. Removing repair permission withdraws these jobs; ordinary replication alone cannot request repair metadata or replace damaged objects.

## Resume after a peer pause

An operator can pause the receiving side while a PUSH is queued, or the serving side of a PULL. A permitted peer with the exact operation receives HTTP 503 with `Retry-After: 1` during the pause. Authorized inventory and repair queries also receive this temporary response during a domain hold or when the signed domain window expires while the node policy remains current. This applies even before the local replica opens. Expiry requires a fresh signed configuration. A retry alone cannot extend the window. A peer outside the current rule or using an unrelated operation still receives 403. The worker sends no inventory, repair details or success receipt during a hold.

Resume the paused side only. A queued transfer stays in `RETRY_WAIT` across a restart and retries with the same operation ID under the current policy. After each failed attempt the worker schedules 2, 4, 8, 16, then at most 32 seconds of backoff for PUSH and PULL. External upload backoff still reaches 64 seconds. These are scheduling delays. Connection time, discovery polling, available slots, active schedules and authority validity also affect actual start time.

A job already recorded as `BLOCKED` by an older worker may represent a genuine policy refusal. Check the current authorization and the recorded reason before explicitly retrying it. Upgrading does not clear a hold or replay blocked work.

`TestWorkerPeerPushResumesAfterReceiverPause` checks the first delayed retry, reopens the sender and verifies the complete receipt. In an isolated test directory set `OUTPOST_PEER_RETRY_6=1` to wait through six real failed attempts. The result line `OUTPOST_PEER_PUSH_RESUME` reports the attempt numbers and nanoseconds from issuing resume to the first catalog PUT.

## Restart during a transfer with the control plane offline

`TestWorkerOfflineResumeRejectsUnknownReceiverAndRestoresLocally` stops the worker just before publication. After reopening, the worker must still have the signed configuration, queue entry and source pin. A valid certificate for a different node at the same address must fail before any HTTP request. The job waits to retry and keeps its pin.

When the authorized receiver returns, the worker must verify the staged objects, send no duplicate object bytes, record both receipts and release the pin. The test stops both workers and restores the local file at the receiver using a read-only key. It uses a controlled worker stop and a new instance in the same process.

## Restart and placement checks

AT-17 terminates the sending worker process while the receiver is waiting for the final commit. A new process with the control plane offline must read its cached policy, keep the same pin and decline an unexpected peer certificate before sending an HTTP request. When the original peer returns, the worker finishes without retransmitting committed objects. Recovery compares the receiver's file with the source bytes.

AT-06 and AT-19 use a separate local-only domain. The test records the bridge's PUSH and PULL traffic, the writes accepted by two local HTTPS targets (S3 and WebDAV) and the copies on disk. It checks for forbidden content, names and object references. With the destination offline, revoking the route stops new requests through the bridge. The previously accepted copies remain readable. This test makes no claim about physical deletion at an offline site or independent failure domains.
