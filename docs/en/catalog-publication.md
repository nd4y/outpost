# Bounded catalog publication

[Русский](../ru/catalog-publication.md)

A source sends the signed catalog after the encrypted closure is durably staged. Receiving a catalog does not make a generation complete. The receiver materializes and verifies the closure, saves its verification checkpoint, then publishes the complete generation and returns its bound receipt. The source retains its operation until that receipt is verified and saved.

An ordinary HTTPS step can materialize up to 256 objects totaling at most 8 MiB. A staging-enabled worker materializes at most one object of up to 8 MiB per step. Direct `FinishBatch` calls retain the explicit object and byte limits.

For an unfinished capture with the [exact parent pinned](source-ingress.md), both HTTPS handlers separate local parent checks from new writes. A parent-only step can check up to eight objects totaling at most 64 MiB. Ordinary HTTPS also retains its allowance for small parent objects, up to 256 totaling at most 8 MiB. The whole step must fit one of these limits. For example, 64 objects of 128 KiB fill an ordinary step. The 65th waits for the next request.

HTTP 202 signals partial progress. The source continues the same signed catalog using its authenticated continuation hint. The 30-second source request limit, signed authority, closure checks and final readback are unchanged.

`TestHTTPCatalogDeltaProgress` uses `NewServer` over mutual TLS. One case separates two new objects from the surrounding parent reads. Another checks two parent objects totaling 8 MiB plus two bytes in one step, then writes exactly 8 MiB and leaves two one-byte objects for the next step. `TestStagedCatalogDeltaProgress` checks the single-object write limit. Both tests also check an explicit one-object `FinishBatch` call. `TestOrdinaryIngressBatchPinnedParent` covers reopening, the 256-object and 8 MiB boundaries, and refusal to publish when a parent object is missing or corrupt. These tests specify batch behavior. Throughput and full-scale acceptance require separate measurements.

After the receiver acknowledges partial progress, the client remembers the locally verified catalog digest and dependency count. Steps for the same digest reuse that count. A changed catalog goes through signature and intent validation before another request. Each step still checks current authority, and completion requires a receipt and exact catalog readback. The continuation test checks that changed bytes cannot use the saved hint.

During a batch, the receiver reads the verification checkpoint to choose the next objects. Before saving progress, it reopens that checkpoint under the replica lock. If its file identity, size and timestamps still match, the receiver reuses the decoded records for this batch. A checkpoint changed by another writer is read and validated again. A missing checkpoint starts without verification records. The receiver still writes the checkpoint durably and checks every object stamp before publication. The checkpoint format and request limits stay the same.

`TestBatchedReceptionRestartsWithoutRepeatingVerifiedPayload` checks one checkpoint decode when the file stays unchanged. `TestBatchedReceptionReloadsCheckpointAfterAnotherWriter` checks that a second handle can publish in between locks and the first handle reads its new checkpoint. These checks cover the read path and interleaving. Full-scale publication timing requires a measured run.

## Failure and causal check

A receive call takes a private, size-bounded copy of the signed catalog and verifies its canonical form, dependency list, authority and signature. For a pending generation already on disk, a batch that advances the checkpoint still reads the stored catalog at admission, selection and commit. Each read checks the file stamp before and after the read, length, digest, sequence, trust parameters and exact bytes. Only then can that call reuse its authenticated dependency list. A new call validates its own input. The public format, object limits and checkpoint rules stay the same.

`TestReceiveBatchCatalogBoundaries` covers direct calls and both ingress modes. It checks caller buffer mutation and damages the stored catalog at the second and third reads in separate cases. Damage must prevent both checkpoint advancement and publication. `TestReceiveCatalogRequiresExactBinding` changes sequence, length and each trust field separately.

The previous standalone receiver could process 256 MiB before saving its verification checkpoint. In the failed physical 100 GiB fixture, its first selected batch was exactly 35 objects and 263,980,668 bytes. Those same 35 objects were durable when the catalog request timed out; no verification checkpoint or complete generation existed. All 107,395,477,507 initial object-body bytes had already reached staging. This was a request timeout after roughly ten hours of source transfer, not the 36-hour test deadline. There were no OOM or swap events, but substantial memory reclaim occurred; memory headroom is not established.

`TestCatalogDeadlineBoundsAndReopenedVerificationProgress` uses real authenticated HTTP and two 24 MiB fixtures. Both use the same five-second test request limit and a controlled durability stall after one request materializes more than 8 MiB. The stall ends only when that actual HTTP request is cancelled. The explicit old batch reproduces the timeout before its verification checkpoint. The bounded default returns durable partial progress before the deadline. Both fixtures reopen the session and replica, finish the original catalog and restore every byte. A partial generation must never appear complete. An earlier proportional-delay control first failed with the old production default, then passed with the smaller default in ordinary builds; it was sensitive to race overhead. Its failed race run is preserved. The controlled stall avoids that timing ambiguity. No delay is added to production.

This establishes the batch/deadline mechanism and its fix. It does not identify one unique hardware cause for the original disk latency or establish full-size success. The full 100 GiB run and independent clean consumers must pass separately on the corrected source.

## Retained test state

The opt-in source scale fixture preserves its failed directory. It now fsyncs a private synthetic fixture context containing the original identities and bootstrap. This prevents loss of the receiver's private identity when only its test process exits. Keep this context only on the admitted test volume with private permissions; never export it with logs or public evidence. It is removed before successful independent recovery, together with source/runtime and operational key files. Context retention alone is not a verified resume command.

The scale harness allows at most three calls to the same durable source operation for a transport unavailability or individual request timeout, as the executable source loop does. It records each failed attempt and counts all received bodies across attempts. It never renews authority, changes an intent, extends a request deadline or discards traffic accounting to obtain a pass. Authentication and other failures stop immediately. The 2 GiB source budget, 8 MiB edit, 128 MiB changed-body bound and zero unchanged file-payload requirement remain in force.
