# Collect a signed report from a receiver

[Русский](../ru/report-pull.md)

Use this mode when the [management service](management-service.md) can reach the receiver's existing mTLS listener. Management requests one domain's observations from one receiver. Only one request per profile can run at a time. The worker opens no additional port and sends no backup contents. A request does not start a backup, scrub or restore.

## Check the identities

Admit the same active, owner-signed receiver enrollment on both sides. Check the tenant, node, domain, repository and epoch against the signed worker configuration. The domain must be active and unpaused.

Issue the collector a separate TLS client certificate with `clientAuth`, trusted by the receiver. Its identity must differ from every node in the policy. Calculate each certificate ID as lowercase SHA-256 hex of the leaf certificate's DER SubjectPublicKeyInfo (SPKI). Replace the placeholders below locally. Keep profiles and certificate files in private directories with mode `0700` and files at `0600`.

## Prepare the receiver

Stop the receiver cleanly. Use the ordinary [worker report profile](management-api.md#reporting-process-and-local-profile) with push disabled. Its `endpoint` is a management HTTPS origin placeholder. Pull never dials it. Set `identity` to the collector certificate ID.

```json
{
  "format": "outpost-report-profile-1",
  "endpoint": "MANAGEMENT_HTTPS_ORIGIN",
  "identity": "COLLECTOR_ID",
  "domain": "DOMAIN_ID",
  "enrollmentFile": "/private/receiver-enrollment.json",
  "schedule": {
    "format": "outpost-report-dispatch-1",
    "revision": 1,
    "enabled": false,
    "intervalSeconds": 60,
    "retrySeconds": 10,
    "attemptSeconds": 5
  }
}
```

Run `worker-report-init` only for first initialization. For an existing queue, check that the stored schedule and enrollment match the profile. A missing or damaged journal requires investigation. Preserve the counter and any pending report.

```sh
# First initialization only
outpost worker-report-init --bootstrap FILE --input PRIVATE_PROFILE
outpost worker-report-status --bootstrap FILE --input PRIVATE_PROFILE
outpost worker-run --bootstrap FILE --report-pull PRIVATE_PROFILE
```

## Start the collector

Use the receiver's exact HTTPS origin from the signed worker configuration for `endpoint`. Its certificate must match the hostname, trusted CA and `node` ID. Use absolute private paths on the management host. Set `intervalSeconds` to 30-86400 seconds.

```json
{
  "format": "outpost-report-pull-client-1",
  "tenant": "TENANT_ID",
  "node": "RECEIVER_ID",
  "domain": "DOMAIN_ID",
  "endpoint": "RECEIVER_HTTPS_ORIGIN",
  "identity": "COLLECTOR_ID",
  "certificateFile": "/private/collector.crt",
  "privateKeyFile": "/private/collector.key",
  "caFile": "/private/receiver-ca.crt",
  "intervalSeconds": 60
}
```

Pass the ordinary service profile and the separate collector file to the management process.

```sh
outpost management-run --input PRIVATE_PROFILE --report-pull PRIVATE_COLLECTOR
```

## Request and verify a report

In the [management interface](management-ui.md), select the configured tenant, receiver and domain. Only an authorized owner sees **Report collection**. The browser never receives the collector endpoint or key paths.

- Choose **Request report** for a single collection.
- Choose **Enable automatic collection** or **Disable automatic collection** to change the schedule.
- Refresh to read status. A status GET never contacts the receiver. After an uncertain response or revision conflict, refresh before choosing another action.

Check the signed observation time and `CURRENT` or `STALE` separately from the last successful delivery. The service measures age from `observedUnix` against `reportMaxAgeSeconds`. A changed enrollment or domain authority can also make a report stale. Delivery alone establishes neither copy integrity nor recoverability.

## Retry and roll back

Management verifies the worker signature and commits the report before acknowledging it. After a lost response the worker returns the same pending bytes. An identical replay preserves the original time. A lower sequence, a backward timestamp or different bytes at the same sequence cause a conflict. A repeated last receipt leaves any newer report pending. After an outage, request another report if the recovered observation is stale.

To roll back, disable automatic collection, then restart management and the worker with their previous arguments without `--report-pull`. Retain the reporting journal and registry. Confirm the existing receiver still serves its authorized workload.
