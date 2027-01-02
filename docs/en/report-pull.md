# Collect a signed report from a receiver

[Русский](../ru/report-pull.md)

Use this mode when the [management service](management-service.md) can reach the receiver's existing mTLS listener. Management requests one domain's observations from one receiver. Only one request per profile can run at a time. The worker opens no additional port and sends no backup contents. A request does not start a backup, scrub or restore.

## Check the identities

Admit the same active, owner-signed receiver enrollment on both sides. Check the tenant, node, domain, repository and epoch against the signed worker configuration. The domain must be active and unpaused.

Issue the collector a separate TLS client certificate with `clientAuth`, trusted by the receiver. Its identity must differ from every node in the policy. Calculate each certificate ID as lowercase SHA-256 hex of the leaf certificate's DER SubjectPublicKeyInfo (SPKI). Replace the placeholders below locally. Keep profiles and certificate files in private directories with mode `0700` and files at `0600`.

## Create both profiles from the web interface

For a pair enrolled through the management wizard, run the Outpost report wizard on the gateway host as the same unprivileged user. Use four distinct private directories with mode `0700` and absolute paths. The inbox contains the original signed `source.json`, `receiver.json` and `policy.json`. The two private path arguments describe file paths seen by the installed management service and receiver.

```sh
python3 -I -B scripts/report_setup.py \
  --directory WIZARD_SOCKET_DIR --port WIZARD_LOOPBACK_PORT \
  --web-directory OWNER_SOCKET_DIR --web-port OWNER_LOOPBACK_PORT \
  --inbox SIGNED_PAIR_DIR --output EMPTY_STAGING_DIR \
  --identity COLLECTOR_ID --private COLLECTOR_PRIVATE_DIR \
  --receiver RECEIVER_PRIVATE_DIR
```

Forward a separate loopback port to `WIZARD_SOCKET_DIR/management.sock` through an authenticated tunnel. The port flags specify browser Host headers. Neither gateway opens a TCP listener. Open `/setup`, check the receiver, domain and collector certificate identity, choose an interval from 30 to 86400 seconds and confirm. The wizard rechecks the owner session, published policy and receiver enrollment. A revoked or replaced enrollment, a different domain or prior reports block setup. After confirmation the wizard stages `collector.json` and `worker-report.json`. It cannot replace different files. Compare both SHA-256 values with the review page. Stop the wizard and close its tunnel.

Install the resulting profiles in the indicated directories. Supply `collector.crt`, `collector.key` and `ca.crt` on the management side only. Install the original signed `receiver.json` alongside the receiver profile. The reserved address in the latter keeps the disabled push dispatcher separate. Neither backup jobs nor automatic collection start on form submission.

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

## Return after a long disconnection

The wizard is for the first report only. It stops when the service already has an observation, even if stale. Preserve the collector key and worker queue across restarts. A new key would start a new local sequence while management still remembers the previous number. Do not initialize a second queue for an existing report stream.

With a renewed enrollment, use `worker-report-renew` on the existing queue and restart the worker with the renewed file. The sequence survives renewal. Any pending observation bound to the old grant is discarded. Check the first new report before relying on its age.

A missing or invalid optional profile or an unusable queue at startup emits `REPORT_PULL_UNAVAILABLE`. The affected report channel remains closed. The worker waits up to five seconds for the optional queue lock during startup. An unacknowledged report keeps its original sequence and digest when the lock becomes available. The worker and management still require their own valid primary credentials and storage. Repair the local binding, restart only the affected role and check the report from the web interface.

## Retry and roll back

Management verifies the worker signature and commits the report before acknowledging it. After a lost response the worker returns the same pending bytes. An identical replay preserves the original time. A lower sequence, a backward timestamp or different bytes at the same sequence cause a conflict. A repeated last receipt leaves any newer report pending. After an outage, request another report if the recovered observation is stale.

To roll back, disable automatic collection, then restart management and the worker with their previous arguments without `--report-pull`. Retain the reporting journal and registry. Confirm the existing receiver still serves its authorized workload.
