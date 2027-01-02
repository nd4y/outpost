# First backup and local worker installation

[Русский](../ru/worker-install.md) | [Candidate notes](release-notes.md)

Start with a local file or install a worker on a clean, isolated test host. Use synthetic data and identities. The installer leaves the worker stopped. This candidate has no production support commitment.

## Verify the candidate

After verifying the package, run `outpost --help`. It prints a JSON introduction in English and Russian. If the text is garbled, read the output as UTF-8. Run `outpost version` and compare `result.revision` with the commit recorded in the verified manifest before you start the worker.

Use Linux amd64 or arm64, Python 3.11+ and GNU `sha256sum`. Use the same nonzero UID and GID throughout.

Start in the root of a **verified extraction**. Match the repository, run ID and attempt in `candidate.json` against your independent selection. Set `CANDIDATE_SHA256` to the independently retained SHA-256 of that file, `REVISION` to the selected full commit and `ARCH` to the native `amd64` or `arm64`. Stop on any mismatch.

```sh
set -eu
printf '%s  candidate.json\n' "$CANDIDATE_SHA256" | sha256sum --strict --check -
sha256sum --strict --check SHA256SUMS
python3 -I - "$REVISION" "$ARCH" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(".")
c = json.loads((root / "candidate.json").read_bytes())
d = json.loads((root / "distribution/manifest.json").read_bytes())
if not (c["commit"] == d["revision"] == sys.argv[1]
        and "install/bootstrap-worker.py" in c["files"]
        and c["nativeArchitecture"] == sys.argv[2] in d["architectures"]):
    sys.exit(1)
for name, record in c["files"].items():
    with (root / name).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            sys.exit(1)
PY
```

## First file backup

Use the verified extraction on Linux as a regular user. This exercise runs the packaged `outpost-kit` directly. It needs Python 3.11+, a UTF-8 shell, `mktemp` and `cmp`. It needs no Docker, certificates or network. Keep `ARCH` from the verification step. Set `OUTPOST_TRIAL_PARENT` to an existing absolute, private test directory outside the extraction, without symbolic links. Run the entire block from the extraction root. It creates a new directory and prints its path.

Back up a sample file, edit it and keep the first version. Use the same `file` ID with `--previous` so Outpost can reuse unchanged blocks. Export each version to its own kit and restore it using the recovery key. The last two comparisons check the original and updated contents separately.

<!-- first-file-example -->

```sh
(
set -eu
umask 077
case "${ARCH:?}" in amd64|arm64) ;; *) exit 2 ;; esac
case "${OUTPOST_TRIAL_PARENT:?}" in /*) ;; *) exit 2 ;; esac
kit="$(pwd -P)/distribution/linux_$ARCH/outpost-kit"
test -x "$kit"
work=$(mktemp -d -- "$OUTPOST_TRIAL_PARENT/outpost.XXXXXXXX")
cd -P "$work"
printf 'Directory: %s\n' "$PWD"
writer="$PWD/owner.json"
reader="$PWD/recovery.json"
store="$PWD/store"
name='Пример 1.txt'
"$kit" keygen --owner "$writer" > domain.json
"$kit" recovery-key --owner "$writer" --dest "$reader" > recovery-result.json

field() {
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["result"][sys.argv[1]])' "$1" < "$2"
}
printf 'first\n' > original.txt
cp original.txt source.txt
"$kit" backup --owner "$writer" --store "$store" --source "$PWD/source.txt" --name "$name" > v1.json
file=$(field file v1.json)
v1=$(field version v1.json)
printf 'second\n' > source.txt
"$kit" backup --owner "$writer" --store "$store" --source "$PWD/source.txt" --name "$name" \
  --file "$file" --previous "$v1" > v2.json
v2=$(field version v2.json)
test "$file" = "$(field file v2.json)"
test "$v1" != "$v2"

for n in 1 2; do
  version=$(field version "v$n.json")
  "$kit" export --owner "$writer" --store "$store" --version "$version" --dest "$PWD/kit$n" > "export$n.json"
  "$kit" restore --owner "$reader" --store "$PWD/kit$n" --version "$version" --dest "$PWD/restored$n" > "restore$n.json"
done
cmp original.txt "restored1/$name"
cmp source.txt "restored2/$name"
printf 'OUTPOST_FIRST_FILE_OK versions=2 restored=2\n'
)
```

<!-- /first-file-example -->

Expect `OUTPOST_FIRST_FILE_OK versions=2 restored=2`. Open the files in `restored1` and `restored2` to see the two texts. The version IDs in `v1.json` and `v2.json` select the expected contents. The example uses only a local test disk. It neither contacts another node nor provides protection against disk loss.

For independent recovery, retain the selected kit, the trusted version ID, a verified reader and a separately protected copy of `recovery.json`. Both key files can decrypt the data. Keep `owner.json` with the writer. Never send either key to a storage worker. On error, stop at the failing command and keep the test directory private. A retry in a fresh directory leaves the original attempt untouched. When finished, discard only that trial directory.

Pass one `--version` to `outpost-kit restore` with the ID from the trusted receipt. An empty value or a second version flag stops the command before it opens the key or store. The command creates no restore directory. To recover two versions, use separate commands and separate destinations.

## Private role files

A trusted Linux host can run the management service, web bridge and source separately. Keep the management credentials, web client identity and source grant in separate mounts. Use the existing verified worker image with `management-run` for management. The UI assets are embedded in that binary. The web bridge uses its own client certificate and a local socket. Only the source needs the selected data tree. Keep signing keys outside all three roles.

First run [download verification](distribution.md) with `--verify-only`. Use the trusted checkout matching the selected commit. It provides the preparation tool and its three dependencies, `verify-candidate-release.py`, `verify-release.py` and `build-release.py`, under `scripts/`. Keep these trusted tools separate from the archive. Candidate v3 includes role scripts. For an earlier candidate, keep its existing installation or choose a reviewed v3 build. Never add loose scripts to an older extraction.

The following check executes the selected code. Use an isolated native Linux environment with a pinned Python 3.11+ runtime, TLS, the standard library including `ssl` and `ctypes` and libc with `renameat2`. Deny network access and provide no credentials or backup mounts. Use a new directory under your private `work` directory. Read `CANDIDATE_SHA256` from `manifestSHA256` in the independent selection. Take `REPOSITORY`, `REVISION`, `RUN_ID`, `ATTEMPT` and `ARCH` from its `repository`, `commit`, `runId`, `runAttempt` and `nativeArchitecture` fields.

```sh
python3 -I -B scripts/prepare-candidate-roles.py \
  --root "$work/selected" --output "$work/roles" \
  --sha256 "$CANDIDATE_SHA256" --repository "$REPOSITORY" --commit "$REVISION" \
  --run-id "$RUN_ID" --run-attempt "$ATTEMPT" --native-architecture "$ARCH" \
  --probe
```

Require `roles.json`, `probePassed=true` and `started=false`. Verify its SHA-256 against `receiptSHA256` in the output. Omitting `--probe` only stages bytes. The probe checks three entry points, lazy imports, schedule validation, CLI commands, revision, both report collection flags and the web bridge's list of UI assets. Upgrade the embedded UI and the web bridge together. It never enrolls a node or tests live connectivity.

For a separate native check of a downloaded v3 candidate, use a fresh, absolute `$WORK` path on a private volume. Use an isolated host of the selected architecture with no service credentials. This command checks the ZIP again, stages a second copy, and **executes** the selected modules and CLI in probe mode. Keep `--verify-only` for a check that executes no downloaded code.

```sh
python3 -I -B scripts/check-downloaded-install.py --probe-roles \
  --selection "$SELECTION" --metadata "$METADATA" \
  --artifact "$ZIP" --work "$WORK"
```

Supply the independent selection JSON, metadata JSON and downloaded ZIP used for verification. Check `DOWNLOADED_ROLES_PASS`, the selected artifact ID and the SHA-256 of `$WORK/private/roles.json`. The native CI jobs also compare the role receipt to the one generated before upload. This check starts no services and cannot establish that the host boots or connects to a receiver.

- `source` contains the CLI and six source modules. Run `source_console.py` with `--op` pointing to this `outpost`. For an enrolled source, preserve the absolute `--op` path inside the container across upgrades, even when replacing the host directory.
- `web` contains `management_socket.py` and its setup helper. Omit the inbox after initial setup.
- `report-setup` is for a separate, temporary owner session. Keep it outside the running services.

Mount just the appropriate directory read-only for each role under the preparing user. Keep state outside this tree. Use a fresh path after interruption. Never start from a partial tree. For upgrades, retain the previous verified files, configuration and a recoverable copy of state. Check reader compatibility and the enrolled source revision before switching. Reopen the prior version only with compatible state.

## Prepare the worker image and directories

Skip the rest of this guide for a local file backup. For a worker, use the root of the verified `outpost-ci-candidate-3` or `outpost-ci-candidate-2` extraction and a local Docker Engine on a Unix socket. The runtime must enforce private cgroups, one CPU, 768 MiB of memory with no swap, 128 processes, a read-only root and a 64 MiB temporary filesystem.

### Identify the data disk

Unlock and mount the intended ext4, XFS or Btrfs filesystem. Verify the physical disk and mount independently. Set `KNOWN_DATA_ROOT` to an existing directory on that trusted mount and record its filesystem ID once.

```sh
python3 -I -c 'import os,sys; print(format(os.statvfs(sys.argv[1]).f_fsid,"016x"))' "$KNOWN_DATA_ROOT"
```

Keep the 16 lowercase hex digits separately. Set `DATA_FSID` from that record. If the disk is missing, stop. Never substitute the ID of the filesystem now visible at the same path.

Choose two **new absolute paths** outside the extraction. Set `OUTPOST_DATA` on the verified disk and `OUTPOST_PRIVATE` for the node's private files. Neither path may exist or contain the other. Both parent directories must already exist, belong to the operator and have mode `0700`. Use no symbolic links in either path.

### Preview and approve preparation

```sh
python3 -I install/bootstrap-worker.py --prepare-candidate "$CANDIDATE_SHA256" \
  --revision "$REVISION" --data "$OUTPOST_DATA" --private "$OUTPOST_PRIVATE" \
  --data-fsid "$DATA_FSID"
```

The preview builds no image and creates no directories. Require `format=outpost-worker-prepare-1`, `prepared=false`, `initialized=false`, `started=false` and `image=null`. Review the candidate, revision, paths and expected mount. Only then copy the printed `planSHA256` into `REVIEWED_PREPARATION_SHA256` and repeat with the same inputs.

```sh
python3 -I install/bootstrap-worker.py --prepare-candidate "$CANDIDATE_SHA256" \
  --revision "$REVISION" --data "$OUTPOST_DATA" --private "$OUTPOST_PRIVATE" \
  --data-fsid "$DATA_FSID" --approve "$REVIEWED_PREPARATION_SHA256"
```

The script checks the plan again and builds locally from verified inputs only. The Dockerfile uses `FROM scratch`, with no pull, image tag or networked build steps. The script creates only the two requested empty directories with mode `0700`. Check for `prepared=true`, `initialized=false` and `started=false`. Set `OUTPOST_IMAGE` to the full `image` value including `sha256:`. Continue with [owner inputs](#prepare-owner-inputs). Volume enrollment requires a separate approval.

### Manual alternative

Use this route **instead of** the two preparation commands. Check the same disk and mount against the saved ID. Create both empty directories yourself with mode `0700` as the operator. Build from the same verified extraction and keep the printed image ID.

```sh
set -eu
image=$(docker build --quiet --network=none --pull=false --platform "linux/$ARCH" \
  --build-arg "TARGETARCH=$ARCH" --build-arg "REVISION=$REVISION" distribution)
OUTPOST_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
printf '%s\n' "$OUTPOST_IMAGE"
```

## First signing keys and receiver policy

Use this path only for a new, isolated test with one trusted source, one trusted receiver and a tiny synthetic file. For an existing installation, use its approved keys, epoch and policy. Stop if the policy requires more copies, a snapshot or another destination. This example grants a direct push and no cloud or relay access.

### Create the two signing identities

Work offline as the owner in a fresh shell in the verified extraction. Set `ARCH` as above. Use absolute paths without symbolic links. Prepare separate private directories (`0700`, owned by this user) for `OWNER_ROOT` and `PLANNER_ROOT` and a separate empty `OWNER_VOLUME` directory on the intended mounted disk. The planner needs an independent key even without a cloud target. In a real deployment generate each pair in the custody of its own role.

```sh
set -eu
umask 077
op="$PWD/distribution/linux_$ARCH/outpost"
kit="$PWD/distribution/linux_$ARCH/outpost-kit"
"$op" signing-keygen --role owner --output "$OWNER_ROOT/owner"
"$op" signing-keygen --role planner --output "$PLANNER_ROOT/planner"
"$op" volume-probe --store "$OWNER_VOLUME" --output "$OWNER_ROOT/probe.json"
```

Use `result.publicKeySHA256` from the **owner** response as `OWNER_SCOPE`. It is the SHA-256 of the raw 32-byte public key. Preserve the role and fingerprint of each pair independently. `private.json` and `public.json` are separate `0600` files. The role identifies this generation request. The key files contain no role tag. Never supply the same pair for both roles. Set `PLANNER_PUBLIC` to the verified planner `public.json` only. Keep both private files away from sources, workers and shared storage.

Compare the probe with the expected filesystem, mount and directory before enrolling. Use fresh paths only. A failed operation may have created a private staging directory or published a complete result. Check both before any retry.

```sh
"$op" volume-enroll --store "$OWNER_VOLUME" --input "$OWNER_ROOT/probe.json" \
  --node "$OWNER_SCOPE" --epoch 1 --output "$OWNER_ROOT/volume.json"
mkdir -m 700 -- "$OWNER_VOLUME/epochs"
epoch="$OWNER_VOLUME/epochs/initial"
python3 -I - "$OWNER_ROOT" "$OWNER_VOLUME/epochs" <<'PY'
import json, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
request = dict(format="outpost-owner-epoch-request-1", reason="initial",
               operationId=secrets.token_hex(32), directory=sys.argv[2],
               volume=json.loads((root / "volume.json").read_bytes()))
with (root / "epoch-request.json").open("x") as f:
    json.dump(request, f)
PY
"$op" owner-epoch-create --input "$OWNER_ROOT/epoch-request.json" \
  --key "$OWNER_ROOT/owner/private.json" --output "$epoch"
"$op" owner-epoch-inspect --input "$epoch/preparation.json" --trust "$OWNER_ROOT/owner/public.json"
"$kit" recovery-key --owner "$epoch/data-owner.json" --dest "$OWNER_ROOT/recovery.json"
```

Require `PREPARED`, the same operation as in `epoch-request.json`, `actor` equal to `OWNER_SCOPE`, `reason=initial` and epoch 1. Securely retain `recovery.json` and `trust.json` for independent recovery. The recovery key can decrypt the data. Keep `maintenance-key.json` offline. Never distribute the epoch directory as a unit.

### Verify an issuance receipt

Keep the output directory on the signing station, owned by the operator and writable only by that account. Prefer mode `0700`. Use a local filesystem with durable sync and `RENAME_NOREPLACE`. Signing creates a private `.outpost-issuance` directory in that directory. Retain the journal separately from any document you send to a node. Never send the parent directory. Budget one small receipt per distinct operation and enough temporary space for an additional complete document during signing.

After signing, select the receipt by its `digest` (SHA-256 of the precise output bytes), `command` and the independently trusted signer. For the ingress grant below use this command.

```sh
"$op" issuance-verify --key "$OWNER_ROOT/owner/public.json" \
  --input "$OWNER_ROOT/authority.json" \
  --receipt "$OWNER_ROOT/.outpost-issuance/$OPERATION.json"
```

Set `OPERATION` to the 64 lowercase hexadecimal characters of the matching filename. The public key file contains only `publicKey`. Keep all three input files private. A valid `outpost-issuance-1` receipt gives the signer key fingerprint (`actor`), command, fixed purpose (`reason`), opaque operation, digest, admission time and outcome confirmation time in Unix seconds. It contains no paths, grant data or private keys. The command checks that document and signature locally. It cannot certify current validity, installation, recipient consent or a complete history after loss of the journal.

- `ADMITTED` records authorization before publication. Treat an interruption or `AUDIT_UNCONFIRMED` as unresolved. Keep the original request, key, output path, journal and any `.outpost-pending-` file. On a private volume rerun the same reviewed command only if issuing that exact document remains authorized. If the output is missing, the signer can still publish it.
- `ISSUED` confirms a newly published file. `RECONCILED` confirms matching bytes already present after interruption, preserving the original admission time. Its confirmation time describes the later readback.
- A different document, non-private stage or conflicting file cannot complete a pending receipt. Stop and inspect the private inputs and storage. Never delete an uncertain record to force issuance. A completed operation remains consumed even if the file is later moved. For a separately authorized replacement select a new output path and retain the prior record.

When the original private file already exists at its admitted path, the signing operator can confirm it without issuing anything, even after the document expires.

```sh
"$op" issuance-reconcile --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/authority.json" \
  --receipt "$OWNER_ROOT/.outpost-issuance/$OPERATION.json"
```

Use the original signer, an absolute clean path and the matching receipt in the same journal. The command refuses missing output, aliases, changed bytes, foreign receipts and an outstanding deterministic stage. A matching final receipt is returned unchanged. Reconciliation never renews authority. If writing the initial private copy was interrupted, an isolated `.outpost-write-` file may remain. Keep it private for inspection. A later authorized signing attempt uses a new temporary name. It never adopts or replaces that incomplete copy.

This journal covers the offline signing commands for configuration, command authority, management enrollment, source ingress, observations, upload delegation, maintenance, retention protection, upload abandonment, source fencing, settlement, retirement of an unstarted source and source receipt recovery. Earlier documents remain readable but acquire no retroactive evidence. Preserve the journal and reconcile pending operations with this CLI before rollback.

### Authorize one direct transfer

Obtain distinct source and receiver identities (`SOURCE_ID`, `NODE_ID`) from the SHA-256 of each leaf certificate’s DER SubjectPublicKeyInfo, in lowercase hex. Use the approved tenant and profile IDs (`TENANT_ID`, `PROFILE_ID`, 64 lowercase hex characters each). Preserve the domain and repository from `trust.json`. Set `START_UNIX` and `END_UNIX` to an approved validity window in Unix seconds covering the exercise. Set `ENDPOINT` to the reachable HTTPS origin of the receiver without a path or trailing slash. Check the certificate name. Plan the route separately.

```sh
python3 -I - "$OWNER_ROOT" "$epoch" "$SOURCE_ID" "$NODE_ID" "$TENANT_ID" \
  "$PROFILE_ID" "$START_UNIX" "$END_UNIX" <<'PY'
import json, pathlib, sys
root, epoch = map(pathlib.Path, sys.argv[1:3])
source, node, tenant, profile, start, end = sys.argv[3:]
grant = dict(format="outpost-ingress-authority-1", revision=1, tenant=tenant,
             source=source, ingress=node, profile=profile, notBefore=int(start),
             expiresUnix=int(end), trust=json.loads((epoch / "trust.json").read_bytes()),
             maxBytes=67108864, maxObjects=128)
with (root / "grant-request.json").open("x") as f:
    json.dump(grant, f)
PY
```

Review `grant-request.json` before signing. It limits this ingress to 64 MiB and 128 objects. The receiver uses a 128 MiB capacity budget for this small example. Set budgets separately for real workloads.

```sh
"$op" source-authority-sign --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/grant-request.json" --output "$OWNER_ROOT/authority.json"
python3 -I - "$OWNER_ROOT" "$PLANNER_PUBLIC" "$ENDPOINT" <<'PY'
import json, pathlib, sys
root, public = map(pathlib.Path, sys.argv[1:3])
raw = (root / "authority.json").read_bytes()
grant = json.loads(raw)
source, node, trust = grant["source"], grant["ingress"], grant["trust"]
placement = dict(domain=trust["domain"], allowedClasses=["trusted"], holders=[node],
                 transit=[source], edges=[{"from": source, "to": node, "mode": "push"}])
policy = dict(format="outpost-control-1", node=node, revision=1, ingress=[grant],
              notBefore=grant["notBefore"], expiresUnix=grant["expiresUnix"],
              nodes=[{"id": source, "class": "trusted"},
                     {"id": node, "class": "trusted", "endpoint": sys.argv[3]}],
              domains=[dict(trust=trust, planner=json.loads(public.read_bytes())["publicKey"],
                            placement=placement)],
              limits=dict(parallel=1, attemptMillis=30000, pollSeconds=30,
                          capacityBytes=134217728, reserveBytes=26843546,
                          spoolBytes=16777216, telemetryBytes=1048576))
body = json.dumps(policy, separators=(",", ":")).encode()
if raw not in body:
    raise SystemExit("signed authority changed")
with (root / "policy-request.json").open("xb") as f:
    f.write(body)
PY
```

Inspect `policy-request.json` before signing. Confirm the node identities, domain, trust, time window, HTTPS origin, planner public key, limits, and the sole `push` edge. The embedded grant must remain byte-identical to the signed document.

```sh
"$op" config-sign --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/policy-request.json" --output "$OWNER_ROOT/policy.json"
```

Give the receiver only its signed `policy.json`, the owner public key for its template and its own TLS material. Provision the source separately as described below. Keep all private files outside the candidate directory.

## Prepare owner inputs

Recheck the intended mount and confirm that both directories are empty. Leave `OUTPOST_DATA` empty until enrollment. Put the owner inputs in `OUTPOST_PRIVATE` only.

Use exactly five nonempty regular files in the private directory, mode `0600`, owned by the operator, without links. Obtain them through the test owner's provisioning process.

- `ca.crt`, `node.crt` and `node.key` supply the trusted CA, valid Ed25519 client certificate chain and matching private key in PEM. Confirm `NODE_ID` independently with the owner. It is the lowercase SHA-256 hex of the leaf certificate's DER SubjectPublicKeyInfo.
- `policy.json` holds the current owner-signed configuration for that node. Keep all signing authorities and recovery material elsewhere.
- For `bootstrap-template.json`, replace the two placeholders below with that node ID and the owner's base64-encoded 32-byte public key. Leave the volume and external credentials empty.

```json
{
  "format": "outpost-bootstrap-2",
  "volume": {},
  "directory": "/var/lib/outpost/worker",
  "node": "NODE_ID",
  "ownerPublicKey": "OWNER_PUBLIC_KEY_BASE64",
  "certificateFile": "/run/outpost/node.crt",
  "privateKeyFile": "/run/outpost/node.key",
  "caFile": "/run/outpost/ca.crt",
  "credentialFiles": {}
}
```

### Choose the role before preview

With the template above the worker has no incoming HTTPS listener. Use that setting for outbound work. To receive a source directly, add `"listen": "127.0.0.1:9443"` to the template **before** preview for a source sharing the same network namespace. Loopback in a separate container is a different address. For other topologies, choose a local address available to the worker in its approved network. The certificate must allow both client and server authentication and its SAN must cover the name or IP in the source HTTPS endpoint.

The signed policy must list the receiver as a permitted holder, allow a direct `push` edge from the source and include the matching owner-signed ingress authority in `ingress`. The listener alone does not grant access. Changing the template requires a new preview. Never repeat initialization on an enrolled volume.

## Preview and approve

Use the `OUTPOST_IMAGE` from your chosen preparation method to enroll the volume. The installer checks isolation before mounting private inputs. Its one-shot containers have networking disabled.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" --data-fsid "$DATA_FSID"
```

Require `outpost-worker-install-1`, `initialized=false` and `started=false`. Check the image, revision, architecture, UID/GID, node, configuration revision and both directory identities against the selected paths and mounts. Only after approval, set `REVIEWED_PLAN_SHA256` to the **printed** `planSHA256`. Keep the same shell and inputs. Do not reuse the preparation digest for enrollment.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" --data-fsid "$DATA_FSID" \
  --approve "$REVIEWED_PLAN_SHA256"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -d "$OUTPOST_DATA/worker"
test -s "$OUTPOST_PRIVATE/worker.json"
```

Require the same plan and identities with `initialized=true` and `started=false`. The worker now has an epoch 1 volume binding and cached policy. A separate authorized start must mount the private directory read-only and confirm `ACTIVE` with the expected node and configuration revision. This procedure does not register a node centrally.

### Changing policy on a running holder

A separate `config-apply` process may finish while the worker still has the preceding policy in memory. Before accepting a new peer request, ingress operation, inventory query, observation or report collection, the holder checks the signed revision and signature against the local policy cache under the same lock as acceptance. No connection to the control plane is needed for this check.

The check finishes before the worker accesses the network or stored objects for the request. A newer policy prevents admission through the older view even if the new start time is in the future. While the worker refreshes, the caller can see HTTP 503. Once the new view is active, only requests it authorizes can proceed. A request admitted before the change remains subject to cancellation and its existing deadline. This does not recall data already sent or prove that an offline peer received the policy.

The busy-volume observation checks use a separate signed 60-second attempt limit, allow 180 seconds for initial replication and allow 30 seconds for shutdown. The normal profile keeps its 5, 12 and 8 seconds respectively. Both require the same retained signatures and overload behavior. Once blocked observation requests occupy the slots, both still require the new policy to take effect within 3 seconds.

### Busy receiver registry

The readiness check for a new capture uses the reservation for `ingress/state/registry.json`, the same file the worker updates on admission. While another write holds that reservation, the receiver responds with `503` and `Retry-After: 1`. Retry the same signed intent after the delay. The rejected attempt does not advance the registry or occupy a slot. A reservation for a different file still counts against total capacity but does not lock the registry.

Readiness is a point-in-time check. Another request can acquire the reservation before the actual write. An insufficient capacity response (`507`) still requires a new capacity assessment.

## Start and check one worker

An optional background writer records the most recent accepted ingress or
peer transfer sample. It has a five-second local write deadline and stops
with the active policy. A full queue or a failed write can leave a gap in
the measurements. Transfers do not wait for this writer. Use the signed
generation receipt to confirm a backup.

Proceed **only with separate approval** for the worker and its private Docker bridge. Use a fresh shell in the verified extraction, the enrollment UID/GID and Docker Compose v2 with `COMPOSE_DISABLE_ENV_FILE` support. Restore the reviewed values of `OUTPOST_IMAGE`, `OUTPOST_DATA`, `OUTPOST_PRIVATE`, `DATA_FSID`, `REVISION` and `NODE_ID`. Match both directories and the mount to the enrollment receipt. Use the same trusted local socket as enrollment. Adjust the socket line below if needed. Stop if anything differs or another worker uses this volume.

The new project publishes no ports. Loopback reaches only the same network namespace. An HTTPS peer needs an approved reachable route, a matching certificate and a signed policy. No other node joins this bridge automatically.

```sh
set -eu
socket=unix:///var/run/docker.sock
project=outpost-$(python3 -I -c 'import uuid; print(uuid.uuid4().hex)')
outpost_docker() {
  env -i PATH="$PATH" HOME="$HOME" COMPOSE_DISABLE_ENV_FILE=1 \
    OUTPOST_UID="$(id -u)" OUTPOST_GID="$(id -g)" OUTPOST_IMAGE="$OUTPOST_IMAGE" \
    OUTPOST_DATA="$OUTPOST_DATA" OUTPOST_PRIVATE="$OUTPOST_PRIVATE" \
    docker --host "$socket" "$@"
}
outpost_compose() {
  outpost_docker compose -p "$project" -f "$PWD/distribution/compose.yaml" "$@"
}
readonly socket project
label="label=com.docker.compose.project=$project"
existing=$(outpost_docker container ls -aq --filter "$label")
networks=$(outpost_docker network ls -q --filter "$label")
test -z "$existing$networks"
observed=$(python3 -I -c 'import os,sys; print(format(os.statvfs(sys.argv[1]).f_fsid,"016x"))' "$OUTPOST_DATA")
test "$observed" = "$DATA_FSID"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -s "$OUTPOST_PRIVATE/worker.json"
outpost_compose create --no-build --no-recreate --pull never worker
worker_id=$(outpost_compose ps --all --quiet --no-trunc worker)
readonly worker_id
info='{{.Image}} {{.State.Status}} {{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}}'
test "$(outpost_docker container inspect -f "$info" "$worker_id")" = "$OUTPOST_IMAGE created $project worker"
printf '%s %s\n' "$project" "$worker_id"
trap 'outpost_docker stop --time 30 "$worker_id"' EXIT
outpost_docker start "$worker_id"
outpost_status() {
  outpost_docker exec "$worker_id" /outpost worker-status --require-isolation --bootstrap /run/outpost/worker.json
}
outpost_status
```

Keep this shell open. Repeat only `outpost_status` for up to 45 seconds. Require `revision` equal to `REVISION`, `result.node` equal to `NODE_ID`, `result.phase` equal to `ACTIVE` and `result.configurationRevision` equal to the approved policy revision. On mismatch, error or timeout, go directly to the stop step.

### Optional policy update

If the owner supplies a newer signed policy, place it on the host as `$OUTPOST_PRIVATE/policy-next.json` with the same ownership and mode `0600`. Keep the container mount read-only.

```sh
outpost_docker exec "$worker_id" /outpost config-apply --require-isolation \
  --bootstrap /run/outpost/worker.json --input /run/outpost/policy-next.json
outpost_status
```

Require `result.configurationAccepted=true`, then repeat the status check for the new revision. Alternatively, configure both `controlEndpoint` and `controlIdentity` in the template before enrollment for automatic polling over an approved HTTPS route.

After PUSH, PULL or source ingress, check the [local publication journal](peer-transfer.md#local-publication-journal) by index revision. Keep both the pending slot and historical receipts with the replica. Let this worker reconcile any interrupted publication before a downgrade.

Before [adding a recovery preset](trusted-recovery.md#add-recovery-presets), settle active work and stop the trusted executor. Keep both versions of the profile and the transition receipt.

### Stop this worker

Stop immediately after the authorized checks, including any receipt check below. Use the printed container ID only. The exit trap is a fallback for normal shell exit.

```sh
outpost_docker stop --time 30 "$worker_id"
trap - EXIT
outpost_docker container inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$worker_id"
```

Expect `exited 0 false`. Keep the stopped container and its evidence if the result differs. Do not run project-wide cleanup.

## Prepare the first source

Use a separate shell on the trusted source in its verified extraction. Set `ARCH` to the verified source architecture as above. Keep the receiver running only during the approved exercise. A separately managed route must already reach the listener. If the source cannot reach the example bridge, stop and arrange connectivity with the owner. Never publish a port as a shortcut.

Use absolute paths with no links or trailing slash. `PRIVATE` is a private directory (`0700`) containing the source’s own Ed25519 `source.crt`, `source.key`, the trusted `ca.crt`, the owner’s `public.json`, the signed `authority.json` and **only** `data-owner.json` and `writer-key.json` from the epoch. Require `0600` and a trusted handoff. Compare the public key fingerprint, scope, validity and trust document independently. The source holds decryption material.

Set `SOURCE_VOLUME` to a separate empty directory on the intended mounted disk. Set `TREE` to a different directory containing only a small, unchanging `sample.txt`. Keep an independent reference copy and its attributes. All configuration, keys, binaries, probes and state must be outside `TREE`. The rule below includes the entire tree. It uses `best-effort` consistency with one copy, up to 128 entries and 16 MiB. It provides no application snapshot.

Both `TREE` and `SOURCE_VOLUME` must be on ext4, XFS or Btrfs with a nonzero filesystem ID (FSID). Check each path in the environment where the source runs. A directory on `tmpfs` or a container's writable OverlayFS layer fails the probe even when the other path is on a supported disk.

Use the owner-approved `SOURCE_ID`, `NODE_ID`, `PROFILE_ID`, `ENDPOINT` and `DOMAIN_ID` from the preceding steps. Assign a separate stable 64-character lowercase hex `ORIGIN_ID` to this tree. For `volume-enroll`, `--node` identifies the source certificate. For `source-probe` it identifies the tree origin.

```sh
set -eu
umask 077
op="$PWD/distribution/linux_$ARCH/outpost"
"$op" volume-probe --store "$SOURCE_VOLUME" --output "$PRIVATE/probe.json"
"$op" source-probe --store "$TREE" --node "$ORIGIN_ID" --output "$PRIVATE/tree.json"
```

Check both probes and the actual mounts before proceeding. The state disk and source tree must remain in place. The source gets its own runtime directory. No control endpoint, listener or cloud credential is needed.

```sh
"$op" volume-enroll --store "$SOURCE_VOLUME" --input "$PRIVATE/probe.json" \
  --node "$SOURCE_ID" --epoch 1 --output "$PRIVATE/volume.json"
```

For browser setup, go directly to the [local source console](#local-source-console). The wizard creates both configuration files. For the CLI or a manually prepared profile, continue below.

```sh
SOURCE_PROFILE="$PRIVATE/source.json"
python3 -I - "$PRIVATE" "$SOURCE_VOLUME" "$TREE" "$ORIGIN_ID" "$SOURCE_ID" \
  "$NODE_ID" "$PROFILE_ID" "$DOMAIN_ID" "$ENDPOINT" <<'PY'
import json, pathlib, sys
root, volume, tree, origin, source, node, profile, domain, endpoint = sys.argv[1:]
p = pathlib.Path(root)
def read(name):
    return json.loads((p / name).read_bytes())
binding, view, grant = read("volume.json"), read("tree.json"), read("authority.json")
if (binding["scope"], binding["root"], binding["epoch"]) != (source, volume, 1):
    raise SystemExit("different state volume")
if (view["origin"], view["path"]) != (origin, tree):
    raise SystemExit("different source")
if (grant["source"], grant["ingress"], grant["profile"], grant["trust"]["domain"]) != (
    source, node, profile, domain
):
    raise SystemExit("different grant")
local = dict(format="outpost-bootstrap-2", volume=binding, directory=volume + "/runtime",
             node=source, ownerPublicKey=read("public.json")["publicKey"],
             certificateFile=str(p / "source.crt"), privateKeyFile=str(p / "source.key"),
             caFile=str(p / "ca.crt"), credentialFiles={})
selection = dict(rules=[dict(prefix=".", domain=domain)], domains={domain: True}, entryLimit=128)
capture = dict(id=profile, origin=origin, consistency="best-effort", selection=selection,
               maxSourceBytes=16777216, minimumCopies=1, copyTargets=[node])
bootstrap = dict(format="outpost-source-agent-1", local=local, profile=capture, tree=view,
                 dataKeyFile=str(p / "data-owner.json"), writerKeyFile=str(p / "writer-key.json"),
                 authorityFile=str(p / "authority.json"), endpoint=endpoint,
                 limits=dict(capacity=67108864, reserve=13421773, spool=16777216, telemetry=1048576))
with (p / "source.json").open("x") as f:
    json.dump(bootstrap, f)
PY
```

Review `source.json` locally. Compare the volume, tree, source, receiver, HTTPS origin, grant and budget with the approved profile. Choose one way to start. For the [local source console](#local-source-console), skip the CLI block below. The setup button runs `source-init`.

### Start from the CLI

`source-init` is for the first installation only. `source-next` reserves a new operation. If `source-run` fails, inspect `source-status` on the same profile. Retry that operation with `source-run` only after correcting the cause and seeing `result.pending.action=RESUME`. For `RECONCILE_RECEIVER` or `RETIRE_UNSTARTED`, follow the indicated owner procedure before taking further action. Do not start a second operation.

```sh
"$op" source-init --bootstrap "$SOURCE_PROFILE"
"$op" source-next --bootstrap "$SOURCE_PROFILE"
"$op" source-run --bootstrap "$SOURCE_PROFILE"
"$op" source-status --bootstrap "$SOURCE_PROFILE"
```

Continue with [Confirm receipt](#confirm-receipt).

### Management and source on one host

Run three services with distinct mounts. The [management service](management-service.md) owns the registry. Bind its TLS listener only to an internal container network. Give the web process a scoped owner **client** certificate, never the owner's signing key. Keep the source on the internal network and a separate network for egress to its receiver. Only the source gets read access to the snapshot. No host TCP port is required.

For the optional private browser gateway, prepare separate owner-only directories (0700). Mount the socket directory writable. Mount the client directory (`ca.crt`, `client.crt`, `client.key`) and inbox read-only with files at 0600. Place both [signed enrollments](management-api.md#enroll-the-first-node) in `source.json` and `receiver.json`, plus the exact signed receiver configuration in `policy.json`. This first-use wizard supports revision 1, two trusted nodes, one domain and one source grant.

```sh
python3 -I -B scripts/management_socket.py --directory /socket --port 38766 \
  --upstream https://control:9443 --private /client --inbox /inbox
```

Forward local loopback port 38766 over SSH to the host path for `/socket/management.sock`. Treat access to this tunnel as owner access. Use a private workstation and close the tunnel after use. Open `http://127.0.0.1:38766/setup?lang=en`, follow **Open dashboard** if prompted, compare identities and hashes, then approve. If interrupted, retry the same documents. Each completed operation retains its own receipt. Publication requires the same SHA-256 digest as the server preview. Check both nodes at `/`. Remove the optional inbox and flag after setup.

Set the management profile's `relays` map to allow the source ID to read only its receiver's configuration within the admitted scope. Add `--control-endpoint https://control:9443` to the source console command after publication. The agent checks the signed policy against its local pin on page load and before a confirmed action. An outage preserves local operation unless a mismatch or rejection is already known. Resolve a mismatch by reviewing the signed policy and deployment together. This does not schedule backups or apply changed documents automatically.

### Local source console

For optional [central schedule control](source-scheduling.md#scheduling-from-the-management-service), install the matching console modules and provide `--schedule-authority SERVICE_SPKI_SHA256` in addition to the two scheduling options below. This only offers the delegation form. On the source, approve the service and minimum interval for a profile without a schedule. An owner action in the management UI issues an order. Verify the installation receipt and backup history separately.

Use Linux, Python 3.11+ and the trusted source checkout matching the verified CLI. Run either command below from the checkout root. Use one console process per job, one direct receiver and no independent scheduler. To manage intervals from this console, add `--control-endpoint HTTPS_ORIGIN --schedule-console` and follow the [schedule guide](source-scheduling.md#scheduling-in-the-source-console). Leave `source-init` to the setup button. The operator owns the writable console directory (`0700`) outside the backup tree. Use absolute paths without symlinks.

#### First-run wizard

**Trusted administrator.** Complete `source-probe` and `volume-enroll` above. Keep the tree read-only and the state volume writable at the exact absolute paths in their bindings. Mount `/private` (`0700`) read-only with only the following operator-owned files (`0600`).

- `volume.json`, `tree.json`, `authority.json`, `public.json`
- `ca.crt`, `source.crt`, `source.key`, `data-owner.json`, `writer-key.json`

Mount the receiver's existing signed policy read-only at `/policy.json` (operator-owned, `0600`). Use the exact policy already verified by that receiver. No new signature is needed. Create `/console` and set `REVISION` to the verified commit from `outpost version` in 40 lowercase hex digits.

```sh
python3 -I scripts/source_console.py --enroll /private --directory /console \
  --op /opt/outpost/outpost --revision "$REVISION" --port 18765
```

**Updating an enrolled source.** Stop only the source console between actions. Keep its original enrollment, state, port, input mounts and credentials. With a verified compatible binary, add `--upgrade-from ORIGINAL_REVISION` to the enrollment command and pass the new binary commit as `--revision`. Both values are full lowercase commit IDs. Keep this option on subsequent starts. The original pin remains on disk and the console verifies the replacement before reading job status. To roll back to the original compatible image, restore the original command. Resume an interrupted job only when the console offers it.

A successful empty attribute list is valid even when the filesystem initially reports space for hidden names. Errors reading the list or visible values still stop capture.

**Operator.** [Open the console](#open-the-console), select the bound folder and the sole HTTPS address in the signed policy, and name the job and receiver. By default the wizard allows up to 128 entries. Choose a whole MiB limit up to half the grant, capped at 64 MiB (32 MiB for the example above).

Before transfer, check the address, receiver identity, domain and grant validity against the approved policy. Stop on any mismatch. Confirmation creates `source.json` and `console.json` together in one atomic step under `/console/enrollment`. Select and activate the saved profile separately. Restarting with the same command reopens it.

#### Larger source folders

For a **new** direct source the installer can place a private `limits.json` beside `authority.json` and pass `--enrollment-limits /private/limits.json` with `--enroll /private`. Use the same read-only installation mount. Keep the file accessible only to the source account. Set these six fields, with numeric limits in whole units.

| Field                          | Value                                                                           |
| ------------------------------ | ------------------------------------------------------------------------------- |
| `format`                       | `outpost-source-enrollment-limits-1`                                            |
| `profile`, `source`, `ingress` | The three exact identifiers in the signed grant                                 |
| `maxMiB`                       | 1 through 131072, at most half the grant's `maxBytes` rounded down to whole MiB |
| `entryLimit`                   | 1 through 32768 names during traversal                                          |

In the web console choose a size and entry count within those ceilings. The initial values stay at or below 64 MiB and 128 entries. Review both values, the source, destination and exclusions. If the file or grant changes during review, start the wizard again. Confirmation saves the profile without starting a backup. Reopening it no longer requires the limits file. The option cannot resize an installed profile or be used with `--config`.

The local limits file cannot expand the signed grant. The agent still checks authorization and enforces the object and storage budgets. Verify the destination's available space and the limits on objects and metadata first. Raising a scan limit does not reserve space or change the source volume budget. For a profile above 64 MiB also check the [attempt time limit](source-scheduling.md).

#### Exclude local files and folders

In the first-run wizard you can leave **Exclusions** empty to include the whole mounted tree. To keep particular entries out of this profile, enter one literal path per line. For example, `work/cache` excludes that directory and its descendants. It does not match `work/cache-old`. Excluding one hard link excludes the same file through its other names in the scan.

Use `/` relative to the selected root. Check spelling and case, including on the review screen. The wizard does not scan for matches. A rule can cover future files. Avoid wildcards, absolute paths, empty components, `.`, `..`, leading or trailing spaces in a component, repeated entries and overlapping directory rules. The list allows 32 paths, up to 1024 UTF-8 bytes per path and 4096 bytes in total including LF separators. The selected scan limit includes excluded entries and counts each name, including aliases of a hard-linked file.

Review the paths, receiver, expiry and size. **Edit settings** returns to the form. Confirmation uses the selection held by the console. It rejects stale forms and changed installation inputs. Creating a profile starts no transfer. The local profile stores these paths privately. The receiver and the domain stay fixed. A rule limits future captures under this profile and does not erase older generations or change another profile. Existing enrolled roots keep their original selection.

#### Existing profile

For a direct source with one required copy and a standby, [check both signed grants and the previous generation](source-agent.md#standby-in-the-source-console) before starting the local panel.

For scheduled checks of an installed producer, follow [the local export schedule](prepared-exports.md#schedule-a-check-for-a-new-export). The interval controls how often the agent checks for a new version. It cannot change when the application produces one.

For a signed application export or read-only filesystem view, follow [the producer profile instructions](prepared-exports.md#local-source-console) before opening the panel. Keep its signer and the publication of a new export separate from the capture action.

For a prepared source with [required attributes](prepared-exports.md), check `outpost version` for `preparedMetadataExport` equal to `outpost-prepared-export-2` on the producer and agent. Test creation, capture and a restore on the actual filesystem and compare numeric ownership and ACL values. The panel shows the requirement without disclosing names. Before rollback, keep the matching v2 reader with all frozen manifests.

If you prepared `source.json` manually, use `--config` instead. Keep both configuration files private to the operator (`0600`). In `/absolute/console.json`, set `op` to the verified executable and `revision` to its full commit.

```json
{
  "format": "outpost-source-console-1",
  "op": "/opt/outpost/outpost",
  "directory": "/var/lib/outpost/console",
  "port": 18765,
  "revision": "<40 hex commit>",
  "profiles": [
    {
      "id": "documents",
      "label": "Documents",
      "target": "Trusted receiver",
      "bootstrap": "/private/source.json"
    }
  ]
}
```

Start the console from the checkout root.

```sh
python3 -I scripts/source_console.py --config /absolute/console.json
```

#### Open the console

The console listens only on a Unix socket (`0600`). On your workstation, set `SOURCE_SSH` to the operator's SSH destination on the source. The wizard uses `/console/console.sock`. For the example with `--config`, use `/var/lib/outpost/console/console.sock` instead. Use the socket path visible to the SSH account.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18765:/console/console.sock "$SOURCE_SSH"
```

Open `http://127.0.0.1:18765/?lang=en`. Select the approved source and receiver, confirm setup once and confirm each manual run separately. Continue an interrupted operation only when the action is `RESUME`. An uncertain outcome blocks another run. Check `source-status` with the same profile and ask the owner to reconcile the operation. [Verify the receipt](#confirm-receipt) and [restore a file](#restore-without-a-running-source) separately.

#### Manual backup progress

Run the source console and CLI from the same revision. Before starting or resuming, the console checks that `outpost help` advertises `sourceProgress` as `outpost-source-progress-1`. Update a mismatched pair before trying again. A new manual intent is never created by this check.

Use **Refresh status** while the backup runs. The page shows the current phase, elapsed time and the time of the last sample. The processed count includes directories and hard links and advances only after the agent saves an entry. For a regular file, the separate read counter can start over on retry. Reading the last byte does not prove that the receiver has the file. A missing measurement appears as unknown.

1. To interrupt this manual run, check the confirmation and select **Pause backup** while the button is available. You can do this during a control service outage. The console signals only its own active `source-run` child. It allows up to 30 seconds for an orderly stop within the [selected attempt limit](source-scheduling.md) (10 minutes by default). Closing the page alone does not stop the job.
2. Refresh the page. A late pause can race with completion. The console checks the operation, sequence and generation, obtains a fresh signed checkpoint and verifies the receiver's receipt before adding one history entry. If the check failed temporarily, choose **Recheck result** when offered. This repeats the check without starting a backup. Reopening the console also rechecks a saved operation.
3. Choose **Resume job** only when offered. Policy checks still apply. The agent can reread unfinished files and resend data after a lost acknowledgement. A different operation, an unexpected generation or conflicting checkpoint blocks further work. Keep the private state for investigation.

The console uses `--capture-progress-fd FD` for a direct `source-run` and for `source-schedule-pass` with `scheduleProgress` set to `outpost-source-progress-1` in CLI help. A scheduled pass produces samples only during an admitted capture. The descriptor belongs to a local unnamed Unix datagram pair. Samples are optional, at most 256 bytes each and contain only a format, phase, counts, time and optional read counters. They contain no paths and never replace the signed result. A slow or disconnected reader can miss samples.

### Confirm receipt

Require `result.phase=COMPLETE`, `result.sequence=1` and a nonempty `result.generation` on this fresh source. Save the operation and generation. The console already saves the first checkpoint at `<directory>/<profile-id>/1.json`. The wizard uses `source-` followed by the first 32 hex digits of `authority.json`'s `profile`. Run the following command only for the CLI workflow.

```sh
"$op" source-checkpoint --bootstrap "$SOURCE_PROFILE" --output "$PRIVATE/checkpoint.json"
```

Match `operation`, `generation`, `profile`, `domain`, `repository` and `epoch` against the status and the independently held trust data. Require `receipt.ingress` equal to `NODE_ID`, matching operation and generation in the receipt, and a `copies` entry for that target and generation with `verification=ciphertext-readback`. A running worker alone proves no copy. Keep the checkpoint off the source.

#### Expired source grant

After a restart the private console can show a read-only diagnostic for the selected direct source with a single receiver. You can also run `outpost source-expired-status --bootstrap /absolute/private/source.json`. Keep the original signed grant in place. The command needs the installed runtime, original source volume, a valid client certificate and an available journal lock. It refuses to open a busy, fenced, renewed or unverifiable journal.

| Local phase          | Next step                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------------ |
| `IDLE` or `COMPLETE` | Follow [receiver and source renewal](receiver-renewal.md) before another capture.                |
| `PREPARING`          | Check whether the attempt never started and follow [unstarted retirement](source-settlement.md). |
| `ACTIVE`             | [Reconcile with the receiver](source-settlement.md) before deciding how to settle the attempt.   |

The diagnostic does not contact the receiver, renew permissions or prove that a remote copy still exists. Reopen normally after recovery.

For a previously selected manual source, see [renewal through the private console](receiver-renewal.md) after separate receiver maintenance. Reopen with the same signed successor to read the installed revision.

For a paused local schedule, [renew the grant and receiver policy together](receiver-renewal.md). Keep the original private installation unchanged. The source console reopens the replacement pair on each restart. Resume separately after online verification.

### Restore without a running source

Stop the test worker as above. Make a separate read-only copy of `catalogs` and `objects` from `$OUTPOST_DATA/worker/domains/<domain>/<repository>/<epoch>/replica` into `REPLICA`. On an isolated recovery host set `op` to the absolute path of the verified native `outpost` binary, `RECOVERY` pointing to the read-only recovery key, `TRUST` to the saved `trust.json`, `GENERATION` from the checkpoint and a new absolute `RESTORED` directory path. Set `ORIGINAL` to the reference copy.

Use absolute paths for `RECOVERY`, `TRUST` and `REPLICA`. On the recovery host, only the file owner may have access to the recovery key and `trust.json`. Use mode `0400` or `0600` for each. The command rejects `0644` even for `trust.json`. Create the parent of `RESTORED` and check that you can write there. Leave `RESTORED` itself absent.

```sh
"$op" restore-replica --key "$RECOVERY" --trust "$TRUST" --store "$REPLICA" \
  --generation "$GENERATION" --output "$RESTORED"
cmp -- "$ORIGINAL" "$RESTORED/sample.txt"
```

Compare file attributes as well as contents. If any check fails, keep the evidence and the last usable copy. Stop this exercise. Resolve the cause before trusting the new copy or resuming transfers.

## Sharing a storage endpoint

Give each tenant a separate worker root. Set the data, reserve, spool and telemetry limits in that worker's signed policy. Check the combined allocation against the volume's free space. Independent worker limits do not reserve physical space across tenants.

On a shared S3-compatible or WebDAV endpoint, restrict each credential to its domain and repository prefix. Test a full restore for each domain separately, even if the source filenames and bytes are identical. A prefix alone does not enforce provider permissions.

## Offline reader diagnostics

Use `outpost-kit <command> --help` to print usage to standard output. Pass each option once. For a restore, supply one version ID from a trusted receipt (64 lowercase hexadecimal digits). Only `retire` accepts a comma-separated list.

On failure, standard error contains one code without paths or argument values. Exit 1 means `INVALID_ARGUMENT` (check the command), `UNAVAILABLE` (check access and required inputs), `INCOMPLETE_OR_CORRUPT` (check the kit, version and key together), `CONFLICT` (choose a new destination) or `CANCELED`. Exit 7 means `AUDIT_UNCONFIRMED`. Check the destination and reconcile the journal before retrying because the files may already exist.

On Linux, ordinary file recovery uses the open file descriptor for extended attributes and nanosecond timestamps. On kernels supporting `AT_EMPTY_PATH` for `utimensat` it works without mounting `/proc`. This check covers regular files only.

The native checks run the manifest-selected `outpost-kit` after removing the producer store. They compare bytes, mode, owner, group, modification time and a user attribute, then check eight damaged or mismatched inputs for refusal without partial output.

## Failure and rollback

If preparation fails, inspect the mount, local image and both paths manually. An image or a directory may remain. Do not retry over existing state. Keep the plan and resolve the failure before trying again with fresh paths.

If enrollment fails, preserve both directories and the reviewed plan for inspection. Never remove the marker or retry initialization on existing state. For upgrades, retain the previous image, profiles and a separate recoverable copy before any format change. If rollback is needed, use the matching reader and pre-upgrade copy in isolation. Verify restored bytes and attributes before resuming. For support, retain the candidate digest, revision, image ID and redacted outcome. Keep private files out of reports.
