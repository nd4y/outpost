# First backup and local worker installation

[Русский](../ru/worker-install.md) | [Candidate notes](release-notes.md)

Start with a local file or install a worker on a clean, isolated test host. Use synthetic data and identities. The installer leaves the worker stopped. This candidate has no production support commitment.

## Verify the candidate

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

## Build the local worker image

Skip this step if you only need the local file exercise. For a worker, use the same verified extraction and a local Docker Engine on a Unix socket. Save the printed image ID for preview and installation. The runtime must enforce private cgroups, one CPU, 768 MiB of memory with no swap, 128 processes, a read-only root and a 64 MiB temporary filesystem.

```sh
set -eu
image=$(docker build --quiet --network=none --pull=false --platform "linux/$ARCH" \
  --build-arg "TARGETARCH=$ARCH" --build-arg "REVISION=$REVISION" distribution)
OUTPOST_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
printf '%s\n' "$OUTPOST_IMAGE"
```

## Prepare owner inputs

Confirm the intended disk is unlocked and mounted before creating directories. Outside the extraction, use two new, separate, non-nested absolute directories owned by the operator, mode `0700`, without links. Set `OUTPOST_DATA` to the empty data root on that disk and `OUTPOST_PRIVATE` to the private directory.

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

The installer checks isolation before mounting private inputs. Its one-shot containers have networking disabled.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA"
```

Require `outpost-worker-install-1`, `initialized=false` and `started=false`. Check the image, revision, architecture, UID/GID, node, configuration revision and both directory identities against the selected paths and mounts. Only after approval, set `REVIEWED_PLAN_SHA256` to the **printed** `planSHA256`. Keep the same shell and inputs.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" \
  --approve "$REVIEWED_PLAN_SHA256"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -d "$OUTPOST_DATA/worker"
test -s "$OUTPOST_PRIVATE/worker.json"
```

Require the same plan and identities with `initialized=true` and `started=false`. The worker now has an epoch 1 volume binding and cached policy. A separate authorized start must mount the private directory read-only and confirm `ACTIVE` with the expected node and configuration revision. This procedure does not register a node centrally.

### Confirm receipt

`ACTIVE` reports local worker state. To check reception after a separately approved start, use a small authorized sample on the enrolled source. Run `source-next`, `source-run`, `source-status` and `source-checkpoint` with `--bootstrap "$SOURCE_PROFILE"`. Supply a new private absolute path to `source-checkpoint` with `--output "$CHECKPOINT"`. Match the completed operation, generation and intended receiver against its `ciphertext-readback` receipt. Finish by restoring the selected file and comparing it with the original. If the receipt is missing, check the listener, certificate, route and authority before retrying the pending operation.

## Failure and rollback

On error, preserve both directories and the reviewed plan for inspection. Never remove the marker or retry initialization on existing state. For upgrades, retain the previous image, profiles and a separate recoverable copy before any format change. If rollback is needed, use the matching reader and pre-upgrade copy in isolation. Verify restored bytes and attributes before resuming. For support, retain the candidate digest, revision, image ID and redacted outcome. Keep private files out of reports.
