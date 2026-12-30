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

## Prepare the worker image and directories

Skip the rest of this guide for a local file backup. For a worker, use the root of the verified `outpost-ci-candidate-2` extraction and a local Docker Engine on a Unix socket. The runtime must enforce private cgroups, one CPU, 768 MiB of memory with no swap, 128 processes, a read-only root and a 64 MiB temporary filesystem.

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

### Confirm receipt

`ACTIVE` reports local worker state. To check reception after a separately approved start, use a small authorized sample on the enrolled source. Run `source-next`, `source-run`, `source-status` and `source-checkpoint` with `--bootstrap "$SOURCE_PROFILE"`. Supply a new private absolute path to `source-checkpoint` with `--output "$CHECKPOINT"`. Match the completed operation, generation and intended receiver against its `ciphertext-readback` receipt. Finish by restoring the selected file and comparing it with the original. If the receipt is missing, check the listener, certificate, route and authority before retrying the pending operation.

## Failure and rollback

If preparation fails, inspect the mount, local image and both paths manually. An image or a directory may remain. Do not retry over existing state. Keep the plan and resolve the failure before trying again with fresh paths.

If enrollment fails, preserve both directories and the reviewed plan for inspection. Never remove the marker or retry initialization on existing state. For upgrades, retain the previous image, profiles and a separate recoverable copy before any format change. If rollback is needed, use the matching reader and pre-upgrade copy in isolation. Verify restored bytes and attributes before resuming. For support, retain the candidate digest, revision, image ID and redacted outcome. Keep private files out of reports.
