# First local worker installation

[Русский](../ru/worker-install.md) | [Candidate notes](release-notes.md)

Use a fresh, isolated test host and synthetic identities. This procedure installs one worker and leaves it stopped. The development candidate has no production support commitment.

## Verify the candidate and build locally

Use Linux amd64 or arm64, Python 3.11+, GNU `sha256sum` and a local Docker Engine on a Unix socket. Use the same nonzero UID and GID throughout. The runtime must enforce private cgroups, one CPU, 768 MiB of memory with no swap, 128 processes, a read-only root and a 64 MiB temporary filesystem.

Start in the root of a **verified extraction**. Match the repository, run ID and attempt in `candidate.json` against your independent selection. Set `CANDIDATE_SHA256` to the independently retained SHA-256 of that file, `REVISION` to the selected full commit and `ARCH` to the native `amd64` or `arm64`. Stop on any mismatch. Keep the printed local image ID (`sha256:...`) for both steps.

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

## Failure and rollback

On error, preserve both directories and the reviewed plan for inspection. Never remove the marker or retry initialization on existing state. For upgrades, retain the previous image, profiles and a separate recoverable copy before any format change. If rollback is needed, use the matching reader and pre-upgrade copy in isolation. Verify restored bytes and attributes before resuming. For support, retain the candidate digest, revision, image ID and redacted outcome. Keep private files out of reports.
