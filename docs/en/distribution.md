# Linux distribution candidate

[Русский](../ru/distribution.md)

The distribution is in development. Building an archive or image does not establish installation, runtime isolation, an arm64 execution result or complete product acceptance. No release image is published by these commands. Production deployment still requires the separately authorized infrastructure profile.

## Build and verify before installation

Run `python3 scripts/test_container_versions.py` to check the revision validator. During the isolated installation test, the selected manifest identifies the expected revision for each image. The test compares the OCI revision label and command output at the previous, upgraded and rolled-back stages. It checks the recovery commands as well as the restored bytes. A successful check applies only to the selected pair of builds and architecture.

`scripts/build-release.py` uses the exact Go version in `go.mod`, with CGO disabled, stripped build paths and a fixed architecture baseline. It builds `outpost` and the independent `outpost-kit` reader for Linux amd64 and arm64. The known development compiler image is `golang@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5`; its Go and Python versions must still be checked in the selected environment. The script needs Python3.11+ and Go1.27.3. Prepare the checksum-pinned Go modules in the build environment before an offline run.

```sh
GOTOOLCHAIN=local GOFLAGS=-p=1 python3 scripts/build-release.py --output /build/outpost-dist
python3 scripts/verify-release.py --root /build/outpost-dist --manifest-sha256 SELECTED_MANIFEST_SHA256
```

The output parent must already exist. The selected output directory must be new, absolute, outside the source checkout and have no symbolic-link parent. Existing output is never reused or overwritten. An interrupted or failed build may leave a partial directory; it is not an accepted distribution. Source hashes are checked before and after compilation. The final receipt identifies the source digest, manifest hash, revision and included architectures. Standard output contains exactly that JSON object; compiler and module diagnostics go to standard error. Automation must parse the entire output, not select its last line. Without an explicit independently verified commit, the revision is `dev-` followed by the exact input digest. A supplied commit label is not a cryptographic attestation of the checkout.

Keep the manifest hash separately from the downloaded or copied artifact. Computing it from an unknown manifest and immediately trusting that value establishes no provenance. The offline verifier checks the selected hash, exact file set, all payload hashes, static ELF architecture, archive contents and normalized archive metadata. It rejects additional files, symbolic links, changed payloads, missing archive members and unexpected paths without extracting them. The outer candidate archive and nested architecture archives share a fixed-header guard. It rejects special tar records and oversized member declarations before reading their bodies. Verification results describe the selected artifact bytes. Installation and runtime have separate checks. The archives include the project, module and Go runtime license notices; no source dataset or private profile belongs in the build output.

Each architecture archive contains both binaries and license notices. Timestamps, ownership, ordering and compression headers are normalized. Repeated build equality and hostile-artifact checks run separately from executing the product. The independent reader needs selected keys/checkpoints according to the [file-kit contract](file-kit-format.md); no running service or repository-wide catalog is introduced by packaging.

Prototype checks and each native CI job have separate 35-minute limits. Each native job has one budget shared by compilation, checks with real expiry waits, packaging and installation. A timeout before the final installation checks leaves that architecture unverified, even if an earlier step uploaded a candidate.

On each native architecture the external recovery step runs the latest-generation audit, history audit, S3-compatible repair and WebDAV repair in four separate test processes. Each process has a 110-second limit. CI requires explicit passes for loss detection after restart, history coverage and repair on both transports. A skipped case cannot satisfy this check. These limits apply only to CI.

## Software inventory

Create a CycloneDX 1.6 SBOM for each selected executable and architecture. Use the [official cyclonedx-gomod 1.12.0 release archive](https://github.com/CycloneDX/cyclonedx-gomod/releases/tag/v1.12.0) for the Linux machine generating the inventories. The script checks the pinned archive SHA-256 and reads the exact verified binaries without executing them or downloading modules. The Go command on the path must support reading the selected binary build information.

```sh
python3 scripts/build-sbom.py --root /build/outpost-dist \
  --manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --generator-archive /build/cyclonedx-gomod-linux.tar.gz \
  --output /build/outpost-sbom
```

Use a new output directory outside the distribution. The final `sbom-manifest.json` binds the distribution manifest, revision, exact binary SHA-256 and SBOM SHA-256. Store this receipt alongside the selected distribution evidence. Each SBOM includes the linked Go modules and standard library version. This inventory covers the selected binaries. Release signatures and published installation acceptance remain separate.

For each verified binary the builder reads `go version -m -json` offline. It checks the CLI path, Go version, Linux architecture and disabled cgo. Every linked module and version must appear exactly once. Missing, extra, duplicate or replaced modules stop the build. When the pinned generator uses the build host architecture throughout a cross-build inventory, the builder sets the package URLs to the verified target architecture. Mixed labels and other discrepancies stop the build.

New packages require `outpost-distribution-sbom-2`. Each record adds the number of third-party modules and the SHA-256 of their sorted, compact JSON map from module path to version. The standard library version is checked separately. The Python verifier checks the URLs and reconstructs this map without Go or execution of the selected binaries. Keep the independently selected digest. It binds the receipt to the candidate. Earlier `outpost-distribution-sbom-1` downloads remain readable with their original checks. Their package URLs can describe the build host.

## Container and private runtime preparation

The [Dockerfile](../../packaging/Dockerfile) consumes the verified output directory. It starts from an empty root filesystem and copies only the two binaries and license notices. It contains no shell, package manager, source code, credentials or runtime initialization. Select the matching platform and `TARGETARCH`, pass the verified revision, build a local candidate image and retain its immutable image ID. Building an arm64 image without executing it is only a cross-build result.

The [Compose candidate](../../packaging/compose.yaml) requires an explicit nonzero `OUTPOST_UID`/`OUTPOST_GID` (the image default is65532:65532), a read-only root filesystem, dropped capabilities, no-new-privileges, a bounded non-executable temporary filesystem and explicit CPU/memory/PID/log limits. It publishes no host port and uses no host network, TUN device, privileged mode or arbitrary host mount. Its two bind paths must already exist; automatic host-directory creation is disabled. These are requested settings until actual enforcement is checked on the selected container runtime.

Prepare a private configuration directory and a separate empty data-volume root owned by the selected nonzero runtime UID/GID. Use the same identity for local enrollment, initialization and runtime; do not change ownership of an existing production volume as part of installation. Resolve the actual storage mount first. Use the [volume probe/enrollment procedure](runtime-volume.md) in a local owner provisioning step, with the exact final container data path `/var/lib/outpost`. Provision private certificates, owner public trust and the bootstrap file with the runtime directory `/var/lib/outpost/worker`. Runtime profiles and secrets are under `/run/outpost`; group/world-readable private files are rejected. The provisioning step needs a separately bounded writable configuration output. The running Compose services mount that configuration read-only.

`outpost runtime-observe` reads actual process identity, capability masks, seccomp/no-new-privileges, root and temporary mount flags, TUN absence and private cgroup-v1/v2 resource limits. `runtime-check` rejects unknown or unbounded controls. Packaged worker, command and report loops pass `--require-isolation`, so failed checks stop before reading private bootstrap data. This is process admission, not certification of host network separation, allowed host mounts or cold-boot ordering. Verify those separately on the selected host.

Initialize the worker explicitly, apply its owner-signed policy, and initialize the report journal if reporting is enabled. A missing state directory is an error during normal startup. Do not delete state, change the sentinel, replace a bootstrap binding or rerun initialization to repair a failed admission. The image does not provision a certificate authority or invent storage credentials.

Set `OUTPOST_IMAGE` to the verified immutable local image ID or registry digest, `OUTPOST_DATA` to the enrolled data root and `OUTPOST_PRIVATE` to the private profile directory. The default service is the autonomous keyless worker. Optional `commands`, `reports` and `telemetry` profiles start separate foreground pollers with their respective existing private profiles. All share the same admitted worker journal and quota ledger. Reporting failures do not stop backup execution. A management service uses the same binary but requires its own [management profile](management-service.md), private directory and enrolled volume; do not reuse a receiver's credentials or runtime as the operator plane.

## First local worker installation

Use [bootstrap-worker.py](../../scripts/bootstrap-worker.py) from the reviewed checkout for the selected release. It resolves a local image by immutable SHA-256 ID and checks its revision and native architecture. Obtain the ID and revision from the verified build above. Verify the node identity independently with the owner. The first run previews a plan. The second requires the exact digest you reviewed.

Prepare two separate absolute directories on the Linux host, mode `0700`, owned by the same non-root UID used for the container. Use a local Docker socket and an unprivileged runtime UID and GID. Check the intended filesystem and mount before approving it, including after a reboot. The data root must be empty. Put only these regular files in the private directory, mode `0600`, without links.

- `node.crt`, `node.key` and `ca.crt` contain the node's TLS identity and public certificate chain.
- `bootstrap-template.json` uses `outpost-bootstrap-2`, the expected `node`, the owner's public key, `volume: {}`, `directory: /var/lib/outpost/worker`, paths under `/run/outpost` for the three TLS files and empty `credentialFiles`.
- `policy.json` is the current owner-signed configuration for the same node. Keep source and owner signing keys outside this directory.

```sh
python3 -I scripts/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA"
# After checking the plan against the intended node, image, mount and policy
python3 -I scripts/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" --approve "$REVIEWED_PLAN_SHA256"
```

The preview checks runtime isolation without mounting private inputs first. It then invokes `worker-bootstrap-plan`. The outer `planSHA256` binds the image, revision, owner identity, paths, host directory and mount identities and the worker's plan. `worker-bootstrap-apply` rechecks the signed policy, certificate, filesystem and current in-container mount before enrolling epoch 1. It creates the sentinel, `worker.json` and local state, then caches the signed policy. Installation uses isolated one-shot containers with networking disabled. Start the worker separately with its private directory read-only and confirm the admitted revision. Central registration still requires the owner's signed enrollment.

Use this path only for a new worker without external credentials or a migration authority. On any failure keep both directories. If a marker, profile or state exists, stop and inspect the [volume binding](runtime-volume.md) and original plan before recovery. Never erase a marker to retry. Upgrade and rollback use the existing state. The isolated clean-install check also exercises refusal of a mutable tag, wrong revision, changed approval, replacement volume and replay. It starts a fresh process to confirm the cached policy.

## Restart, upgrade and open gates

The container receives SIGTERM directly and has a bounded stop grace period. The example bounds failed restarts; the owner must order startup after the real mount/unlock operation. A container restart does not prove a cold-host boot or unlock ordering. Missing/replaced/read-only volumes must fail closed without creating fallback state. Networking exposure and source snapshot privileges belong to separate admitted profiles.

Before an upgrade, retain the old image ID, private profiles and independently restorable data/checkpoints. Run the format-specific migration and rollback procedures; an old binary cannot safely read a newer state merely because Docker can restart it. Image replacement never initializes, deletes or resets a data directory. Private management snapshots recover historical evidence and do not yet activate a recovered control plane.

Artifact checks are bounded and synthetic. Actual container isolation, cached-policy startup, stop/join, image replacement, arm64 execution, cold boot, supported identity migration, manual UI acceptance and final scale remain acceptance gates. The separate [telemetry process](telemetry.md) has a durable outbound queue and short isolated evidence; complete instrumentation and operational release evidence remain open. Bounded container logs do not replace that queue.

### Resume an interrupted replica index migration

Stop the worker and keep it stopped through verification. Before the first
attempt, preserve an independent, restorable copy of the replica, including
its original `state.json`. Set `OUTPOST` to the verified native CLI
(`distribution/linux_$ARCH/outpost`),
`BOOTSTRAP` to this worker's private bootstrap file and `DOMAIN_ID` to the
domain in its cached signed policy. Use the same registered volume and
worker account. Check the disk budget for the saved index and catalogs.

Run the same command after an interruption. If the index already switched,
the command rechecks all complete generations.

```sh
"$OUTPOST" replica-migrate --bootstrap "$BOOTSTRAP" --domain "$DOMAIN_ID"
```

For either command require exit code 0, the expected `result.action` and
`result.domain`, and `result.completed=true`. On a trusted recovery host,
restore known versions to separate new paths that do not yet exist.
Compare checksums, permissions and hard links.

Only if you need to revert, use the same CLI before any further replica
state change. Rollback requires the `state.v1.json` saved by migration.

```sh
"$OUTPOST" replica-rollback --bootstrap "$BOOTSTRAP" --domain "$DOMAIN_ID"
```

Compare `state.json` byte for byte with the original and repeat the restores
with the previous reader. On refusal or mismatch, leave the worker stopped.
Keep both indexes and the data intact. Never replace the index by hand.

### When a catalog requires a newer reader

A node recognizes the signed envelope of a newer `outpost-generation-N` catalog if it retains the existing format, domain, repository and writer epoch prefix, the final signature field and the signing convention for that version. It verifies the original bytes with the configured writer key and does not interpret the new body. An unrecognized envelope, invalid signature or different scope cannot request an upgrade.

The CLI reports `UPGRADE_REQUIRED` with exit code 5. On a catalog request, the authenticated peer or ingress reports HTTP 422 with a single `Outpost-Catalog-Status: UPGRADE_REQUIRED` header. The worker blocks that replication job without a completion receipt. Other malformed responses cannot signal compatibility.

Keep the volume, signed policy and old reader. Do not initialize the replica, repair the catalog as damaged or run garbage collection. An indexed future catalog stops the old reader from opening that replica. An unindexed future catalog left by an interrupted commit also prevents reclamation. A known older generation can still be recovered directly from its materialized directory with its matching owner kit. Verify the pinned compatible reader on a separate copy before a planned transition. Retry the blocked job explicitly after both sides support the format. This check grants no migration authority.

## Isolated runtime verification

The two recovery readers start with different empty output directories after the source and its store have been removed. The replica reader sees the pinned catalog, its objects, public trust and a recovery-only key. The kit reader sees just the exported kit and that recovery key. The test inspects the image and read-only input mounts for each reader, checks both copies of `sample.txt` against the original 19,456 bytes and SHA-256, and matches the generation to the branch fence. `READER_ISOLATION_PASS` records these checks within the last of the nine installation stages.

Compile the native synthetic fixture with `CGO_ENABLED=0 go test -c -trimpath -o /build/container-fixture.test ./cmd/outpost`. Select separately verified current and previous distributions, then run:

```sh
python3 scripts/check-container.py --root /build/current --manifest-sha256 CURRENT_SELECTED_HASH \
  --previous-root /build/previous --previous-manifest-sha256 PREVIOUS_SELECTED_HASH \
  --fixture-binary /build/container-fixture.test --work /build/new-container-checks
```

The runner requires Linux, BuildKit-enabled Docker with the Buildx plugin, Compose 2.15+ and an explicit non-root filesystem owner. The Dockerfile uses `COPY --chmod`; the legacy builder is insufficient. Verify the selected Docker endpoint and default BuildKit driver before running the check; installing prerequisites must not replace or reconfigure a working daemon. It builds only scratch-based local test images, uses no network or real credentials, and retains its new private fixture directory. Generated keys never enter a published artifact. Ordinary workers mount no recovery keys. Checks cover actual kernel controls, rejected unsafe starts, explicit volume enrollment, cached-policy startup, a distinct old/current image pair, policy update, SIGTERM join, rollback without a format reset, missing/read-only volume refusal, exact encrypted-object preservation and two independent restores after removing the original source cache. Compose expansion verifies all four service profiles without starting them. Only containers created and labeled by the run are removed; no shared cleanup occurs.

The documented previous implementation is commit `7747e0b7fd53b4cb4f78911eeb78053e2c58dad1`. Native CI builds that implementation with the candidate packager, recording the resulting inputs rather than claiming a released older image. The [native workflow](../../.github/workflows/distribution.yml) uses separate amd64 and arm64 machines. Native ARM runners are available for public repositories in the [GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Inspect the actual selected commit's result; workflow existence is not execution evidence.

Cgroup-v1 hosts require an explicitly private cgroup namespace and readable memory, combined memory+swap, CPU quota/period and PID controllers. Missing controllers, ambiguous mounts, host-relative cgroup paths and unlimited settings are rejected. The v1 swap observation is the additional combined memory+swap allowance; it does not claim that the kernel never swaps a physical page. V1 parsing checks are distinct from actual host admission. The candidate never switches a host between cgroup versions or changes kernel boot options. Compose's private namespace setting requires [Compose2.15 or later](https://docs.docker.com/reference/compose-file/services/#cgroup). Controller semantics follow the [kernel memory controller](https://docs.kernel.org/admin-guide/cgroup-v1/memory.html).

The [owner recovery package](owner-recovery-package.md) keeps read-only decryption material, original checkpoint age and selected offline tools in private owner storage. Export, digest-anchored inspection and atomic extraction leave signing authority out of the package. Selected-file and complete-replica recovery have separate small process checks; key lifecycle and full-scale acceptance remain open.

Native CI also runs the selected distribution's `restore-external` against isolated read-only S3-compatible and WebDAV fixtures. It verifies complete and selected recovery after the source paths become unavailable. [Independent external recovery](external-upload.md#independent-external-recovery).

## Downloadable CI candidates

For AT-33 the native jobs on amd64 and arm64 interrupt index migration
before and after the switch. Before publication the old state must survive.
After publication the retry checks both versions and rejects missing
historical data. The same jobs exercise an HTTPS API consumer with different
roles and CLI configuration signing with a Unicode path. The signing test
also checks that a second request preserves the existing file. Each job
requires all six tests and ten named subtests to pass without skips.

The file recovery test creates two signed generations with an older embedded
index, then removes the original files and their source store. After a crash
on either side of the index switch, it retries migration and checks the pin
on the older generation. It exports both versions from the reopened replica
and restores their bytes, hard links and permissions without the signing key.
Rollback must reproduce the original index byte for byte. This test recreates
the old layout locally. The supported release pair still needs its own run.

A second test builds the original generation libraries from `bf62710` and
the last revision before the switch to a separate index, `9087064`. Both
use the same v1 layout. A test adapter creates two versions with the old
writer and deletes the source. For each writer, the test interrupts migration
before and after the switch in separate directories. The current reader
must restore both versions. After rollback, the historical reader must do
the same. The job records the full revisions and SHA-256 digests of the
adapter and executables. The release package excludes these test programs.
Release support has a separate compatibility policy.

`TestSelectedCLIResumesHistoricalMigration` uses both historical adapters
(`bf62710` and `9087064`). It sends `SIGKILL` to the library test process in
separate runs just before the switch and immediately after the new index
is durable. The downloaded CLI resumes the migration and performs the
rollback. The test checks both versions of `input.bin` and its hard link
`alias.bin` after migration and again with the historical reader after
rollback. These revisions exercise the old format without defining a
supported release range.

For AT-33 and AT-34 the native job also checks a complete replica from the
previous development baseline `7747e0b`. Its source and worker processes use
mutual TLS over loopback. They publish one generation and a signed checkpoint.
After stopping the writer and removing its private directory, the test gives the
downloaded CLI only the replica, public trust settings and a recovery key.
It checks the generation, sequence, file count and all 19,456 bytes. Both
executables must match their build manifests. This checks one predecessor on
each architecture. A release must separately identify its oldest supported
version and exercise the full migration path.

The next native test, `TestPriorOfflineHolderCatchesUpWithSelectedCLI`, starts both workers on the same baseline. B pulls the first generation, then stops while A accepts the second. B reopens its enrolled volume with the downloaded executable and the cached rule. After catch-up B restarts with A offline. Both completed receipts and their attempt counts must survive. With private state removed, each CLI restores both versions from B's immutable catalogs and objects. This covers a compatible format on amd64 and arm64. Schema migration requires a separate check.

For a first installation from a downloaded candidate, follow [worker preparation](worker-install.md#prepare-the-worker-image-and-directories). Pin the candidate digest and data filesystem ID. The preview binds the destinations, both parent directories, local daemon socket, account and architecture. Approval builds from the verified native binaries, recipe and licenses. Only after inspecting the image does the installer create the two directories. Enrollment checks the filesystem again and requires its own approved plan. The native job uses that image and those directories to exercise registration, a stopped installation and a separate cached startup.

The `outpost-ci-candidate-3` inventory retains the v2 materials and adds nine private console files under `roles/`. It binds their lengths and SHA-256 digests to the selected commit. Packaging and verification both compare the scripts with the source inventory used to build the binaries. V3 verification returns `roleScriptSHA256`. Older inventories reject these extra files. [Staging the consoles](worker-install.md#private-role-files) requires v3. The CycloneDX records describe Go binaries. Select and verify the host Python runtime and its container image separately.

Format `outpost-ci-candidate-2` includes `install/bootstrap-worker.py` and `notes/{en,ru}/worker-install.md` in the selected inventory. See [first worker installation](worker-install.md). The native check reads the script once from the verified download, compares its SHA-256 with the selected manifest and runs those same bytes for preview, application and refusal checks. An ordinary local build can use the checkout script. Its receipt identifies the checkout and cannot satisfy downloaded installation. Format 1 remains readable for historical verification only.

A successful native distribution job preserves one allowlisted candidate for seven days. Its artifact name binds the source commit, native architecture, Actions run and attempt. Both architectures have separate native execution evidence. The candidate contains the exact distribution, checksums/licenses, binary-bound CycloneDX files, both language versions of the candidate release notes and `candidate.json`. It includes no fixture data, recovery keys or owner journals. A candidate is not a GitHub Release or an accepted production deployment.

To verify the complete v3 or v2 ZIP, independently select the commit and a successful native job. Keep both JSON files outside the archive.

1. Save only the JSON after `CANDIDATE_SELECTION` in the job log as `selection.json`. The job summary contains the same JSON block. Keep all fields, including `format`, `kind`, `repository`, `commit`, `runId`, `runAttempt`, `nativeArchitecture`, `artifactId` and `artifactURL`. The three SHA-256 values bind the ZIP (`artifactSHA256`), its inner tar archive (`archiveSHA256`) and the candidate manifest (`manifestSHA256`).
2. Save the authenticated Actions API response for `GET /repos/{owner}/{repo}/actions/artifacts/{artifact_id}` as `metadata.json`. Use the selected `artifactId`. Download the same endpoint with `/zip` appended and keep the original bytes as `candidate.zip`.

Transfer all three files to an isolated Linux host. Run the verifier from a separately trusted checkout of the selected commit. Choose a new absolute path for `work` under an existing directory without symbolic links. The verifier creates `work`.

```sh
work=/verification/candidate-check-01
python3 -I -B scripts/check-downloaded-install.py --verify-only \
  --selection /downloads/selection.json --metadata /downloads/metadata.json \
  --artifact /downloads/candidate.zip --work "$work"
```

On success, `DOWNLOADED_CANDIDATE_VERIFIED` reports `state=VERIFIED_CANDIDATE_BYTES` and `runtimeAcceptance=false`. The verified files are in `$work/selected`. This check runs no programs from the archive and needs neither Docker nor a previous package. The host architecture may differ from the selected architecture.

To check the inner tar archive separately, use the same trusted checkout and the independently recorded manifest digest.

```sh
python3 scripts/verify-candidate-release.py \
  --archive /downloads/outpost-candidate-amd64.tar.gz --output /verification/new-candidate \
  --sha256 INDEPENDENT_CANDIDATE_MANIFEST_SHA256 --repository OWNER/REPOSITORY \
  --commit SELECTED_COMMIT --run-id SELECTED_RUN --run-attempt SELECTED_ATTEMPT \
  --native-architecture amd64
```

The bounded extractor accepts USTAR regular files only. It rejects links, traversal, duplicate/special headers, excess members/bytes, wrong provenance, missing files, changed binaries and a mismatching SBOM. Existing output paths are never overwritten. A failed attempt may leave its new private output directory for inspection; repeat into a different new directory. `VERIFIED_CANDIDATE_BYTES` certifies the selected bytes, not installation or backup health. Run the installation/upgrade and independent recovery procedures using those exact verified bytes before accepting that stage.

The browser job separately preserves five synthetic screenshots and a sanitized source-bound report. Fixture certificates, `ready.json`, raw logs, local browser storage and raw axe DOM/URL data are excluded. Automated PASS and manual visual/keyboard acceptance remain distinct. See the [candidate notes](release-notes.md).

The [candidate receipt](../ci-candidate-evidence.json) now records actual artifacts from commit `f2f332121efa9cf07af9fd9861afb4f63c7744f3`, with all six required CI jobs successful. Both native archives and the browser archive were downloaded and independently verified. The downloaded amd64 reader restored both 128 MiB versions and attributes in fresh offline containers from immutable objects/catalogs without a state index or original source/runtime. The old owner kit keeps its original tool manifest; the new reader has a separate CI selection. Scoped visual review covered the English desktop viewport, Russian 375px page and 200% text page. Manual keyboard, assistive technology, physical cold boot, full-scale ingress and whole-product acceptance remain separate.

## Downloaded-candidate installation evidence

`test_current_clean_installation` (AT-25/34) adds an eighth check on a second empty volume. The current image probes and enrolls that volume, initializes its worker with enforced isolation and accepts the signed profile. A second initialization must fail with `VOLUME_UNAVAILABLE` and exit code 5 while preserving the original files, marker and metadata. A new process then has to admit revision 1, report `ACTIVE` for the expected node and stop cleanly. The harness writes `clean-status.json` and the `current_clean_installation` result in `receipt.json`.

The original upgrade and rollback sequence uses a different fixture. Earlier seven-check receipts only cover their recorded versions and checks. A new worker process does not test a host reboot.

The ninth check, `test_branch_state_requires_current_reader` (AT-33/34), follows a successful rollback on the same volume. A second signed catalog with the same sequence makes the current fixture move the local replica index from state 2 to state 6. The pinned earlier worker must then refuse to start with `UNAVAILABLE` (exit 7). The check compares names, modes, inode numbers, change times and hashes across the replica, excluding the separate worker status directory. The current image must start with cached policy 2, report the recorded conflict and restore the original complete file. Preserve `fork-receipt.json`, `branch-status.json`, `receipt.json` and the independent recovery digest. For rollback after this transition, use a separate pre-upgrade copy.

The [downloaded installation receipt](../downloaded-install-evidence.json) records real Actions candidates: previous `f2f3321` and current `0ad4d17`. Independent job/API, ZIP, archive, manifest, SBOM and binary checks precede execution. On the recorded amd64 HDD fixture all seven existing container scenarios pass: enforced isolation, unsafe-start refusal, volume enrollment, cached startup, policy update, upgrade, SIGTERM, rollback, missing/read-only volume refusal and independent replica/kit recovery after removing the source cache. Worker binaries come from the downloaded candidates; only the private synthetic helper is compiled separately. All 23 owned test containers are removed, while images and fixture evidence are retained.

This is a 19 KiB synthetic installation/recovery case. Nine cgroup peaks were observed and fourteen short-lived peaks remain unknown; it does not replace the independent 128 MiB downloaded-reader or 100 GiB acceptance. Both architectures pass native CI, but HDD execution here is amd64 only. Cold host boot, actual infrastructure/endpoint admission and full-product acceptance remain open. The receipt retains both prerequisite/observer failures; no Dockerfile permissions, test thresholds or scanner rules were weakened.

The [current component receipt](component-acceptance.md) additionally records the separately selected 8c/9f, 9f/e9 and e9/f2 installation/upgrade/rollback runs, with exact hashes and explicit partial cgroup observations. It supersedes no historical receipt and does not establish cold-host or full-product acceptance.

## Native check of the uploaded ZIP

After the initial installation check, each native job keeps the selection record outside the uploaded archive. The download step uses read-only Actions access. It fetches the metadata and the ZIP by the artifact ID emitted by the upload. A separate step without the API token runs `scripts/check-downloaded-install.py`. It matches the run, attempt, commit, architecture, name, size and digest to the selection, accepts one regular archive with the expected name and checks that archive's own SHA-256. It verifies the candidate, distribution, SBOM, licenses and release notes before starting the downloaded binaries on a new fixture.

On success the job prints `DOWNLOADED_CANDIDATE_PASS`. Compare its artifact ID and digests with `CANDIDATE_SELECTION` from the same job. Keep both records for each architecture. The report includes both image IDs, the earlier reader's exit code, the nine checks, the receipt digest and the restored file digest and size. The earlier image in this job comes from the pinned source baseline. The downloaded image is the current one. This evidence covers synthetic isolated volumes and leaves host boot order, operator checks and deployment open.
