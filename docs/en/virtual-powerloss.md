# Guest-kernel power loss and volume ordering

[Русский](../ru/virtual-powerloss.md)

The opt-in VM fixture distinguishes loss of a guest's whole kernel and volatile filesystem state from killing an Outpost process. It runs inside an admitted resource container. It never reboots the host, attaches a host block device, installs a host package or joins a network.

## Inputs and admission

Build the helper in the authorized build environment:

```sh
CGO_ENABLED=0 go test -c -o /approved-output/worker-vm.test ./internal/worker
```

Ordinary tests skip `TestVMKernelFixture`. Execution requires an explicit guest environment flag, root inside the guest and an exact `outpost_vm_fixture=1` kernel argument. The outer controller remains non-root with no capabilities, no-new-privileges, seccomp, a read-only root, loopback only, no KVM and enforced cgroup limits: at most one CPU, 768 MiB, no swap and 128 PIDs.

Supply QEMU, a Linux kernel and matching dependency-ordered virtio/ext4 modules, static BusyBox, filesystem utilities and an independently selected `outpost`/`outpost-kit` pair. Pin provenance, versions and hashes before execution. These are test dependencies, not bundled product binaries. Never copy a host initramfs or host configuration; they can contain credentials.

Run only inside the admitted container:

```sh
python3 scripts/check-vm-powerloss.py --config PRIVATE_CONFIG
```

The owner-controlled JSON contains `schemaVersion: 1`; a new absolute `workspace`; six `inputs` entries named `qemu`, `kernel`, `helper`, `busybox`, `outpost` and `outpost-kit`, each with `path`/`sha256`; ordered `modules` with the same fields; `bios`/`biosSHA256`, `qemuData`, `libraryPath`, `mke2fs` and `debugfs`; and the source and independent CLI selection for reporting. These local inputs are not shared job arguments.

The controller creates one new 2 GiB regular raw file and formats only that file. It refuses existing output. Initial admission requires more than 20 percent of the volume free plus 4976 MiB, rounded up per file to the filesystem block size. This covers the 2048 MiB disk, 1024 MiB of scratch space and 14 retained boot images and logs of at most 128 and 8 MiB each. Formatting preserves the allocation. Each boot checks the remaining budget again. Writes stop before exceeding the file limits, including the gzip trailer. This check cannot reserve space against other writers. Devices, existing images and live backup datasets cannot be formatting targets. Resource, log and phase limits remain enforced.

## Crash and recovery

Four encrypted fixtures retain two 2 MiB versions each, Unicode paths, mode and a hardlink alias. Original plaintext and source caches are removed before the fault sequence. The receiver gets generation verification authority; retirement uses a separately signed maintenance permit.

Only the controller's own QEMU process is terminated at `object-durable`, `before-complete`, `state-durable` and `retirement-durable`. The next boot uses the same virtual data filesystem. A file written without fsync after the boundary must disappear, establishing actual loss of volatile guest state. Incomplete reception preserves the earlier complete generation; durable publication survives. Maintenance resumes its recorded operation, preserving the latest complete view and the separately exported old file kit.

The selected standalone CLIs restore both versions. Every byte is checked against the pre-recorded SHA256, together with mode, Unicode path and hardlink identity. The receiving process has ended before recovery material is used.

Five further boots check an absent disk, a wrong filesystem, a read-only disk, delayed mount followed by initialization, and a later correctly mounted identity. The real CLI must return `VOLUME_UNAVAILABLE` with exit code 5 for unavailable storage and create no fallback state. A direct volume-guard assertion attributes refusal to storage admission. Correct storage must preserve the enrolled identity.

## Interpretation

Keep [vm_evidence.py](../../scripts/vm_evidence.py) beside the controller. Use standard Python with assertions enabled for the controller. Preserve the raw serial logs privately. The summary records the SHA-256 of the validator, each log and each initramfs. The guest must actually run `TestVMKernelFixture`. A successful boot without the test, a skipped test, repeated markers, a wrong cut point or a truncated event fails verification.

During early boot the PC guest can derive its delay loop from its timer and report that extended PCI configuration is unavailable on its ACPI bridge. The validator recognizes each timestamped kernel line at most once before the first fixture event. A modified line, a duplicate or the same message after the fixture starts still fails. Hashes cover the complete original bytes including these diagnostics.

For a cut, the controller kills only its guest process after the exact ready line and checks the signal exit. The ready line must end the cut transcript. Any bytes after its line ending invalidate that cut. Each recovery boot must show two distinct 2 MiB restorations with a hardlink and mode 0640, the expected lost-write control and a pass for that point. A delayed volume must first be refused and then initialized in a second test execution during the same boot. The native CI jobs exercise the parser on synthetic transcripts under standard and optimized Python. A historical marker summary cannot be rechecked without its original logs.

The guest uses ext4 with a 60-second periodic commit interval; explicit fsync remains required. QEMU uses a regular raw file with `cache=directsync`. [QEMU invocation](https://www.qemu.org/docs/master/system/invocation.html) documents accelerator/cache controls; its [block-driver reference](https://www.qemu.org/docs/master/system/qemu-block-drivers.html) describes raw images. The backing host stays alive. This does not certify physical controller caches, host power loss, actual disk unlocking or another hardware failure domain.

Evidence must identify the helper tree/binary, controller hash, selected CLI revision, kernel/modules, tool packages, resource observations, individual phase logs and failed controls. A skipped Go test, successful boot or source symbol is not acceptance. This bounded corpus does not replace 100 GiB, asymmetric ingress, cloud throughput or real profile gates.

The [recorded bounded run](../vm-powerloss-evidence.json) passed all 14 phases: setup, four cuts with four recovery boots, and five volume-ordering boots. Peak memory was 609,734,656 bytes under a 768 MiB cap, with zero swap or OOM events. Failed observer controls are retained with their causes. These measurements certify only the scope described above.

## Separate disposable storage checks

[check-guest-storage.py](../../scripts/check-guest-storage.py) runs one experimental profile per invocation. For each profile use a fresh, isolated Linux amd64 container under the limits above with Python assertions enabled. QEMU uses single-threaded TCG, one vCPU, 384 MiB and no network. Never run the guest `/init` scripts on the host, install host packages, attach devices or existing images, supply real keys or change infrastructure.

### Prepare one profile

Set `outputParent` to a separate temporary directory per run. It needs an absolute path, controller ownership, mode `0700` and more than 20 percent of the filesystem plus 4 GiB free. The controller creates a fresh `guest-btrfs`, `guest-btrfs-lifecycle`, `guest-btrfs-pressure` or `guest-unlock` directory and a 2 GiB raw data file. Only the two unlock boots share disk images.

Use only the fields listed here in the private JSON (up to 256 KiB). Set `schema` to 1, `mode` to the profile name, `outputParent` as above and `commit` to the exact helper and CLI revision (40 lowercase hex digits). Each file reference contains only `path` (absolute, regular, no symlinks, 1 byte to 160 MiB) and `sha256` (64 lowercase hex digits).

- Supply `qemu`, `kernel` and `bios` file references. `firmwareDir` must contain exactly `linuxboot.bin`, `linuxboot_dma.bin` and `kvmvapic.bin`. Map these names to their file references in `roms`.
- In `modules` list 1 to 64 uniquely named `.ko` file references in dependency order. Include kernel-matched virtio, filesystem and encryption dependencies for the profile. In `libraries` map 1 to 80 guest destinations under `lib/x86_64-linux-gnu/` or at `lib64/ld-linux-x86-64.so.2` to file references. Guest tools, modules and libraries must total less than 128 MiB.
- Map exactly the following names to file references in `tools`. For `btrfs` use `busybox`, `capture.test` from `./internal/capture`, `btrfs` and `mkfs.btrfs`. For `btrfs-pressure` use `busybox`, `sourceagent.test` from `./internal/sourceagent`, `btrfs` and `mkfs.btrfs`. For `btrfs-lifecycle` use the four `btrfs` inputs plus `sourceagent.test` from `./internal/sourceagent`, `outpost` and the [guest-only launcher](../../scripts/testdata/btrfs-user/main.go) as `guest-user`. Build the Go programs for Linux amd64 with `CGO_ENABLED=0` and `-trimpath`. Use `go test -c` for the two test executables and `go build` for `./cmd/outpost` and `./scripts/testdata/btrfs-user`. For `unlock` use `busybox`, `worker.test` from `./internal/worker`, `outpost`, `mke2fs` and `cryptsetup`.

Check SHA-256 against independent pins for the configuration, scripts and every input, including firmware, loaders and libraries. Keep inputs read-only. The controller checks file references but only validates directory paths in `qemuLibraryDirs` (1 to 4 directories). Verify the QEMU loader and resolved dependencies separately. Set `PRIVATE_CONFIG` to the absolute JSON path and `CONFIG_SHA256` to its approved digest.

```sh
python3 scripts/check-guest-storage.py --config "$PRIVATE_CONFIG" \
  --config-sha256 "$CONFIG_SHA256" --allow-disposable-guest
```

### Read the result

- `btrfs` runs `TestNativeBtrfsMeasuredBudgetAndReplay` with a 64 MiB source qgroup limit and matching snapshot budget. Expect `ADMISSIBLE`, one signed export, then `SNAPSHOT_LIMIT` despite a free count slot. A second allocation must fail and replay must reuse the first snapshot and identical signed manifest.
- For all four `btrfs-pressure` samples the recorded free space must cover the growth reserve plus the 16 MiB minimum configured in the guest. The verifier accepts exactly this total and rejects even a one-byte shortfall.
- `btrfs-pressure` runs `TestBtrfsReceiverOutageRetainsMeasuredSnapshot` as root inside a separate disposable guest. Only the guest loopback is available. The sole receiver returns HTTP 503 after the file receipt. While the snapshot is held, the test rewrites 2 MiB in the live subvolume and checks that exclusive usage grows by at least that amount. The 64 MiB snapshot budget blocks a second operation with a count slot still available. After reopening the source and retrying through the outage, the test brings the receiver back, restores the original file from the replica and checks disposal using the matching ticket. This profile requires quotas. Use the separate lifecycle profile for unprivileged source checks.
- `btrfs-lifecycle` starts with a new image. The producer uses the CLI to reuse a read-only snapshot and checks the retained-count limit and authorized disposal. In the same guest two source tests run as UID and GID 65534 over loopback. The first restores two generations after denying access to the snapshot directory. The second checks a release ticket under an execution lease and reopens the source after interruption. Expect all three test results in order under one boot ID. The guest has no external network interface.
- `unlock-enroll` creates a guest-only [LUKS2 volume](https://manpages.debian.org/trixie/cryptsetup-bin/cryptsetup-luksFormat.8.en.html) and initializes the worker on mounted ext4. A separate 64 MiB identity image holds the disposable key. `unlock-cold` boots a new kernel with that image read-only. `TestVMUnlockFixture` requires CLI refusal without fallback state while locked and again after [unlocking](https://manpages.debian.org/trixie/cryptsetup-bin/cryptsetup-open.8.en.html) before mount. After mount the enrolled identity must match.

Require `GUEST_STORAGE_PASS` for the selected mode and `summary.json` in format `outpost-guest-storage-1`. Match the configuration digest, revision, distinct boot IDs, test order, exit codes, log and initramfs hashes and cgroup observations. Each boot has a 720-second console deadline and an 8 MiB log limit. Skips, failed controls, incomplete output, swap use or OOM invalidate the run. Keep logs and images private. The earlier 14-phase receipt covers neither profile. These checks cannot establish physical-host boot, production unlocking, sustained snapshot growth or site admission.
