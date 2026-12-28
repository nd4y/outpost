#!/usr/bin/env python3
"""Run three native Go fixtures in disposable journal and volume filesystems on CI."""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("outpost_verify", Path(__file__).with_name("verify-release.py"))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
disk_spec = importlib.util.spec_from_file_location("capacity_volumes", Path(__file__).with_name("capacity_volumes.py"))
disks = importlib.util.module_from_spec(disk_spec)
disk_spec.loader.exec_module(disks)

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
LABEL = "org.outpost.capacity-fixture"
REVISION = "org.opencontainers.image.revision"
MEMORY = 768 << 20
FIXTURES = (
    ("peer", "TestPeerCompleteJournalFullTmpfsReopensWithoutFalseAck",
     "OUTPOST_PEER_ACK_TMPFS=1", (("/outpost-ack-fixture", 1),)),
    ("telemetry", "TestTelemetryFullTmpfsReopensWithoutFalseAck",
     "OUTPOST_TELEMETRY_TMPFS=1", (("/outpost-telemetry-fixture", 1),)),
    ("volume", "TestFencedVolumeRetiresBeforeActivationAndPreservesCopy",
     "OUTPOST_FENCED_VOLUME_FIXTURE=/fixture", ()),
)
TMPFS_REFUSAL = "TestFencedVolumeRejectsTmpfsBeforeEnrollment"
ENTRYPOINT = "/outpost-test/fixture.test"
# Match fixed signatures only. Container diagnostics may contain hosts,
# filesystem paths, argument strings and values supplied by the caller.
START_FAILURES = (
    ("TMPFS_OPTION", ("invalid tmpfs option", "invalid argument for tmpfs")),
    ("MOUNT_PERMISSION", ("mount through procfd", "permission denied while mounting")),
    ("MOUNT_TMPFS", ("mount tmpfs", "mounting \"tmpfs\"", "fstype: tmpfs", "fs type: tmpfs")),
    ("USER", ("unable to find user", "unable to find group", "invalid user")),
    ("LOG_DRIVER", ("logging driver", "failed to initialize logging")),
    ("DENIED", ("permission denied", "operation not permitted")),
    ("EXEC_FORMAT", ("exec format error", "executable file not found")),
    ("MISSING", ("no such file or directory", "does not exist")),
    ("READ_ONLY", ("read-only file system",)),
    ("MOUNT", ("error mounting", "mount destination", "mount point", "invalid mount")),
    ("LIMIT", ("cgroup", "pids limit", "resource limit", "cannot allocate memory")),
    ("OCI_RUNTIME", ("oci runtime", "failed to create task")),
    ("INVALID", ("invalid argument", "invalid option")),
)
TEST_SOURCES = {
    "peer": ("ack_capacity_linux_test.go", "peer_linux_test.go"),
    "telemetry": ("outbox_space_linux_test.go",),
    "volume": ("transition_linux_test.go", "tmpfs_linux_test.go"),
}
FAILURE_CLASSES = (
    ("TEST_TIMEOUT", (b"test timed out after", b"context deadline exceeded")),
    ("PANIC", (b"panic:", b"fatal error:")),
    ("SKIP", (b"--- SKIP:",)),
    ("MOUNT_PERMISSIONS", (b"isolated non-root journal fixture required", b"non-root telemetry test user")),
    ("MOUNT_FLAGS", (b"expected a restricted private tmpfs", b"missing telemetry mount restriction")),
    ("MOUNT_GEOMETRY", (b"empty 1 MiB journal fixture", b"empty private 1 MiB tmpfs",
                        b"dedicated tmpfs root", b"nonempty or ambiguous telemetry mount")),
    ("ENOSPC", (b"no space left on device",)),
    ("PERMISSION", (b"permission denied", b"operation not permitted")),
    ("READ_ONLY", (b"read-only file system",)),
    ("UNSUPPORTED", (b"operation not supported", b"function not implemented")),
    ("SEED_STORE", (b"prepare source store:",)),
    ("SEED_DIRECTORY", (b"create replica root:",)),
    ("SEED_REPLICA", (b"initialize private replica:",)),
    ("SEED_CAPTURE", (b"capture checkpoint:",)),
    ("SEED_SEAL", (b"seal checkpoint:",)),
    ("SEED_RECOVERY", (b"recover checkpoint:",)),
    ("MISSING_PATH", (b"no such file or directory",)),
    ("FILESYSTEM_BOUNDARY", (b"local filesystem boundary rejected", b"outside admitted")),
    ("JOURNAL_COMMIT", (b"want one HTTP 507 at receipt commit", b"failed journal commit acknowledged")),
    ("SPACE_RECOVERY", (b"space recovery were not observed", b"telemetry reservation was not fully released",
                        b"expected kernel ENOSPC", b"could not fill the isolated telemetry filesystem")),
    ("VOLUME_UNAVAILABLE", (b"required runtime volume unavailable",)),
    ("CAPACITY", (b"capacity reservation denied", b"telemetry capacity reached")),
    ("PEER", (b"invalid peer protocol response", b"peer operation denied", b"peer unavailable")),
    ("FILE_KIT", (b"invalid or unsupported file kit",)),
    ("ASSERTION", (b"--- FAIL:",)),
)


def command(args, timeout=15, env=None):
    try:
        result = subprocess.run(args, cwd=ROOT, timeout=timeout, env=env, capture_output=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{args[0]} exceeded {timeout} seconds") from None
    if result.returncode or result.stderr:
        # Never publish a failed fixture's paths, test log or command arguments.
        raise RuntimeError(f"{args[0]} failed or emitted diagnostics (exit={result.returncode})")
    return result.stdout


def selected_image(args):
    if (platform.system() != "Linux" or os.geteuid() == 0
            or {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) != args.architecture):
        raise ValueError("native non-root Linux runner required")
    if (not re.fullmatch("[0-9a-f]{40}", args.source_commit)
            or command(["git", "rev-parse", "--verify", "HEAD"]).decode().strip() != args.source_commit):
        raise ValueError("unexpected source checkout")
    with verifier.regular(args.image_record, 1 << 20) as stream:
        record = json.load(stream, object_pairs_hook=verifier.unique)
    image = record["id"]
    if (not re.fullmatch("sha256:[0-9a-f]{64}", image) or record["architecture"] != args.architecture
            or record["config"]["Labels"].get(REVISION) != args.source_commit):
        raise ValueError("unexpected native image record")
    info, = json.loads(command([*DOCKER, "image", "inspect", image]))
    if (info["Id"] != image or info["Os"] != "linux" or info["Architecture"] != args.architecture
            or info["Config"]["Labels"] != record["config"]["Labels"] or info["Config"].get("Volumes")):
        raise ValueError("local image differs from the native installation check")
    return image


def require_pass(package, test, output):
    # These tests have no subtests. Telemetry also reports its exact
    # durable retry and restore counts. Reject extra lines, skips and truncation.
    name = re.escape(test.encode("ascii"))
    evidence = b""
    if package == "telemetry":
        evidence = (rb" +outbox_space_linux_test\.go:[1-9][0-9]*: TELEMETRY_TMPFS_ENOSPC_PASS "
                    rb"writeFailures=3 reopens=3 cursor=2 pending=0 accepted=2 unchangedRetry=true "
                    rb"independentRestores=3\n")
    pattern = (rb"=== RUN   " + name + rb"\n" + evidence
               + rb"--- PASS: " + name + rb" \([0-9]+\.[0-9]+s\)\n")
    if package == "volume":
        # Require a positive migration and a refusal of the adjacent tmpfs.
        # Go may list the two top-level test functions in either order.
        refuse = TMPFS_REFUSAL.encode("ascii")
        negative = rb"=== RUN   " + refuse + rb"\n--- PASS: " + refuse + rb" \([0-9]+\.[0-9]+s\)\n"
        pattern = rb"(?:" + pattern + negative + rb"|" + negative + pattern + rb")"
    if not re.fullmatch(pattern + rb"PASS\n", output):
        raise ValueError(f"{test} missing exact successful execution proof")


def failure_details(package, state, docker_exit, stdout, stderr):
    # No paths, assertion contents, stack traces or daemon errors leave the runner.
    output = stdout[:65536] + b"\n" + stderr[:65536]
    source = None
    for match in re.finditer(rb"(?m)^[ \t]+([a-z_]+_test\.go):([1-9][0-9]{0,5}): ", output):
        name = match[1].decode("ascii")
        if name in TEST_SOURCES[package]:
            source = name + ":" + match[2].decode("ascii")
            break
    if state["OOMKilled"]:
        reason = "OOM"
    elif docker_exit is None:
        reason = "ATTACH_TIMEOUT"
    elif state["Status"] != "exited" or state["Error"]:
        diagnostics = (str(state.get("Error", ""))[:8192] + "\n"
                       + stderr[:8192].decode("utf-8", "replace")).lower()
        reason = "START_" + next((name for name, tokens in START_FAILURES
                                  if any(t in diagnostics for t in tokens)), "OTHER")
    else:
        default = "EXIT" if docker_exit or state["ExitCode"] else "STDERR" if stderr else "TRANSCRIPT"
        reason = next((name for name, tokens in FAILURE_CLASSES if any(t in output for t in tokens)), default)
    return {"class": reason, "source": source, "dockerExit": docker_exit,
            "exit": state["ExitCode"] if state["Status"] == "exited" else None, "oom": state["OOMKilled"]}


def check_binds(mounts, executable, volumes):
    expected = {"/outpost-test": (str(executable), False)}
    if volumes and set(volumes) != {"/fixture/" + name for name in disks.NAMES}:
        raise ValueError("unexpected set of volume fixtures")
    expected.update({dst: (str(src), True) for dst, src in volumes.items()})
    for mount in mounts:
        if mount["Type"] == "tmpfs":
            continue
        if (mount["Type"] != "bind" or type(mount["RW"]) is not bool
                or expected.pop(mount["Destination"], None) != (mount["Source"], mount["RW"])):
            raise ValueError("unexpected bind mount")
    if expected:
        raise ValueError("missing bind mount")


def check_isolation(info, image, binary, volumes, user):
    host = info["HostConfig"]
    expected = {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                "Memory": MEMORY, "MemorySwap": MEMORY, "NanoCpus": 1_000_000_000, "PidsLimit": 128}
    if (info["Image"] != image or info["Config"]["User"] != user
            or any(host.get(k) != v for k, v in expected.items())
            or host.get("Devices") or host.get("PortBindings") or host.get("CapAdd") or host["CapDrop"] != ["ALL"]
            or not any(option in ("no-new-privileges", "no-new-privileges:true", "no-new-privileges=true")
                       for option in host["SecurityOpt"])):
        raise ValueError("unexpected fixture limits or privileges")
    check_binds(info["Mounts"], binary.parent, volumes)
    if (info["Config"]["Entrypoint"] != [ENTRYPOINT]
            or list(binary.parent.iterdir()) != [binary] or binary.resolve(strict=True) != binary
            or binary.parent.stat().st_mode & 0o7777 != 0o755 or binary.stat().st_mode & 0o7777 != 0o555):
        raise ValueError("unexpected fixture mount")


def check_fixture(args, image, ordinal, package, test, opt_in, mounts):
    folder = args.work / package
    folder.mkdir(mode=0o700)
    executable = folder / "bin"
    executable.mkdir(mode=0o700)
    binary = executable / "fixture.test"
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOPROXY="off", TMPDIR=str(folder))
    command(["go", "test", "-mod=readonly", "-p=1", "-c", "-trimpath", "-o", str(binary),
             "./internal/" + package], timeout=90, env=env)
    binary.chmod(0o555)
    executable.chmod(0o755)
    verifier.builder.verify_elf(binary, args.architecture)
    digest = verifier.measure(binary)["sha256"]
    with (disks.volumes(folder) if package == "volume" else nullcontext({})) as volumes:
        return execute(image, ordinal, package, test, opt_in, mounts, binary, digest, volumes)


def execute(image, ordinal, package, test, opt_in, mounts, binary, digest, volumes):
    executable = binary.parent
    user = f"{os.geteuid()}:{os.getegid()}" if volumes else "1001:1001"
    uid, gid = user.split(":")
    token = uuid.uuid4().hex
    options = [
        "create", "--pull=never", "--label", LABEL + "=" + token, "--network=none",
        "--user=" + user, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--cpus=1", "--memory=" + str(MEMORY), "--memory-swap=" + str(MEMORY), "--pids-limit=128",
        "--cgroupns=private", "--log-driver=local", "--log-opt=max-size=1m", "--log-opt=max-file=2",
        "--mount", f"type=bind,src={executable},dst=/outpost-test,readonly", "--entrypoint=" + ENTRYPOINT,
        "--env=TMPDIR=/tmp", "--env=OUTPOST_TEST_ROOT=/tmp", "--env=GOMAXPROCS=1", "--env=" + opt_in,
    ]
    names = test
    if volumes:
        names = "(" + test + "|" + TMPFS_REFUSAL + ")"
        for dst, src in volumes.items():
            options += ["--mount", f"type=bind,src={src},dst={dst},bind-propagation=rprivate"]
    for path, mib in (("/tmp", 64), *mounts):
        options += ["--tmpfs", f"{path}:rw,nosuid,nodev,noexec,size={mib << 20},mode=0700,uid={uid},gid={gid}"]
    # Docker can create a container and still warn that a limit is unavailable.
    # Keep its ID for cleanup and refuse to start it in that case.
    created = subprocess.run([*DOCKER, *options, image, "-test.v", "-test.count=1", "-test.timeout=45s",
                              "-test.run=^" + names + "$"], cwd=ROOT, timeout=15, capture_output=True)
    container = created.stdout.decode().strip()
    if not re.fullmatch("[0-9a-f]{64}", container):
        raise ValueError("missing fixture container ID")
    info, = json.loads(command([*DOCKER, "container", "inspect", container]))
    if info["Id"] != container or info["Config"]["Labels"].get(LABEL) != token:
        raise ValueError("cannot establish ownership of fixture container")
    try:
        if created.returncode or created.stderr:
            raise RuntimeError(f"{test} could not create a cleanly isolated container")
        check_isolation(info, image, binary, volumes, user)
        start = time.monotonic_ns()
        try:
            run = subprocess.run([*DOCKER, "start", "--attach", container], cwd=ROOT, timeout=55, capture_output=True)
            docker_exit, stdout, stderr = run.returncode, run.stdout, run.stderr
        except subprocess.TimeoutExpired as exc:
            docker_exit, stdout, stderr = None, exc.stdout or b"", exc.stderr or b""
        elapsed = (time.monotonic_ns() - start + 999_999) // 1_000_000
        stopped, = json.loads(command([*DOCKER, "container", "inspect", container]))
        state = stopped["State"]
        if (stopped["Id"] != container or stopped["Config"]["Labels"].get(LABEL) != token
                or type(state["ExitCode"]) is not int or type(state["OOMKilled"]) is not bool):
            raise ValueError("unverified fixture container state")
        if verifier.measure(binary)["sha256"] != digest:
            raise ValueError("fixture binary changed during execution")
        clean = (docker_exit == 0 and not stderr and state["Status"] == "exited"
                 and state["ExitCode"] == 0 and not state["OOMKilled"] and not state["Error"])
        if clean:
            try:
                require_pass(package, test, stdout)
            except ValueError:
                clean = False
        result = {"ordinal": ordinal, "test": test, "status": "PASS" if clean else "FAIL",
                  "elapsedMS": elapsed, "binarySHA256": digest}
        if clean and volumes:
            result.update(filesystem="ext4", independentMounts=len(volumes), refusedTmpfs=TMPFS_REFUSAL)
        if not clean:
            result.update(failure_details(package, state, docker_exit, stdout, stderr))
    finally:
        command([*DOCKER, "rm", "--force", container])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-record", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--architecture", required=True, choices=["amd64", "arm64"])
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    if (not args.work.is_absolute() or args.work.resolve() != args.work
            or any(c in str(args.work) for c in ',\"\r\n')):
        raise ValueError("absolute new fixture directory with a real parent required")
    image = selected_image(args)
    args.work.mkdir(mode=0o700)
    results = [check_fixture(args, image, i, *fixture) for i, fixture in enumerate(FIXTURES, 1)]
    receipt = {"schema": 1, "sourceCommit": args.source_commit, "architecture": args.architecture,
               "imageID": image, "observedUTC": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "results": results}
    if any(item["status"] != "PASS" for item in results):
        print("OUTPOST_CAPACITY_FIXTURES_FAILED " + json.dumps(receipt, separators=(",", ":")))
        raise SystemExit(1)
    print("OUTPOST_CAPACITY_FIXTURES " + json.dumps(receipt, separators=(",", ":")))


if __name__ == "__main__":
    main()
