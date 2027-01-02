#!/usr/bin/env python3
"""Prepare or register a worker from a pinned local candidate or image."""

import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile


DIGEST = r"[a-f0-9]{64}"
REVISION = r"[a-f0-9]{40}|dev-[a-f0-9]{64}"
FILES = {"ca.crt", "node.crt", "node.key", "bootstrap-template.json", "policy.json"}
CONFIG, DATA = "/run/outpost", "/var/lib/outpost"
MEMORY = 768 << 20
DIR_FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def require(condition):
    if not condition:
        raise ValueError("installation precondition failed")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def docker(*args):
    p = subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    require(p.returncode == 0 and len(p.stdout) <= 1 << 20)
    return json.loads(p.stdout, object_pairs_hook=unique)


def local_daemon():
    if "DOCKER_HOST" in os.environ and not os.getenv("DOCKER_CONTEXT"):
        host = os.environ["DOCKER_HOST"]
    else:
        context, = docker("context", "inspect")
        host = context["Endpoints"]["docker"]["Host"]
    require(host.startswith("unix:///") and stat.S_ISSOCK(os.stat(host[7:]).st_mode))
    return host


def directory(path, fd):
    # Keep both directory descriptors open across preview and approval.
    entry = path.stat(follow_symlinks=False)
    held = os.fstat(fd)
    require(path.is_absolute() and path.resolve(strict=True) == path and path != Path("/"))
    require(not re.search(r'[,"\x00-\x1f]', str(path)) and os.path.samestat(entry, held))
    require(stat.S_ISDIR(held.st_mode) and held.st_uid == os.getuid() and stat.S_IMODE(held.st_mode) == 0o700)
    line, = [v for v in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if v.startswith("mnt_id:")]
    return [held.st_dev, held.st_ino, int(line.split()[1])]


def inputs(fd, output=False):
    require(set(os.listdir(fd)) == FILES | ({"worker.json"} if output else set()))
    for name in os.listdir(fd):
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size > 0)


def native_arch():
    return {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]


def inspect_image(host, image, revision, arch):
    require(re.fullmatch("sha256:" + DIGEST, image))
    info, = docker("--host", host, "image", "inspect", image)
    cfg = info["Config"]
    require(info["Id"] == image and info["Architecture"] == arch and info["Os"] == "linux")
    require(cfg["Labels"]["org.opencontainers.image.revision"] == revision
            and cfg["Entrypoint"] == ["/outpost"] and not cfg.get("Volumes"))
    return cfg


def read_material(path, limit, digest):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit)
        raw = stream.read(limit + 1)
    require(len(raw) == st.st_size and hashlib.sha256(raw).hexdigest() == digest)
    return raw


def build_context(args, arch):
    # Never send the extraction directory to Docker. Bind the small, fixed
    # context to the reviewed candidate, including the recipe and licenses.
    root = Path.cwd()
    raw = read_material(root / "candidate.json", 2 << 20, args.prepare_candidate)
    candidate = json.loads(raw, object_pairs_hook=unique)
    require(candidate["format"] in ("outpost-ci-candidate-2", "outpost-ci-candidate-3")
            and candidate["state"] == "DEVELOPMENT_CANDIDATE"
            and candidate["commit"] == args.revision and candidate["nativeArchitecture"] == arch)

    def material(name, limit):
        record = candidate["files"][name]
        body = read_material(root / name, limit, record["sha256"])
        require(len(body) == record["bytes"])
        return body

    material("install/bootstrap-worker.py", 128 << 10)
    manifest = material("distribution/manifest.json", 2 << 20)
    require(hashlib.sha256(manifest).hexdigest() == candidate["distributionManifestSHA256"]
            and json.loads(manifest, object_pairs_hook=unique)["revision"] == args.revision)
    context = io.BytesIO()
    with tarfile.open(fileobj=context, mode="w") as archive:
        for directory_name in ("licenses", f"linux_{arch}"):
            parent = tarfile.TarInfo(directory_name)
            parent.type, parent.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(parent)
        for name in ("Dockerfile", ".dockerignore", f"linux_{arch}/outpost", f"linux_{arch}/outpost-kit",
                     "licenses/LICENSE", "licenses/GO_LICENSE", "licenses/THIRD_PARTY_NOTICES.md"):
            body = material("distribution/" + name, (48 if name.startswith("linux_") else 2) << 20)
            member = tarfile.TarInfo(name)
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))
    return context.getvalue()


def require_data_volume(fd, identity, expected):
    volume = os.fstatvfs(fd)
    require(not volume.f_flag & os.ST_RDONLY and volume.f_fsid != 0
            and format(volume.f_fsid, "016x") == expected)
    mount, = [line for line in Path("/proc/self/mountinfo").read_text().splitlines()
              if line.split(" ", 1)[0] == str(identity[2])]
    require(mount.split(" - ", 1)[1].split()[0] in ("ext4", "xfs", "btrfs"))


def prepare(args, data_fd, private_fd):
    require(args.image is None and args.node is None and re.fullmatch(DIGEST, args.prepare_candidate)
            and re.fullmatch("[a-f0-9]{16}", args.data_fsid) and re.fullmatch("[a-f0-9]{40}", args.revision))
    arch, host = native_arch(), local_daemon()
    # Do not let a selected remote builder receive any local material.
    require(not any(os.environ.get(name) for name in ("BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_CONTEXT")))
    endpoint = os.stat(host[7:])
    targets = [(args.data, data_fd), (args.private, private_fd)]

    def parents():
        require(os.path.samestat(os.stat(host[7:]), endpoint))
        ids = []
        for path, fd in targets:
            require(path.name not in ("", ".", "..") and not re.search(r'[,"\x00-\x1f]', path.name))
            require(Path.cwd() not in path.parents and path not in Path.cwd().parents)
            parent = directory(path.parent, fd)
            require(not os.fstatvfs(fd).f_flag & os.ST_RDONLY)
            if fd == data_fd:
                require_data_volume(fd, parent, args.data_fsid)
            try:
                os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                ids.append(parent)
            else:
                raise ValueError("first installation needs new paths")
        require(ids[0][:2] != ids[1][:2] or args.data.name != args.private.name)
        return ids

    data, private = parents()
    context = build_context(args, arch)
    subject = {"format": "outpost-worker-prepare-1", "revision": args.revision, "architecture": arch,
               "candidateSHA256": args.prepare_candidate, "identity": f"{os.getuid()}:{os.getgid()}",
               "dataFSID": args.data_fsid, "dataParent": data, "privateParent": private}
    bound = [subject, str(args.data), str(args.private), host, endpoint.st_dev, endpoint.st_ino]
    digest = hashlib.sha256(json.dumps(bound, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    image = None
    if args.approve is not None:
        require(digest == args.approve and parents() == [data, private])
        built = subprocess.run(["docker", "--host", host, "build", "--quiet", "--network=none", "--pull=false",
                                "--platform", "linux/" + arch, "--build-arg", "TARGETARCH=" + arch,
                                "--build-arg", "REVISION=" + args.revision, "-"],
                               input=context, capture_output=True, timeout=100, check=True)
        image = built.stdout.decode("ascii").strip().splitlines()[-1]
        cfg = inspect_image(host, image, args.revision, arch)
        require(cfg["User"] == "65532:65532" and parents() == [data, private])
        # mkdirat on the pinned parents cannot fall through to a newly
        # uncovered system directory when a data mount disappears.
        for (path, fd), expected in zip(targets, (data, private)):
            os.mkdir(path.name, mode=0o700, dir_fd=fd)
            os.fsync(fd)
            child = os.open(path.name, DIR_FLAGS, dir_fd=fd)
            try:
                require(directory(path.parent, fd) == expected and not os.listdir(child)
                        and directory(path, child)[2] == expected[2])
            finally:
                os.close(child)
    return dict(subject, planSHA256=digest, image=image, prepared=image is not None, initialized=False, started=False)


def install(args, data_fd, private_fd):
    require(re.fullmatch("sha256:" + DIGEST, args.image) and re.fullmatch(REVISION, args.revision)
            and re.fullmatch(DIGEST, args.node))
    data = directory(args.data, data_fd)
    private = directory(args.private, private_fd)
    if args.data_fsid is not None:
        require_data_volume(data_fd, data, args.data_fsid)
    require(data[:2] != private[:2] and not os.listdir(data_fd))
    fcntl.flock(private_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    inputs(private_fd)
    host = local_daemon()
    # Resolve by immutable local ID. Never fetch a tag or let the runtime pull.
    arch = native_arch()
    inspect_image(host, args.image, args.revision, arch)
    identity = f"{os.getuid()}:{os.getgid()}"

    def run(operation, *flags, profile=False, write=False):
        options = ["--host", host, "run", "--rm", "--pull=never", "--network=none", "--cgroupns=private",
                   "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", identity,
                   "--cpus=1", "--memory=" + str(MEMORY), "--memory-swap=" + str(MEMORY), "--pids-limit=128",
                   "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777", "--log-driver=none"]
        if profile:
            require(data == directory(args.data, data_fd) and private == directory(args.private, private_fd))
            require(not os.listdir(data_fd))
            if args.data_fsid is not None:
                require_data_volume(data_fd, data, args.data_fsid)
            inputs(private_fd)
            options.extend(["--mount", f"type=bind,src={args.data},dst={DATA}",
                            "--mount", f"type=bind,src={args.private},dst={CONFIG}" + ("" if write else ",readonly")])
        message = docker(*options, args.image, operation, *flags)
        require(message["format"] == "outpost-cli-1" and message["revision"] == args.revision)
        return message["result"]

    # Do not expose private inputs before the binary and runtime agree.
    version = run("version")
    require(version["revision"] == args.revision and version["cli"] == "outpost-cli-1")
    obs = run("runtime-check")
    require(obs["violations"] == [] and obs["uid"] == obs["effectiveUid"] == os.getuid())
    require(obs["memory"] == {"state": "LIMITED", "value": MEMORY} and obs["swap"] == {"state": "LIMITED"}
            and obs["pids"] == {"state": "LIMITED", "value": 128} and obs["cpuQuota"]["value"] == obs["cpuPeriod"])
    common = ["--require-isolation", "--store", DATA, "--node", args.node,
              "--bootstrap", CONFIG + "/bootstrap-template.json", "--input", CONFIG + "/policy.json"]
    plan = run("worker-bootstrap-plan", *common, profile=True)
    require(set(plan) == {"node", "planSHA256", "configurationRevision", "initialized", "configurationAccepted"})
    require(plan["node"] == args.node and type(plan["configurationRevision"]) is int and plan["configurationRevision"] > 0)
    require(plan["initialized"] is False and plan["configurationAccepted"] is False and re.fullmatch(DIGEST, plan["planSHA256"]))
    require(data == directory(args.data, data_fd) and private == directory(args.private, private_fd) and not os.listdir(data_fd))
    inputs(private_fd)
    subject = {"format": "outpost-worker-install-1", "image": args.image, "revision": args.revision,
               "identity": identity, "architecture": arch, "node": args.node, "configurationRevision": plan["configurationRevision"],
               "dataIdentity": data, "privateIdentity": private}
    bound = [subject, str(args.data), str(args.private), plan["planSHA256"]]
    if args.data_fsid is not None:
        bound.append(args.data_fsid)
    digest = hashlib.sha256(json.dumps(bound, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if args.approve is not None:
        require(digest == args.approve)
        result = run("worker-bootstrap-apply", *common, "--sha256", plan["planSHA256"],
                     "--output", CONFIG + "/worker.json", profile=True, write=True)
        require(type(result.get("configurationRevision")) is int
                and result == dict(plan, initialized=True, configurationAccepted=True)
                and result["initialized"] is True and result["configurationAccepted"] is True)
        require(data == directory(args.data, data_fd) and private == directory(args.private, private_fd))
        inputs(private_fd, output=True)
        marker = os.stat(".outpost-volume-1", dir_fd=data_fd, follow_symlinks=False)
        require(stat.S_ISREG(marker.st_mode) and marker.st_size > 0)
        require(stat.S_ISDIR(os.stat("worker", dir_fd=data_fd, follow_symlinks=False).st_mode))
    return dict(subject, planSHA256=digest, initialized=args.approve is not None, started=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image", help="local immutable image ID for registration")
    mode.add_argument("--prepare-candidate", help="independently selected candidate.json SHA256 for offline preparation")
    parser.add_argument("--data-fsid", help="trusted data filesystem ID, 16 lowercase hex digits")
    parser.add_argument("--node", help="expected node ID for registration")
    parser.add_argument("--revision", required=True)
    for name in ("data", "private"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--approve", help="exact planSHA256 from the reviewed local preview")
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0)
    require(args.data != args.private and args.private not in args.data.parents and args.data not in args.private.parents)
    require(args.approve is None or re.fullmatch(DIGEST, args.approve))
    preparation = args.prepare_candidate is not None
    if not preparation:
        require(args.node is not None)
    data = os.open(args.data.parent if preparation else args.data, DIR_FLAGS)
    try:
        private = os.open(args.private.parent if preparation else args.private, DIR_FLAGS)
        try:
            action = prepare if preparation else install
            print(json.dumps(action(args, data, private), sort_keys=True))
        finally:
            os.close(private)
    finally:
        os.close(data)


if __name__ == "__main__":
    try:
        main()
    except (OSError, tarfile.TarError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError):
        sys.exit("Worker bootstrap failed. Inspect the selected volume and private directory before retrying. No cleanup was attempted.")
