#!/usr/bin/env python3
"""Preview or approve a first local worker installation from a pinned image."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys


DIGEST = r"[a-f0-9]{64}"
REVISION = r"[a-f0-9]{40}|dev-[a-f0-9]{64}"
FILES = {"ca.crt", "node.crt", "node.key", "bootstrap-template.json", "policy.json"}
CONFIG, DATA = "/run/outpost", "/var/lib/outpost"
MEMORY = 768 << 20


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


def install(args, data_fd, private_fd):
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0)
    require(re.fullmatch("sha256:" + DIGEST, args.image) and re.fullmatch(REVISION, args.revision))
    require(re.fullmatch(DIGEST, args.node) and (args.approve is None or re.fullmatch(DIGEST, args.approve)))
    require(args.private not in args.data.parents and args.data not in args.private.parents)
    data = directory(args.data, data_fd)
    private = directory(args.private, private_fd)
    require(data[:2] != private[:2] and not os.listdir(data_fd))
    fcntl.flock(private_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    inputs(private_fd)
    host = local_daemon()
    # Resolve by immutable local ID. Never fetch a tag or let the runtime pull.
    info, = docker("--host", host, "image", "inspect", args.image)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    cfg = info["Config"]
    require(info["Id"] == args.image and info["Architecture"] == arch and info["Os"] == "linux")
    require(cfg["Labels"]["org.opencontainers.image.revision"] == args.revision
            and cfg["Entrypoint"] == ["/outpost"] and not cfg.get("Volumes"))
    identity = f"{os.getuid()}:{os.getgid()}"

    def run(operation, *flags, profile=False, write=False):
        options = ["--host", host, "run", "--rm", "--pull=never", "--network=none", "--cgroupns=private",
                   "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", identity,
                   "--cpus=1", "--memory=" + str(MEMORY), "--memory-swap=" + str(MEMORY), "--pids-limit=128",
                   "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777", "--log-driver=none"]
        if profile:
            require(data == directory(args.data, data_fd) and private == directory(args.private, private_fd))
            require(not os.listdir(data_fd))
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
    for name in ("image", "revision", "node"):
        parser.add_argument("--" + name, required=True)
    for name in ("data", "private"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--approve", help="exact planSHA256 from the reviewed local preview")
    args = parser.parse_args()
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    data = os.open(args.data, flags)
    try:
        private = os.open(args.private, flags)
        try:
            print(json.dumps(install(args, data, private), sort_keys=True))
        finally:
            os.close(private)
    finally:
        os.close(data)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError):
        sys.exit("Worker bootstrap failed. Inspect the selected volume and private directory before retrying. No cleanup was attempted.")
