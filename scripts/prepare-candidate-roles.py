#!/usr/bin/env python3
"""Stage private console files from one selected candidate. Never start a service."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("role_verifier", Path(__file__).with_name("verify-candidate-release.py"))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def check(ok):
    if not ok:
        raise ValueError("role preparation check failed")


def material(path, record, limit):
    check(0 < record["bytes"] <= limit and path.resolve(strict=True) == path)
    with verifier.distribution.regular(path, limit) as source:
        body = source.read(record["bytes"] + 1)
    check(len(body) == record["bytes"] and hashlib.sha256(body).hexdigest() == record["sha256"])
    return body


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


# An isolated child reads only the installed files and the Python standard
# library. Include lazy scheduler and setup imports even on an empty host.
PROBE = """
from importlib import import_module
from pathlib import Path
import ctypes
import sys
root = Path(sys.argv[1])
sys.path.insert(0, str(root))
for path in sorted(root.glob("*.py")):
    module = import_module(path.stem)
    if Path(module.__file__).resolve() != path:
        raise SystemExit(2)
if root.name == "web":
    from management_socket import ASSETS
    for name in ("app", "locales", "journal", "recovery-list", "retention", "retention-panel"):
        if ASSETS.get("/ui/" + name + ".js") != "text/javascript; charset=utf-8":
            raise SystemExit(4)
    if ASSETS.get("/ui/app.css") != "text/css; charset=utf-8":
        raise SystemExit(5)
if root.name == "source":
    from source_console_agent import validate_schedule_config, schedule_timeout
    from source_dispatch import initial
    config = validate_schedule_config(dict(format="outpost-source-schedule-1", revision=1, enabled=False,
                                           intervalSeconds=900, retrySeconds=60, attemptSeconds=600, startUnix=1))
    if (schedule_timeout(config, {}, 0) != 60 or initial("a"*64, 15)["minimumMinutes"] != 15
            or not ctypes.CDLL(None).renameat2):
        raise SystemExit(3)
"""


def check_commands(help_data):
    check(help_data.get("scheduleProgress") == help_data.get("sourceProgress") == "outpost-source-progress-1")
    commands = {}
    for entry in help_data["commands"]:
        command, *args = entry.split()
        commands.setdefault(command, []).append([arg.strip("[]") for arg in args])
    check({"source-schedule-pass", "source-run", "source-next", "source-status",
           "source-checkpoint", "worker-report-init"} <= commands.keys())
    for name in ("worker-run", "management-run"):
        check(any("--report-pull" in args for args in commands.get(name, ())))


def exercise(output, revision):
    def run(*argv):
        return subprocess.run(argv, cwd=output, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True).stdout
    python = [sys.executable, "-I", "-B", "-S"]
    for role, name, flags in (
        ("source", "source_console.py", (b"--op", b"--upgrade-from", b"--schedule-console", b"--schedule-authority")),
        ("web", "management_socket.py", (b"--upstream", b"--private", b"--inbox")),
        ("report-setup", "report_setup.py", (b"--web-directory", b"--identity", b"--receiver")),
    ):
        directory = output / role
        run(*python, "-c", PROBE, directory)
        help_text = run(*python, directory / name, "--help")
        check(all(flag in help_text for flag in flags))
    binary = output / "source" / "outpost"
    def inspect(command):
        envelope = json.loads(run(binary, command), object_pairs_hook=verifier.distribution.unique)
        check(envelope["format"] == "outpost-cli-1" and envelope["revision"] == revision)
        return envelope["result"]

    version = inspect("version")
    help_data = inspect("help")
    check(version["revision"] == revision and version["cli"] == help_data["format"] == "outpost-cli-1")
    check_commands(help_data)


def prepare(root, expected, selected, output, probe=False):
    check(sys.platform == "linux" and sys.version_info >= (3, 11) and type(probe) is bool)
    arch = selected["nativeArchitecture"]
    check({"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) == arch)
    check(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
          and not output.is_relative_to(root) and not output.is_symlink() and not output.exists())
    parent = output.parent.stat()
    check(parent.st_uid == os.geteuid() and stat.S_ISDIR(parent.st_mode) and not parent.st_mode & 0o022)
    result = verifier.verify(root, expected, selected)
    check(result["format"] == verifier.FORMAT and set(result["roleScriptSHA256"]) == verifier.ROLES)
    raw, _ = verifier.document(root / "candidate.json")
    entries = verifier.candidate_document(raw, expected, selected)["files"]
    binary = "distribution/linux_" + arch + "/outpost"
    # Re-bind the exact bytes that will be installed. An interrupted or
    # replaced input is never accepted on the strength of the earlier pass.
    inputs = {n: material(root / n, entries[n], verifier.MAX_MATERIAL) for n in verifier.ROLES}
    inputs[binary] = material(root / binary, entries[binary], verifier.distribution.MAX_FILE)
    output.mkdir(mode=0o700)
    files = {}
    for role, names in (("source", verifier.SOURCE), ("web", verifier.WEB), ("report-setup", verifier.SETUP)):
        directory = output / role
        directory.mkdir(mode=0o700)
        for name in sorted(names | ({"outpost"} if role == "source" else set())):
            key = binary if name == "outpost" else "roles/" + name
            write(directory / name, inputs[key], 0o500 if key == binary else 0o400)
            files[role + "/" + name] = entries[key]
        directory.chmod(0o500)
        sync_directory(directory)
    if probe:
        exercise(output, selected["commit"])
    paths = {str(p.relative_to(output)) for p in output.rglob("*")}
    check(paths == set(files) | {"source", "web", "report-setup"})
    for name, record in files.items():
        path = output / name
        info = path.lstat()
        check(info.st_uid == os.geteuid() and info.st_nlink == 1 and path.resolve(strict=True) == path)
        check(stat.S_IMODE(info.st_mode) == (0o500 if name == "source/outpost" else 0o400))
        check(verifier.distribution.measure(path) == record)
    receipt = {"format": "outpost-prepared-roles-1", **selected, "manifestSHA256": expected,
               "files": files, "probePassed": probe, "started": False, "runtimeAcceptance": False}
    content = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    staging = output / "roles.pending"
    write(staging, content, 0o400)
    sync_directory(output)
    os.rename(staging, output / "roles.json")
    sync_directory(output)
    sync_directory(output.parent)
    return dict(receipt, receiptSHA256=hashlib.sha256(content).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("sha256", "repository", "commit", "native-architecture"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--probe", action="store_true", help="execute selected modules and CLI help offline")
    args = parser.parse_args()
    selected = verifier.selection(args.repository, args.commit, args.run_id, args.run_attempt, args.native_architecture)
    os.umask(0o077)
    print(json.dumps(prepare(args.root, args.sha256, selected, args.output, args.probe), sort_keys=True))


if __name__ == "__main__":
    main()
