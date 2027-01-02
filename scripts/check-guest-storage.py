#!/usr/bin/env python3
"""Check Btrfs quotas, snapshot recovery or cold unlock in a disposable, offline QEMU guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import selectors
import stat
import subprocess
import sys
import time

from guest_btrfs import btrfs_init
from guest_evidence import verify_guest_log
from guest_unlock import unlock_init

vm = runpy.run_path(str(Path(__file__).with_name("check-vm-powerloss.py")))
GIB = 1 << 30
MAX_LOG = 8 << 20
_OWNED = {}
DISKS = {"data": (2 * GIB, "outpost-data-1"), "identity": (64 << 20, "outpost-identity-1")}
TOOLS = {
    "btrfs": {"busybox", "capture.test", "btrfs", "mkfs.btrfs"},
    "btrfs-lifecycle": {"busybox", "capture.test", "btrfs", "mkfs.btrfs",
                        "sourceagent.test", "outpost", "guest-user"},
    "btrfs-pressure": {"busybox", "btrfs", "mkfs.btrfs", "sourceagent.test"},
    "unlock": {"busybox", "worker.test", "outpost", "mke2fs", "cryptsetup"},
}
PHASES = {
    "btrfs": ["btrfs"],
    "btrfs-lifecycle": ["btrfs-lifecycle"],
    "btrfs-pressure": ["btrfs-pressure"],
    "unlock": ["unlock-enroll", "unlock-cold"],
}
PHASE_MODE = {phase: mode for mode, phases in PHASES.items() for phase in phases}


def fail_unless(ok, message):
    if not ok:
        raise ValueError(message)


def clean_path(value):
    fail_unless(isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9._+/-]{1,384}", value),
                "unsafe path")
    path = Path(value)
    fail_unless(path.exists() and str(path.resolve(strict=True)) == value and ".." not in path.parts, "indirect path")
    return path


def file_ref(row):
    fail_unless(isinstance(row, dict) and set(row) == {"path", "sha256"} and re.fullmatch(r"[a-f0-9]{64}", row["sha256"]),
                "invalid pin")
    path = clean_path(row["path"])
    fail_unless(path.is_file() and 0 < path.stat().st_size <= 160 << 20, "invalid input size")
    return vm["checked_file"](str(path), row["sha256"])


def unique_fields(pairs):
    result = dict(pairs)
    fail_unless(len(pairs) == len(result), "duplicate profile field")
    return result


def load_inputs(cfg):
    fields = {"mode", "schema", "commit", "tools", "modules", "libraries", "kernel", "qemu", "bios",
              "firmwareDir", "roms", "qemuLibraryDirs", "outputParent"}
    fail_unless(isinstance(cfg, dict) and set(cfg) == fields, "unexpected profile fields")
    mode = cfg["mode"]
    fail_unless(isinstance(mode, str) and mode in PHASES and type(cfg["schema"]) is int and cfg["schema"] == 1, "unknown guest profile")
    fail_unless(set(cfg["tools"]) == TOOLS[mode], "missing or extra guest tools")
    fail_unless(re.fullmatch(r"[0-9a-f]{40}", cfg["commit"]), "missing source revision")
    fail_unless(1 <= len(cfg["modules"]) <= 64 and 1 <= len(cfg["libraries"]) <= 80,
                "unexpected guest dependency count")
    inputs = {name: file_ref(cfg[name]) for name in ("kernel", "qemu", "bios")}
    inputs["tools"] = {name: file_ref(row) for name, row in cfg["tools"].items()}
    inputs["modules"] = [file_ref(row) for row in cfg["modules"]]
    names = [p.name for p in inputs["modules"]]
    fail_unless(len(names) == len(set(names)) and all(re.fullmatch(r"[\w-]+\.ko", n) for n in names),
                "invalid module names")
    inputs["libraries"] = {}
    for dest, row in cfg["libraries"].items():
        fail_unless(re.fullmatch(r"(?:lib/x86_64-linux-gnu/[\w+.-]+\.so(?:\.[\w.-]+)?|lib64/ld-linux-x86-64\.so\.2)", dest),
                    "unsupported guest library destination")
        inputs["libraries"][dest] = file_ref(row)
    data = clean_path(cfg["firmwareDir"])
    # The fixture directory holds only the reviewed PC firmware and boot ROMs.
    expect = {"linuxboot.bin", "linuxboot_dma.bin", "kvmvapic.bin"}
    fail_unless(set(cfg["roms"]) == expect == {p.name for p in data.iterdir()}, "unreviewed ROM set")
    for name in expect:
        fail_unless(file_ref(cfg["roms"][name]) == data / name, "wrong ROM location")
    inputs["data"] = data
    libdirs = [clean_path(v) for v in cfg["qemuLibraryDirs"]]
    fail_unless(1 <= len(libdirs) <= 4 and all(p.is_dir() for p in libdirs), "missing QEMU libraries")
    inputs["ld"] = ":".join(map(str, libdirs))
    return inputs


def write_image(path, phase, inputs):
    mode = PHASE_MODE.get(phase)
    fail_unless(mode is not None and set(inputs["tools"]) == TOOLS[mode], "unexpected image profile")
    init = unlock_init(phase) if mode == "unlock" else btrfs_init(phase)
    fail_unless(init.count("@MODULES@") == 1, "invalid guest module list")
    modules = inputs["modules"]
    init = init.replace("@MODULES@", "\n".join("/bin/busybox insmod /modules/" + p.name for p in modules))
    dirs = (".", "bin", "sbin", "dev", "proc", "sys", "tmp", "mnt", "mnt/data", "modules", "tools",
            "lib", "lib/x86_64-linux-gnu", "lib64", "run", "etc")
    members = {d: (stat.S_IFDIR | 0o755, None) for d in dirs}
    members.update({
        "private": (stat.S_IFDIR | 0o700, None),
        "dev/console": (stat.S_IFCHR | 0o600, (5, 1)),
        "dev/null": (stat.S_IFCHR | 0o666, (1, 3)),
        "bin/sh": (stat.S_IFLNK | 0o777, b"busybox"),
        "sbin/modprobe": (stat.S_IFLNK | 0o777, b"../bin/busybox"),
        "init": (stat.S_IFREG | 0o755, init.encode("ascii")),
    })
    for name, tool in inputs["tools"].items():
        dest = "bin/busybox" if name == "busybox" else "tools/" + name
        members[dest] = stat.S_IFREG | 0o755, tool
    for target, source in inputs["libraries"].items():
        members[target] = stat.S_IFREG | 0o755, source
    for p in modules:
        members["modules/" + p.name] = stat.S_IFREG | 0o644, p
    fail_unless(sum(p.stat().st_size for _, p in members.values() if isinstance(p, Path)) < 128 << 20,
                "guest input bound exceeded")
    vm["write_newc"](path, members)


def new_disk(root, name):
    size, serial = DISKS[name]
    path = root / (name + ".raw")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        # Keep the new zero-filled image open for every boot; never accept an input disk.
        os.ftruncate(fd, size)
        os.fsync(fd)
        st = os.fstat(fd)
        _OWNED[fd] = st.st_dev, st.st_ino, name
        return fd, size, serial
    except BaseException:
        os.close(fd)
        raise


def command(inputs, phase, initrd, disks):
    mode = PHASE_MODE.get(phase)
    fail_unless(mode is not None, "unexpected boot phase")
    order = ["data", "identity"] if mode == "unlock" else ["data"]
    fail_unless(list(disks) == order, "unexpected disk set")
    boot = f"console=ttyS0 quiet panic=-1 rdinit=/init outpost_vm_fixture=1 outpost_vm_mode={mode} outpost_vm_stage={phase}"
    args = [
        str(inputs["qemu"]), "-no-user-config", "-nodefaults", "-machine", "pc,dump-guest-core=off",
        "-accel", "tcg,thread=single", "-cpu", "max", "-smp", "1", "-m", "384", "-display", "none",
        "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-bios", str(inputs["bios"]),
        "-L", str(inputs["data"]), "-kernel", str(inputs["kernel"]), "-initrd", str(initrd), "-append", boot,
        "-object", "rng-builtin,id=rng0", "-device", "virtio-rng-pci,rng=rng0",
    ]
    for name, (fd, size, serial) in disks.items():
        st = os.fstat(fd)
        fail_unless(_OWNED.get(fd) == (st.st_dev, st.st_ino, name), "not a disk created for this guest")
        fail_unless((size, serial) == DISKS[name] and stat.S_ISREG(st.st_mode) and st.st_size == size
                    and st.st_uid == os.getuid() and st.st_nlink == 1, "invalid disposable disk")
        args += ["-drive", f"file=/proc/self/fd/{fd},format=raw,if=none,id={name},cache=directsync,aio=threads",
                 "-device", f"virtio-blk-pci,drive={name},serial={serial}"]
    return args


def boot(root, inputs, phase, disks):
    initrd = root / (phase + ".cpio.gz")
    write_image(initrd, phase, inputs)
    args = command(inputs, phase, initrd, disks)
    env = {"LANG": "C", "LC_ALL": "C", "HOME": str(root), "TMPDIR": str(root),
           "TZ": "UTC", "LD_LIBRARY_PATH": inputs["ld"]}
    log = root / (phase + ".log")
    start = time.monotonic()
    with log.open("xb") as out, selectors.DefaultSelector() as selector:
        proc = subprocess.Popen(args, env=env, cwd=root, stdin=subprocess.DEVNULL,
                                pass_fds=tuple(v[0] for v in disks.values()),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.get_map():
                fail_unless(time.monotonic() - start <= 720, "guest did not power off in time")
                for key, _ in selector.select(0.5):
                    block = os.read(key.fd, 65536)
                    if not block:
                        selector.unregister(proc.stdout)
                        break
                    fail_unless(out.tell() + len(block) <= MAX_LOG, "guest log exceeded the limit")
                    out.write(block)
                    out.flush()
            fail_unless(proc.wait(timeout=10) == 0, "guest execution failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            proc.stdout.close()
        os.fsync(out.fileno())
    record = verify_guest_log(phase, log.read_bytes())
    record["elapsedMillis"] = int(1000 * (time.monotonic() - start))
    record["initrdSHA256"] = vm["digest"](initrd)
    record["exitCode"] = proc.returncode
    print("GUEST_VERIFIED", phase, record["logSHA256"], flush=True)
    return record


def memory():
    cg = Path("/sys/fs/cgroup")
    counters = {line.split()[0]: int(line.split()[1]) for line in (cg / "memory.events").read_text().splitlines()}
    fail_unless(counters["oom"] == counters["oom_kill"] == 0 and int((cg / "memory.swap.current").read_text()) == 0,
                "unexpected guest resource events")
    return {"peak": int((cg / "memory.peak").read_text()), "events": counters, "swapCurrent": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--allow-disposable-guest", action="store_true", required=True)
    args = parser.parse_args()
    fail_unless(__debug__ and sys.platform == "linux", "requires Linux and standard interpreter checks")
    resources = vm["resource_admission"]()
    memory()
    os.umask(0o077)
    config_path = file_ref({"path": args.config, "sha256": args.config_sha256})
    fail_unless(config_path.stat().st_size <= 256 << 10, "configuration too large")
    config = config_path.read_bytes()
    fail_unless(hashlib.sha256(config).hexdigest() == args.config_sha256, "guest pin mismatch")
    cfg = json.loads(config, object_pairs_hook=unique_fields)
    mode = cfg["mode"]
    inputs = load_inputs(cfg)
    parent = clean_path(cfg["outputParent"])
    fail_unless(parent.is_dir() and parent.stat().st_uid == os.getuid() and parent.stat().st_mode & 0o077 == 0,
                "private output directory required")
    root = parent / ("guest-" + mode)
    volume = os.statvfs(parent)
    fail_unless(volume.f_bavail * volume.f_frsize > volume.f_blocks * volume.f_frsize // 5 + 4 * GIB,
                "insufficient guest space")
    root.mkdir(mode=0o700)
    disks = {}
    records = []
    try:
        disks["data"] = new_disk(root, "data")
        if mode == "unlock":
            disks["identity"] = new_disk(root, "identity")
        for phase in PHASES[mode]:
            fail_unless(resources == vm["resource_admission"](), "guest resource limits changed")
            records.append(boot(root, inputs, phase, disks))
            for fd, _, _ in disks.values():
                os.fsync(fd)
            memory()
    finally:
        for fd, _, _ in disks.values():
            _OWNED.pop(fd, None)
            os.close(fd)
    fail_unless(len({r["bootID"] for r in records}) == len(records), "expected independent kernel boots")
    summary = {"format": "outpost-guest-storage-1", "commit": cfg["commit"], "mode": mode,
               "configSHA256": args.config_sha256, "boots": records, "resources": resources, "memory": memory(),
               "physicalHostBoot": False, "productionAdmission": False}
    fail_unless(0 < summary["memory"]["peak"] <= resources["memoryMaxBytes"], "guest memory limit exceeded")
    with (root / "summary.json").open("x") as out:
        json.dump(summary, out, sort_keys=True, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    print("GUEST_STORAGE_PASS", mode, flush=True)


if __name__ == "__main__":
    main()
