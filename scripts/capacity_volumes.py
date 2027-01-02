"""Only create disposable ext4 images on fresh GitHub-hosted Linux runners."""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

NAMES = ("original", "candidate", "authority")
SIZE = 64 << 20
FLAGS = {"rw", "nodev", "nosuid", "noexec"}
BINS = {"format": "/usr/sbin/mkfs.ext4", "mount": "/usr/bin/mount", "umount": "/usr/bin/umount"}


def require_runner(folder):
    root = Path(os.environ.get("RUNNER_TEMP", ""))
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("OUTPOST_RUNNER_SCOPE") != "github-hosted"
            or not root.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root))
            or folder != root / "capacity-fixtures" / "volume" or folder.resolve(strict=True) != folder
            or os.geteuid() == 0 or os.getegid() == 0):
        raise ValueError("private GitHub-hosted volume workspace required")
    for path in (folder, folder.parent):
        info = path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("unexpected volume workspace owner or permissions")


def run(action, *args):
    # No shell, external mount helper, device argument or format under sudo.
    prefix = [] if action == "format" else ["/usr/bin/sudo", "-n", "--"]
    try:
        proc = subprocess.run([*prefix, BINS[action], *args], cwd="/", timeout=15, capture_output=True,
                              stdin=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(f"fixture {action} unavailable or timed out") from None
    if proc.returncode:
        raise RuntimeError(f"fixture {action} failed (exit={proc.returncode})")


def identity(image):
    s = image.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_size != SIZE or s.st_uid != os.geteuid()
            or stat.S_IMODE(s.st_mode) != 0o600 or image.resolve(strict=True) != image):
        raise ValueError("private regular image required")
    return s.st_dev, s.st_ino


def parse_mount(lines, target):
    found = [line.split() for line in lines if line.split()[4] == str(target)]
    if len(found) != 1:
        raise ValueError("expected exactly one mount at the fixture target")
    fields, = found
    separator = fields.index("-")
    if (not fields[0].isdecimal() or not re.fullmatch(r"7:\d+", fields[2]) or fields[3] != "/"
            or fields[separator + 1] != "ext4" or not re.fullmatch(r"/dev/loop\d+", fields[separator + 2])):
        raise ValueError("unexpected volume filesystem or device")
    return int(fields[0]), fields[2], set(fields[5].split(","))


def observe(target, image, expected):
    mid, dev, flags = parse_mount(Path("/proc/self/mountinfo").read_text().splitlines(), target)
    backing = Path("/sys/dev/block") / dev / "loop" / "backing_file"
    s = target.lstat()
    if (not stat.S_ISDIR(s.st_mode) or target.resolve(strict=True) != target
            or dev != f"{os.major(s.st_dev)}:{os.minor(s.st_dev)}"
            or backing.read_text().rstrip("\n") != str(image) or identity(image) != expected):
        raise ValueError("volume no longer belongs to this check")
    return (mid, dev, s.st_ino), flags


@contextmanager
def volume(folder, name):
    if name not in NAMES:
        raise ValueError("unknown fixture name")
    require_runner(folder)
    target = folder / name
    image = folder / (name + ".img")
    target.mkdir(mode=0o700)
    # Format only newly allocated, regular, unlinked-to-anything-else files.
    with os.fdopen(os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600), "wb") as stream:
        os.posix_fallocate(stream.fileno(), 0, SIZE)
        expected = identity(image)
        uid, gid = os.geteuid(), os.getegid()
        run("format", "-q", "-b", "4096", "-m", "0", "-U", str(uuid.uuid4()),
            "-E", f"root_owner={uid}:{gid},nodiscard,lazy_itable_init=0,lazy_journal_init=0", str(image))
        if (identity(image) != expected or target.is_mount() or target.resolve(strict=True) != target
                or any(target.iterdir())):
            raise ValueError("volume input changed before mount")
        run("mount", "-i", "-t", "ext4", "-o", "loop,rw,nodev,nosuid,noexec", "--", str(image), str(target))
        mounted, flags = observe(target, image, expected)
        try:
            if not FLAGS <= flags or (target.stat().st_uid, target.stat().st_gid) != (uid, gid):
                raise ValueError("unexpected ext4 fixture restrictions")
            target.chmod(0o700)
            if stat.S_IMODE(target.stat().st_mode) != 0o700:
                raise ValueError("unexpected ext4 fixture permissions")
            yield target
        finally:
            # Never unmount by device, detach other loops or force a busy mount.
            if observe(target, image, expected)[0] != mounted:
                raise ValueError("refusing to unmount a replaced fixture")
            run("umount", "-i", "--", str(target))
        if target.is_mount() or identity(image) != expected:
            raise ValueError("fixture cleanup could not be verified")
        image.unlink()
        target.rmdir()


def check_distinct(identities):
    if len(identities) != len(NAMES) or any(
            len(set(column)) != len(NAMES) or not all(column) for column in zip(*identities)):
        raise ValueError("three distinct filesystems required")


@contextmanager
def volumes(folder):
    with ExitStack() as stack:
        mounts = {"/fixture/" + name: stack.enter_context(volume(folder, name)) for name in NAMES}
        identities = [(p.stat().st_dev, os.statvfs(p).f_fsid) for p in mounts.values()]
        check_distinct(identities)
        yield mounts
        if identities != [(p.stat().st_dev, os.statvfs(p).f_fsid) for p in mounts.values()]:
            raise ValueError("mounted filesystems changed during the fixture")
