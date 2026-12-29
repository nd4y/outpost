"""Verify a single isolated guest's serial transcript without retaining its output."""

import hashlib
import io
import re


_MAX_LOG = 8 << 20
_BOOT_ID = re.compile(rb"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_GO_PASS = re.compile(rb"--- PASS: ([A-Za-z0-9_]+) \((?:0|[1-9][0-9]*)\.[0-9]{2}s\)")
_EVENT = re.compile(rb"OUTPOST_|===\s*(?:RUN|PAUSE|CONT|NAME|ATTR)|---\s*PASS|\bPASS\b")
_FAILURE = re.compile(
    rb"(?<![a-z0-9])(?:skip(?:ped|ping)?|fail(?:ed|ure|ing)?|error|panic(?:ked)?|"
    rb"oom(?:kill(?:er|ed)?)?|out of memory|killed process|no tests to run)(?![a-z0-9])",
    re.IGNORECASE,
)

_UNLOCK = b"TestVMUnlockFixture"
_REFUSAL = b"OUTPOST_VM_VOLUME_REFUSED actual-cli=true fallback-state=false"


def _unlock(volume, decision, step):
    return (b"OUTPOST_GUEST_VOLUME " + volume, _UNLOCK, decision, b"OUTPOST_GUEST_WORKER phase=" + step)


_PHASES = {
    "btrfs": ((b"OUTPOST_GUEST_BTRFS_READY", b"TestNativeBtrfsMeasuredBudgetAndReplay"),),
    "btrfs-lifecycle": (
        (b"OUTPOST_GUEST_BTRFS_PRODUCER", b"TestNativeBtrfsProducerReusesExactKernelSnapshot"),
        (b"OUTPOST_GUEST_BTRFS_PREPARED", b"TestPreparedBtrfsSnapshotRestoresIndependentVersions"),
        (b"OUTPOST_GUEST_BTRFS_RELEASE", b"TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease"),
    ),
    "unlock-enroll": (
        _unlock(b"mounted", b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-initialize identity-stable=true",
                b"unlock-enroll"),
    ),
    "unlock-cold": (
        _unlock(b"locked", _REFUSAL, b"unlock-locked"),
        _unlock(b"unmounted", _REFUSAL, b"unlock-unmounted"),
        _unlock(b"mounted", b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-status identity-stable=true",
                b"unlock-status"),
    ),
}


def _events(raw):
    # Keep terminal control characters in the line. Only LF and CRLF frame evidence.
    for frame in io.BytesIO(raw):
        line = frame.removesuffix(b"\n").removesuffix(b"\r")
        # A boot option in the kernel command line is not a panic report.
        diagnostic = line
        if b"Kernel command line:" in line or b"Command line:" in line:
            diagnostic = re.sub(rb" panic=-1(?= |$)", b" ", line)
        if _FAILURE.search(diagnostic):
            raise ValueError("guest reported a failed or skipped check")
        if _EVENT.search(line):
            if not frame.endswith(b"\n"):
                raise ValueError("unterminated guest event")
            yield line


def verify_guest_log(phase: str, raw: bytes) -> dict:
    """Return bounded evidence for one boot. The caller must compare boot IDs across boots."""
    if not isinstance(phase, str) or phase not in _PHASES:
        raise ValueError("unsupported guest phase")
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_LOG:
        raise ValueError("invalid guest log size or type")
    events = _events(raw)
    name = phase.encode("ascii")
    boot = next(events, b"")
    prefix = b"OUTPOST_GUEST_BOOT " + name + b" "
    boot_id = boot[len(prefix):]
    if (not boot.startswith(prefix) or not _BOOT_ID.fullmatch(boot_id)
            or boot_id == b"00000000-0000-0000-0000-000000000000"):
        raise ValueError("missing or invalid guest boot identity")

    def require(expected):
        if next(events, None) != expected:
            raise ValueError("missing, unexpected or out-of-order guest event")

    tests = []
    for ready, test, *facts in _PHASES[phase]:
        require(ready)
        require(b"=== RUN   " + test)
        for fact in facts:
            require(fact)
        passed = _GO_PASS.fullmatch(next(events, b""))
        if not passed or passed[1] != test:
            raise ValueError("missing exact guest test pass")
        require(b"PASS")
        tests.append(test.decode("ascii"))
    require(b"OUTPOST_GUEST_DONE " + name)
    if next(events, None) is not None:
        raise ValueError("unexpected guest event after completion")
    return {"bootID": boot_id.decode("ascii"), "phase": phase, "tests": tests,
            "logSHA256": hashlib.sha256(raw).hexdigest()}
