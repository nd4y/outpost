"""Verify one complete serial transcript from check-vm-powerloss.py."""

import hashlib
import io
import re


_POINTS = ("object-durable", "before-complete", "state-durable", "retirement-durable")
_CUTS = {f"cut:{point}": f"OUTPOST_VM_CUT_READY point={point}".encode() for point in _POINTS}
_REFUSED = b"OUTPOST_VM_VOLUME_REFUSED actual-cli=true fallback-state=false"

# Each item requires a separate invocation of the Go test inside this boot.
_COMPLETED = {
    "setup": (b"OUTPOST_VM_SETUP_PASS retained-cases=4 source-plaintext-and-cache-removed=true",),
    **{
        f"verify:{point}": (
            f"OUTPOST_VM_KERNEL_RECOVERY_PASS point={point} unflushed-control-lost=true "
            "source-absent=true retained-old-new-restored=true".encode(),
        )
        for point in _POINTS
    },
    "volume-absent": (_REFUSED,),
    "volume-wrong": (_REFUSED,),
    "volume-readonly": (_REFUSED,),
    "volume-delayed": (
        _REFUSED,
        b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-initialize identity-stable=true",
    ),
    "volume-status": (b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-status identity-stable=true",),
}

_RUN = b"=== RUN   TestVMKernelFixture"
_PASS = re.compile(rb"--- PASS: TestVMKernelFixture \((?:0|[1-9][0-9]*)\.[0-9]{2}s\)")
_RESTORED = re.compile(rb"OUTPOST_VM_RESTORED bytes=2097152 sha256=([0-9a-f]{64}) hardlink=true mode=0640")
_EVENT = re.compile(rb"OUTPOST_|===\s*(?:RUN|PAUSE|CONT|NAME|ATTR)|---\s*PASS|\bPASS\b")
_FAILURE = re.compile(
    rb"(?<![a-z0-9])(?:skip(?:ped|ping)?|fail(?:ed|ure|ing)?|error|panic(?:ked)?|"
    rb"oom(?:kill(?:er|ed)?)?|out of memory|killed process|no tests to run)(?![a-z0-9])",
    re.IGNORECASE,
)


def cut_ready(phase: str, line: bytes) -> bool:
    """Match one exact serial line, including when the reader already consumed LF."""
    return (isinstance(phase, str) and phase in _CUTS and isinstance(line, bytes)
            and line.removesuffix(b"\n").removesuffix(b"\r") == _CUTS[phase])


# The stock PC guest reports timer-based calibration and a PCI bridge
# without extended configuration space before /init. Neither is a test
# result. Keep the entire transcript covered by the original SHA-256.
_STAMP = rb"\[ {0,6}[0-9]{1,6}\.[0-9]{6}\] "
_BOOT_DIAGNOSTICS = (
    re.compile(_STAMP + rb"Calibrating delay loop \(skipped\), value calculated using timer frequency\.\. "
               rb"[0-9]{1,8}\.[0-9]{2} BogoMIPS \(lpj=[0-9]{1,12}\)"),
    re.compile(_STAMP + rb"acpi PNP0A03:00: fail to add MMCONFIG information, "
               rb"can't access extended configuration space under this bridge"),
)


def _events(raw):
    allowed = set(_BOOT_DIAGNOSTICS)
    for frame in io.BytesIO(raw):
        line = frame.removesuffix(b"\n").removesuffix(b"\r")
        # The guest boots with panic=-1 on the Linux command line.
        diagnostic = line
        if b"Command line:" in line or b"Kernel command line:" in line:
            diagnostic = re.sub(rb" panic=-1(?= |$)", b" ", line)
        if _FAILURE.search(diagnostic):
            match = next((pattern for pattern in allowed if pattern.fullmatch(line)), None)
            if match is None or not frame.endswith(b"\n"):
                raise ValueError("VM reported a failed or skipped check")
            allowed.remove(match)
            continue
        if _EVENT.search(line):
            allowed.clear()
            if not frame.endswith(b"\n"):
                raise ValueError("unterminated VM event")
            yield line


def verify_vm_log(phase: str, raw: bytes, exit_code: int) -> dict:
    """Check the guest protocol and Linux QEMU exit together. Keep only known markers."""
    if not isinstance(phase, str) or (phase not in _CUTS and phase not in _COMPLETED):
        raise ValueError("unsupported VM phase")
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 8 << 20:
        raise ValueError("invalid VM log size or type")
    cut = phase in _CUTS
    if type(exit_code) is not int or exit_code != (-9 if cut else 0):
        raise ValueError("unexpected VM exit status")
    events = _events(raw)
    markers = []

    def require(expected):
        if next(events, None) != expected:
            raise ValueError("missing, unexpected or out-of-order VM event")
        if expected.startswith(b"OUTPOST_VM_"):
            markers.append(expected.decode("ascii"))

    def restored():
        line = next(events, b"")
        match = _RESTORED.fullmatch(line)
        if not match:
            raise ValueError("missing or invalid VM restoration")
        markers.append(line.decode("ascii"))
        return match[1]

    require(b"OUTPOST_VM_BOOT phase=" + phase.encode("ascii"))
    if cut:
        require(_RUN)
        require(_CUTS[phase])
        # The fixture sleeps immediately after the marker. Even unrecognised
        # output would mean this is not the transcript of the requested cut.
        if not raw.endswith((_CUTS[phase] + b"\n", _CUTS[phase] + b"\r\n")):
            raise ValueError("unexpected data after VM cut")
    else:
        for result in _COMPLETED[phase]:
            require(_RUN)
            if phase.startswith("verify:"):
                # The guest checks both random fixture versions against their saved hashes.
                old = restored()
                if restored() == old:
                    raise ValueError("VM did not restore two distinct versions")
            require(result)
            if not _PASS.fullmatch(next(events, b"")):
                raise ValueError("missing exact VM kernel fixture pass")
            require(b"PASS")
        require(b"OUTPOST_VM_PHASE_DONE phase=" + phase.encode("ascii") + b" code=0")
    if next(events, None) is not None:
        raise ValueError("unexpected VM event after phase")
    return {
        "status": "EXPECTED_GUEST_KERNEL_POWER_CUT" if cut else "PASS",
        "exitCode": exit_code,
        "markers": markers,
        "logSHA256": hashlib.sha256(raw).hexdigest(),
    }
