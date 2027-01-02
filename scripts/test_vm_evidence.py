#!/usr/bin/env python3
"""Check the VM serial protocol offline, including with assertions disabled."""

import gzip
import hashlib
import io
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

if __package__:
    from .vm_evidence import cut_ready, verify_vm_log
else:
    from vm_evidence import cut_ready, verify_vm_log


POINTS = ("object-durable", "before-complete", "state-durable", "retirement-durable")
RUN = b"=== RUN   TestVMKernelFixture"
PASS = b"--- PASS: TestVMKernelFixture (1.01s)\nPASS"
FIRST = b"OUTPOST_VM_RESTORED bytes=2097152 sha256=" + b"ab" * 32 + b" hardlink=true mode=0640"
SECOND = FIRST.replace(b"ab" * 32, b"cd" * 32)
SETUP = b"OUTPOST_VM_SETUP_PASS retained-cases=4 source-plaintext-and-cache-removed=true"
REFUSED = b"OUTPOST_VM_VOLUME_REFUSED actual-cli=true fallback-state=false"
INITIALIZED = b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-initialize identity-stable=true"
STATUS = b"OUTPOST_VM_VOLUME_ACCEPTED phase=volume-status identity-stable=true"


class VMReserveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vm = runpy.run_path(str(Path(__file__).with_name("check-vm-powerloss.py")))

    def test_strict_reserve_before_disk_and_each_boot(self):
        phases = ["setup"] + [op + ":" + point for point in POINTS for op in ("cut", "verify")]
        phases += ["volume-absent", "volume-wrong", "volume-readonly", "volume-delayed", "volume-status"]
        self.assertEqual(self.vm["PHASES"], tuple(phases))
        require = self.vm["require_workspace_space"]
        volume = SimpleNamespace(f_frsize=4096, f_blocks=5 * (1 << 20))
        for i, phase in enumerate([None] + phases):
            with self.subTest(phase=phase):
                # The initial 4976 MiB include the raw disk. From setup on, the
                # disk and all finished boots are already charged to the volume.
                mib = 4976 if i == 0 else 1024 + (15 - i) * (128 + 8)
                threshold = volume.f_blocks // 5 + (mib << 20) // volume.f_frsize
                for difference in (-1, 0):
                    volume.f_bavail = threshold + difference
                    with self.assertRaisesRegex(RuntimeError, "reserve"):
                        require(volume, phase)
                volume.f_bavail = threshold + 1
                require(volume, phase)
        volume.f_bavail = volume.f_blocks // 5 + (3 << 30) // volume.f_frsize + 1
        with self.assertRaisesRegex(RuntimeError, "reserve"):
            require(volume)
        volume.f_frsize = 0
        with self.assertRaisesRegex(RuntimeError, "capacity"):
            require(volume)

    def test_writer_refuses_before_append(self):
        stream = io.BytesIO()
        writer = self.vm["BoundedOutput"](stream, 8)
        writer.write(b"123")
        with self.assertRaisesRegex(RuntimeError, "limit"):
            writer.write(b"456789")
        self.assertEqual(stream.getvalue(), b"123")
        writer.write(b"45678")
        with self.assertRaisesRegex(RuntimeError, "limit"):
            writer.write(b"x")
        self.assertEqual(stream.getvalue(), b"12345678")

    def test_gzip_trailer_counts_towards_limit(self):
        write = self.vm["write_newc"]
        with tempfile.TemporaryDirectory() as root:
            paths = [Path(root) / name / "fixture.cpio.gz" for name in ("normal", "exact", "short")]
            for path in paths:
                path.parent.mkdir()
            normal, exact, short = paths
            write(normal, {})
            self.assertIn(b"TRAILER!!!", gzip.decompress(normal.read_bytes()))
            size = normal.stat().st_size
            with mock.patch.dict(write.__globals__, MAX_INITRD_BYTES=size):
                write(exact, {})
            self.assertEqual(exact.read_bytes(), normal.read_bytes())
            with mock.patch.dict(write.__globals__, MAX_INITRD_BYTES=size - 1):
                with self.assertRaisesRegex(RuntimeError, "limit"):
                    write(short, {})
            self.assertLess(short.stat().st_size, size)

    def test_optimized_controller_refuses_before_reading_host_state(self):
        with mock.patch.object(self.vm["os"], "getuid", return_value=0, create=True) as uid:
            if __debug__:
                with self.assertRaises(AssertionError):
                    self.vm["resource_admission"]()
                uid.assert_called_once_with()
            else:
                with self.assertRaisesRegex(RuntimeError, "require assertions"):
                    self.vm["resource_admission"]()
                uid.assert_not_called()


def transcript(phase):
    name = phase.encode("ascii")
    lines = [b"[  0.000] Kernel command line: console=ttyS0 panic=-1 rdinit=/init outpost_vm_fixture=1",
             b"OUTPOST_VM_BOOT phase=" + name]
    if phase.startswith("cut:"):
        lines += [RUN, b"OUTPOST_VM_CUT_READY point=" + name.split(b":")[1]]
    else:
        if phase.startswith("verify:"):
            point = name.split(b":")[1]
            lines += [RUN, FIRST, SECOND, b"OUTPOST_VM_KERNEL_RECOVERY_PASS point=" + point +
                      b" unflushed-control-lost=true source-absent=true retained-old-new-restored=true", PASS]
        else:
            for marker in {"setup": [SETUP], "volume-absent": [REFUSED], "volume-readonly": [REFUSED],
                           "volume-wrong": [REFUSED], "volume-delayed": [REFUSED, INITIALIZED],
                           "volume-status": [STATUS]}[phase]:
                lines += [RUN, marker, PASS]
        lines.append(b"OUTPOST_VM_PHASE_DONE phase=" + name + b" code=0")
    return b"\n".join(lines) + b"\n"


class VMEvidenceTest(unittest.TestCase):
    def reject(self, phase, raw, code=0):
        with self.assertRaises(ValueError) as err:
            verify_vm_log(phase, raw, code)
        self.assertNotIn("do-not-log", str(err.exception))

    def test_all_phases_and_every_required_line(self):
        phases = ["setup", "volume-absent", "volume-readonly", "volume-wrong", "volume-delayed", "volume-status"]
        phases += [op + ":" + point for point in POINTS for op in ("cut", "verify")]
        self.assertEqual(len(phases), 14)
        for phase in phases:
            cut = phase.startswith("cut:")
            code = -9 if cut else 0
            raw = transcript(phase)
            with self.subTest(phase=phase):
                for stream in (raw, raw.replace(b"\n", b"\r\n")):
                    evidence = verify_vm_log(phase, stream, code)
                    self.assertEqual(evidence["logSHA256"], hashlib.sha256(stream).hexdigest())
                    self.assertEqual(evidence["markers"], [line.decode() for line in raw.splitlines()
                                                          if line.startswith(b"OUTPOST_VM_")])
                    self.assertEqual(evidence["exitCode"], code)
                    self.assertEqual(evidence["status"], "EXPECTED_GUEST_KERNEL_POWER_CUT" if cut else "PASS")
                lines = raw.splitlines(keepends=True)
                for i in range(1, len(lines)):
                    self.reject(phase, b"".join(lines[:i] + lines[i + 1:]), code)
                    self.reject(phase, b"".join(lines[:i] + lines[i:i + 1] + lines[i:]), code)
                self.reject(phase, raw[:-1], code)
                self.reject(phase, raw, 0 if cut else -9)
                self.reject(phase, raw, float(code))

    def test_only_exact_guest_diagnostics_before_boot(self):
        timing = (b"[    0.003933] Calibrating delay loop (skipped), value calculated using timer "
                  b"frequency.. 4000.01 BogoMIPS (lpj=8000020)")
        bridge = (b"[    2.484014] acpi PNP0A03:00: fail to add MMCONFIG information, "
                  b"can't access extended configuration space under this bridge")
        prefix = timing + b"\r\n" + bridge + b"\n"
        for phase, code in (("setup", 0), ("cut:before-complete", -9), ("verify:before-complete", 0)):
            raw = transcript(phase)
            with self.subTest(phase=phase):
                parsed = verify_vm_log(phase, prefix + raw, code)
                self.assertEqual(parsed["markers"], verify_vm_log(phase, raw, code)["markers"])
                self.assertEqual(parsed["logSHA256"], hashlib.sha256(prefix + raw).hexdigest())
                for diag in (timing, bridge):
                    self.reject(phase, prefix + diag + b"\n" + raw, code)
                    self.reject(phase, raw.replace(RUN, diag + b"\n" + RUN), code)
                    for bad in (diag + b" error", b"do-not-log " + diag, diag[:-1], diag.split(b"] ", 1)[1]):
                        self.reject(phase, bad + b"\n" + raw, code)
                for bad in (b"--- SKIP: TestVMKernelFixture", b"[    0.100000] failed to mount",
                            b"[    0.100000] I/O error", b"panic: fatal", b"Out of memory"):
                    self.reject(phase, prefix + bad + b"\n" + raw, code)

    def test_ready_line_is_not_a_substring(self):
        phase = "cut:state-durable"
        ready = b"OUTPOST_VM_CUT_READY point=state-durable"
        for end in (b"", b"\r", b"\n", b"\r\n"):
            self.assertTrue(cut_ready(phase, ready + end))
        for line in (b"log: " + ready, ready + b"-other", ready + b"\r\r", ready + b"\x00", ready + b"\nmore"):
            self.assertFalse(cut_ready(phase, line))
            self.reject(phase, transcript(phase).replace(ready, line), -9)
        self.assertFalse(cut_ready("cut:unknown", b"OUTPOST_VM_CUT_READY point=unknown"))
        self.assertFalse(cut_ready("cut:retirement-durable", ready))
        self.assertFalse(cut_ready("verify:state-durable", ready))
        for tail in (PASS + b"\n", b"\x00", b"\n", b"unrecognised text\n", b"partial"):
            with self.subTest(tail=tail):
                for stream in (transcript(phase), transcript(phase).replace(b"\n", b"\r\n")):
                    self.reject(phase, stream + tail, -9)

    def test_zero_exit_is_insufficient(self):
        phase = "verify:before-complete"
        raw = transcript(phase)
        done = b"OUTPOST_VM_PHASE_DONE phase=verify:before-complete code=0\n"
        self.reject(phase, done)
        self.reject(phase, b"OUTPOST_VM_BOOT phase=verify:before-complete\nPASS\n" + done)
        for line in (b"testing: warning: no tests to run", b"--- SKIP: TestVMKernelFixture (0.01s)",
                     b"--- FAIL: TestVMKernelFixture (0.02s)", b"panic: do-not-log", b"Out of memory: Killed process"):
            self.reject(phase, raw + line + b"\n")
        for before, after in ((b"point=before-complete", b"point=state-durable"), (FIRST, SECOND),
                              (b"2097152", b"2097151"), (b"mode=0640", b"mode=0600"),
                              (b"hardlink=true", b"hardlink=false"), (b"unflushed-control-lost=true", b"unflushed-control-lost=false"),
                              (b"source-absent=true", b"source-absent=false"), (b"TestVMKernelFixture", b"TestOtherFixture"),
                              (b"code=0", b"code=01"), (b"code=0", b"code=0\x00"), (b"OUTPOST_VM_PHASE_DONE", b"log: OUTPOST_VM_PHASE_DONE")):
            self.reject(phase, raw.replace(before, after))
        self.reject(phase, raw.replace(FIRST + b"\n", b"").replace(PASS, PASS + b"\n" + FIRST))
        self.reject("verify:unknown", raw)
        self.reject(phase, b"x" * (8 << 20) + raw)
        self.reject(phase, raw, False)

    def test_delayed_volume_requires_two_distinct_tests_in_order(self):
        phase = "volume-delayed"
        raw = transcript(phase)
        self.reject(phase, raw.replace(REFUSED, b"TEMP").replace(INITIALIZED, REFUSED).replace(b"TEMP", INITIALIZED))
        self.reject(phase, raw.replace(REFUSED + b"\n" + PASS + b"\n" + RUN, REFUSED))
        self.reject(phase, raw.replace(INITIALIZED, STATUS))
        self.reject(phase, raw.replace(REFUSED, REFUSED.replace(b"fallback-state=false", b"fallback-state=true")))


if __name__ == "__main__":
    unittest.main()
