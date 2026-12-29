#!/usr/bin/env python3
"""Synthetic serial transcripts for the isolated guest evidence checker."""

import hashlib
import sys
import unittest

sys.dont_write_bytecode = True
if __package__:
    from .guest_evidence import verify_guest_log
else:
    from guest_evidence import verify_guest_log


BOOT = "a39b6e54-4fd7-46fd-a207-2e90835da672"
BTRFS = """OUTPOST_GUEST_BTRFS_READY
=== RUN   TestNativeBtrfsMeasuredBudgetAndReplay
--- PASS: TestNativeBtrfsMeasuredBudgetAndReplay (10.02s)
PASS"""
LIFECYCLE = """OUTPOST_GUEST_BTRFS_PRODUCER
=== RUN   TestNativeBtrfsProducerReusesExactKernelSnapshot
--- PASS: TestNativeBtrfsProducerReusesExactKernelSnapshot (0.32s)
PASS
OUTPOST_GUEST_BTRFS_PREPARED
=== RUN   TestPreparedBtrfsSnapshotRestoresIndependentVersions
--- PASS: TestPreparedBtrfsSnapshotRestoresIndependentVersions (1.14s)
PASS
OUTPOST_GUEST_BTRFS_RELEASE
=== RUN   TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease
--- PASS: TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease (0.01s)
PASS"""
ENROLL = """OUTPOST_GUEST_VOLUME mounted
=== RUN   TestVMUnlockFixture
OUTPOST_VM_VOLUME_ACCEPTED phase=volume-initialize identity-stable=true
OUTPOST_GUEST_WORKER phase=unlock-enroll
--- PASS: TestVMUnlockFixture (0.01s)
PASS"""
COLD = """OUTPOST_GUEST_VOLUME locked
=== RUN   TestVMUnlockFixture
OUTPOST_VM_VOLUME_REFUSED actual-cli=true fallback-state=false
OUTPOST_GUEST_WORKER phase=unlock-locked
--- PASS: TestVMUnlockFixture (0.00s)
PASS
OUTPOST_GUEST_VOLUME unmounted
=== RUN   TestVMUnlockFixture
OUTPOST_VM_VOLUME_REFUSED actual-cli=true fallback-state=false
OUTPOST_GUEST_WORKER phase=unlock-unmounted
--- PASS: TestVMUnlockFixture (0.01s)
PASS
OUTPOST_GUEST_VOLUME mounted
=== RUN   TestVMUnlockFixture
OUTPOST_VM_VOLUME_ACCEPTED phase=volume-status identity-stable=true
OUTPOST_GUEST_WORKER phase=unlock-status
--- PASS: TestVMUnlockFixture (0.20s)
PASS"""
PRESSURE = (
    "OUTPOST_GUEST_BTRFS_PRESSURE\n"
    "=== RUN   TestBtrfsReceiverOutageRetainsMeasuredSnapshot\n"
    "OUTPOST_GUEST_BTRFS_USAGE before=0,0,67108864,1456543210,1234567 "
    "held=2200000,0,69308864,1400000000,2000000 changed=2200000,2100000,67208864,1390000000,2000000 "
    "released=0,0,67108864,1400000000,2000000\n"
    "--- PASS: TestBtrfsReceiverOutageRetainsMeasuredSnapshot (1.00s)\nPASS"
)
MEASUREMENTS = {
    stage: dict(zip(("referencedBytes", "exclusiveBytes", "growthReserveBytes", "freeBytes", "metadataBytes"), values))
    for stage, values in (
        ("before", (0, 0, 67108864, 1456543210, 1234567)),
        ("held", (2200000, 0, 69308864, 1400000000, 2000000)),
        ("changed", (2200000, 2100000, 67208864, 1390000000, 2000000)),
        ("released", (0, 0, 67108864, 1400000000, 2000000)),
    )
}
CASES = {
    "btrfs-pressure": (PRESSURE, ["TestBtrfsReceiverOutageRetainsMeasuredSnapshot"]),
    "btrfs": (BTRFS, ["TestNativeBtrfsMeasuredBudgetAndReplay"]),
    "btrfs-lifecycle": (LIFECYCLE, [
        "TestNativeBtrfsProducerReusesExactKernelSnapshot",
        "TestPreparedBtrfsSnapshotRestoresIndependentVersions",
        "TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease",
    ]),
    "unlock-enroll": (ENROLL, ["TestVMUnlockFixture"]),
    "unlock-cold": (COLD, ["TestVMUnlockFixture"] * 3),
}


def transcript(phase, body):
    return f"OUTPOST_GUEST_BOOT {phase} {BOOT}\n{body}\nOUTPOST_GUEST_DONE {phase}\n".encode()


class GuestEvidenceTests(unittest.TestCase):
    def test_exact_phases_allow_system_messages_and_hash_unmodified_bytes(self):
        for phase, (body, tests) in CASES.items():
            log = b"[    0.000000] Command line: console=ttyS0 panic=-1 rdinit=/init\n"
            log += b"[    0.000000] Kernel command line: console=ttyS0 panic=-1 rdinit=/init\n"
            log += transcript(phase, body.replace("\n=== RUN", "\n[ 1.0] mounted filesystem\n=== RUN"))
            log += b"[ 2.0] reboot: Power down\n"
            for ending in (b"\n", b"\r\n"):
                with self.subTest(phase=phase, ending=ending):
                    raw = log.replace(b"\n", ending)
                    self.assertEqual(verify_guest_log(phase, raw), {
                        "phase": phase, "bootID": BOOT, "tests": tests,
                        "logSHA256": hashlib.sha256(raw).hexdigest(),
                        **({"measurements": MEASUREMENTS} if phase == "btrfs-pressure" else {}),
                    })

    def test_each_event_is_required_once_in_order_and_on_its_own_line(self):
        for phase, (body, _) in CASES.items():
            lines = transcript(phase, body).splitlines(keepends=True)
            for i, line in enumerate(lines):
                mutations = [[], [line, line], [b"diagnostic: " + line], [line[:-1] + b" extra\n"]]
                for n, replacement in enumerate(mutations):
                    with self.subTest(phase=phase, index=i, mutation=n), self.assertRaises(ValueError):
                        verify_guest_log(phase, b"".join(lines[:i] + replacement + lines[i + 1:]))
                if i:
                    swapped = lines.copy()
                    swapped[i - 1], swapped[i] = swapped[i], swapped[i - 1]
                    with self.subTest(phase=phase, swapped=i), self.assertRaises(ValueError):
                        verify_guest_log(phase, b"".join(swapped))

    def test_btrfs_lifecycle_binds_each_result_to_its_step_and_boot(self):
        phase = "btrfs-lifecycle"
        lines = LIFECYCLE.splitlines()
        producer, prepared, release = lines[:4], lines[4:8], lines[8:]
        for case, changed in (
            ("wrong order", prepared + producer + release),
            ("reused run and pass", producer + [prepared[0]] + producer[1:] + release),
            ("other pass", producer + prepared[:2] + release[2:] + release),
            ("old budget test", producer + prepared + BTRFS.splitlines()),
            ("extra worker", producer + prepared + ["OUTPOST_GUEST_WORKER phase=unlock-status"] + release),
            ("second boot", producer + prepared + [
                "OUTPOST_GUEST_DONE btrfs-lifecycle",
                "OUTPOST_GUEST_BOOT btrfs-lifecycle 1bf8267b-ee89-4702-baa5-4c7d93270c24",
            ] + release),
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                verify_guest_log(phase, transcript(phase, "\n".join(changed)))
        with self.assertRaises(ValueError):
            verify_guest_log("btrfs", transcript("btrfs", LIFECYCLE))

    def test_btrfs_pressure_binds_growth_to_held_snapshot_and_release(self):
        phase = "btrfs-pressure"
        # Match the guest's MinFreeBytes in every phase. Growth alone is insufficient.
        for stage, sample in MEASUREMENTS.items():
            current = f"{stage}=" + ",".join(str(n) for n in sample.values())
            self.assertEqual(PRESSURE.count(current), 1)
            minimum = sample["growthReserveBytes"] + (16 << 20)
            for margin in (0, -1):
                with self.subTest(stage=stage, margin=margin):
                    updated = dict(sample, freeBytes=minimum + margin)
                    replacement = f"{stage}=" + ",".join(str(n) for n in updated.values())
                    raw = transcript(phase, PRESSURE.replace(current, replacement))
                    if margin == 0:
                        self.assertEqual(verify_guest_log(phase, raw)["measurements"][stage], updated)
                    else:
                        with self.assertRaises(ValueError):
                            verify_guest_log(phase, raw)
        # Exactly 2 MiB growth from a nonzero baseline, a changed reference
        # count, and less free space on release are all valid.
        exact = PRESSURE.replace("2200000,0,69308864", "2097152,2848,69203168")
        exact = exact.replace("1390000000,2000000", "2147483648,2147483648")
        actual = verify_guest_log(phase, transcript(phase, exact))["measurements"]
        self.assertEqual(actual["changed"]["exclusiveBytes"] - actual["held"]["exclusiveBytes"], 2 << 20)
        limit = PRESSURE.replace("2200000,2100000,67208864,1390000000", "2147483648,2147483648,67108864,83886080")
        result = verify_guest_log(phase, transcript(phase, limit))["measurements"]
        self.assertEqual(result["changed"]["referencedBytes"], 1 << 31)
        for old, new in (
            ("before=0,0", "before=1,1"), ("released=0,0", "released=1,1"),
            ("held=", "before="), (" changed=", "  changed="),
            ("held=2200000", "held=02200000"), ("held=2200000", "held=+2200000"),
            ("before=0,0", "before=0,-0"), ("before=0,0", "before=0,0,0"),
            ("2200000,0,69308864", "2097151,0,69206015"),
            ("2200000,0,69308864", "2200000,2849,69306015"),
            ("2200000,2100000,67208864", "2200000,2200001,67108863"),
            ("2200000,2100000,67208864", "2147483649,2147483648,67108865"),
            ("69308864", "69308865"), ("1390000000", "67208863"),
            ("1390000000", "2147483649"), ("1234567", "0"), ("1234567", "2147483649"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                verify_guest_log(phase, transcript(phase, PRESSURE.replace(old, new, 1)))
        for other, (body, _) in CASES.items():
            if other == phase:
                continue
            with self.subTest(other=other, direction="in"), self.assertRaises(ValueError):
                verify_guest_log(phase, transcript(phase, body))
            with self.subTest(other=other, direction="out"), self.assertRaises(ValueError):
                verify_guest_log(other, transcript(other, PRESSURE))

    def test_cold_boot_checks_refusals_individually_before_status(self):
        steps = COLD.splitlines()
        for changed in (
            "\n".join(steps[6:12] + steps[:6] + steps[12:]),
            "\n".join(steps[:6] * 2 + steps[12:]),
            COLD.replace("actual-cli=true", "actual-cli=false", 1),
            COLD.replace("fallback-state=false", "fallback-state=true", 1),
            COLD.replace("identity-stable=true", "identity-stable=false"),
            COLD.replace("volume-status", "volume-initialize"),
            COLD.replace("unlock-unmounted", "unlock-locked"),
        ):
            with self.assertRaises(ValueError):
                verify_guest_log("unlock-cold", transcript("unlock-cold", changed))

    def test_failed_or_unexpected_output_invalidates_even_a_complete_run(self):
        raw = transcript("btrfs", BTRFS)
        for line in (b"--- SKIP: TestIgnored (0.00s)", b"--- FAIL: TestExtra (0.12s)", b"FAIL",
                     b"ERROR: invalid setup", b"panic: private details", b"Kernel panic - not syncing",
                     b"Kernel command line: panic=-1 Kernel panic", b"Command line: panic=-1extra",
                     b"OOM", b"oom-kill: task=init", b"Out of memory: Killed process 123",
                     b"testing: warning: no tests to run", b"=== RUN   TestOther",
                     b"    --- PASS: TestNativeBtrfsMeasuredBudgetAndReplay/child (0.00s)",
                     b"OUTPOST_GUEST_VOLUME mounted", b"OUTPOST_VM_VOLUME_ACCEPTED",
                     b"diagnostic: OUTPOST_GUEST_DONE btrfs", b"PASS"):
            for log in (line + b"\n" + raw, raw + line + b"\r\n", raw.replace(b"\nPASS\n", b"\n" + line + b"\nPASS\n")):
                with self.subTest(line=line), self.assertRaises(ValueError) as raised:
                    verify_guest_log("btrfs", log)
                self.assertNotIn("private details", str(raised.exception))

    def test_malformed_identity_phase_go_format_and_framing(self):
        raw = transcript("btrfs", BTRFS)
        for phase in ("unknown", "unlock-cold", "unlock-enroll", None, []):
            with self.assertRaises(ValueError):
                verify_guest_log(phase, raw)
        for broken in (raw.replace(BOOT.encode(), b"not-a-uuid"),
                       raw.replace(BOOT.encode(), b"00000000-0000-0000-0000-000000000000"),
                       raw.replace(b"BOOT btrfs", b"BOOT unlock-enroll"),
                       raw.replace(b"DONE btrfs", b"DONE unlock-cold"),
                       raw.replace(b"=== RUN   ", b"=== RUN  "),
                       raw.replace(b"--- PASS: Test", b"--- PASS: TestOther"),
                       raw.replace(b"10.02s", b"NaNs"), raw.replace(b"10.02s", b"10x02s"),
                       raw.replace(b"\nPASS\n", b"\nnot evidence\rPASS\n"),
                       raw.replace(b"\n", b"\r"), raw[:-1], raw + raw, b"", None, raw.decode()):
            with self.assertRaises(ValueError):
                verify_guest_log("btrfs", broken)

    def test_byte_limit_includes_system_output(self):
        raw = transcript("unlock-enroll", ENROLL)
        log = b"x" * ((8 << 20) - len(raw) - 1) + b"\n" + raw
        self.assertEqual(verify_guest_log("unlock-enroll", log)["tests"], ["TestVMUnlockFixture"])
        with self.assertRaises(ValueError):
            verify_guest_log("unlock-enroll", log + b"\n")


if __name__ == "__main__":
    unittest.main()
