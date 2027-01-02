"""Check the evidence boundary without invoking the container runtime."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("capacity", Path(__file__).with_name("check-capacity-fixtures.py"))
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


class EvidenceTests(unittest.TestCase):
    def test_only_known_start_categories(self):
        for diagnostic, category in (
            ("invalid tmpfs option example", "TMPFS_OPTION"),
            ("permission denied", "DENIED"),
            ("exec format error", "EXEC_FORMAT"),
            ("no such file or directory", "MISSING"),
            ("failed to initialize logging", "LOG_DRIVER"),
            ("unrecognized detail", "OTHER"),
        ):
            for on_state in (True, False):
                detail = diagnostic + " /synthetic-private-path/example"
                state = {"Status": "created", "ExitCode": 128, "OOMKilled": False,
                         "Error": detail if on_state else ""}
                got = capacity.failure_details("peer", state, 1, b"", b"" if on_state else detail.encode())
                self.assertEqual(got, {"class": "START_" + category, "source": None,
                                       "dockerExit": 1, "exit": None, "oom": False})
                self.assertNotIn("private", json.dumps(got))

    def test_fixture_refusal_has_only_public_location(self):
        state = {"Status": "exited", "ExitCode": 1, "OOMKilled": False, "Error": ""}
        output = (b"    private_test.go:5: private value\n"
                  b"    ack_capacity_linux_test.go:51: expected a restricted private tmpfs\n")
        got = capacity.failure_details("peer", state, 1, output, b"")
        self.assertEqual(got["class"], "MOUNT_FLAGS")
        self.assertEqual(got["source"], "ack_capacity_linux_test.go:51")
        self.assertNotIn("private", json.dumps(got))
        self.assertIsNone(capacity.failure_details("volume", state, 1, output, b"")["source"])

    def test_cold_replica_errors_report_only_the_phase(self):
        state = {"Status": "exited", "ExitCode": 1, "OOMKilled": False, "Error": ""}
        output = b"    transition_linux_test.go:167: initialize private replica: /private/test: no such file or directory\n"
        got = capacity.failure_details("volume", state, 1, output, b"")
        self.assertEqual(got["class"], "SEED_REPLICA")
        self.assertNotIn("private", json.dumps(got))

    def test_passing_exit_requires_exact_test_and_no_skip(self):
        package, name, *_ = capacity.FIXTURES[0]
        raw = f"=== RUN   {name}\n--- PASS: {name} (0.25s)\nPASS\n".encode()
        capacity.require_pass(package, name, raw)
        for changed in (raw.replace(b"--- PASS:", b"--- SKIP:"), raw[:-1],
                        raw + b"extra\n", raw.replace(name.encode(), b"AnotherTest")):
            with self.assertRaises(ValueError):
                capacity.require_pass(package, name, changed)


    def test_volume_evidence_requires_a_real_migration_and_tmpfs_refusal(self):
        package, name, *_ = capacity.FIXTURES[2]
        def ok(test):
            return f"=== RUN   {test}\n--- PASS: {test} (0.25s)\n".encode()
        move, refusal = ok(name), ok(capacity.TMPFS_REFUSAL)
        for raw in (move + refusal, refusal + move):
            capacity.require_pass(package, name, raw + b"PASS\n")
        for raw in (move, refusal, move * 2, refusal * 2, move + refusal * 2,
                    move + refusal.replace(b"--- PASS:", b"--- SKIP:")):
            with self.assertRaises(ValueError):
                capacity.require_pass(package, name, raw + b"PASS\n")

    def test_bind_allowlist(self):
        executable = Path("/workspace/bin")
        volumes = {"/fixture/" + n: Path("/workspace") / n for n in capacity.disks.NAMES}
        bind = dict(Type="bind", RW=False, Source=str(executable), Destination="/outpost-test")
        rw = [dict(Type="bind", RW=True, Source=str(src), Destination=dst) for dst, src in volumes.items()]
        capacity.check_binds([bind], executable, {})
        capacity.check_binds([*rw, bind], executable, volumes)
        for mounts in ([bind], [bind, *rw, rw[0]], [dict(bind, RW=True), *rw],
                       [bind, dict(rw[0], Source=rw[1]["Source"]), *rw[1:]],
                       [bind, dict(rw[0], RW=False), *rw[1:]], [bind, *rw, dict(Type="volume")]):
            with self.assertRaises(ValueError):
                capacity.check_binds(mounts, executable, volumes)
        with self.assertRaises(ValueError):
            capacity.check_binds([bind, *rw], executable, {})

    def test_no_disk_operations_on_other_runners_or_paths(self):
        with mock.patch.object(capacity.disks, "run") as action:
            for scope, folder in (("self-hosted", "capacity-fixtures/volume"),
                                  ("github-hosted", "different/place")):
                with mock.patch.dict(capacity.os.environ, {
                    "GITHUB_ACTIONS": "true", "RUNNER_TEMP": "/test", "OUTPOST_RUNNER_SCOPE": scope,
                }, clear=True):
                    with self.assertRaises(ValueError), capacity.disks.volumes(Path("/test") / folder):
                        self.fail("unexpected mount")
            action.assert_not_called()

    def test_independent_loop_mounts(self):
        disks = capacity.disks
        target = Path("/work/original")
        line = "99 15 7:0 / /work/original rw,nosuid,nodev,noexec - ext4 /dev/loop0 rw"
        self.assertEqual(disks.parse_mount([line], target), (99, "7:0", disks.FLAGS))
        for lines in ([], [line, line], [line.replace("ext4", "tmpfs")],
                      [line.replace("7:0", "8:0")], [line.replace("/dev/loop0", "/dev/sda")],
                      [line.replace(" / ", " /subfolder ")]):
            with self.assertRaises(ValueError):
                disks.parse_mount(lines, target)
        disks.check_distinct([(1, 101), (2, 102), (3, 103)])
        for last in ((3, 101), (3, 0), (1, 103)):
            with self.assertRaises(ValueError):
                disks.check_distinct([(1, 101), (2, 102), last])


if __name__ == "__main__":
    unittest.main()
