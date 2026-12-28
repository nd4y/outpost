"""Check the evidence boundary without invoking the container runtime."""
import importlib.util
import json
from pathlib import Path
import unittest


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

    def test_passing_exit_requires_exact_test_and_no_skip(self):
        package, name, *_ = capacity.FIXTURES[0]
        raw = f"=== RUN   {name}\n--- PASS: {name} (0.25s)\nPASS\n".encode()
        capacity.require_pass(package, name, raw)
        for changed in (raw.replace(b"--- PASS:", b"--- SKIP:"), raw[:-1],
                        raw + b"extra\n", raw.replace(name.encode(), b"AnotherTest")):
            with self.assertRaises(ValueError):
                capacity.require_pass(package, name, changed)


if __name__ == "__main__":
    unittest.main()
