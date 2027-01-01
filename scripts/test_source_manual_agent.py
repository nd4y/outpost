#!/usr/bin/env python3
"""Exercise manual progress, interruption and recovery with a synthetic CLI."""
import json
import os
from pathlib import Path
import socket
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter
import test_source_schedule_agent as fixture


def document(value):
    return json.dumps(value, separators=(",", ":")).encode()


class ManualAgentTests(unittest.TestCase):
    # Reuse the direct profile and private CLI exports without collecting
    # the schedule tests again.
    cli = fixture.SourceScheduleAgentTests.cli
    completed = fixture.SourceScheduleAgentTests.completed

    def setUp(self):
        fixture.SourceScheduleAgentTests.setUp(self)
        self.sample = dict(format="outpost-source-progress-1", phase="CAPTURING",
                           completedFiles=0, totalFiles=1, observedUnix=self.now)

    def test_manual_cli_requires_the_correct_progress_protocol(self):
        self.agent.schedule_owned = False
        help_info = dict(format="outpost-cli-1", sourceProgress="outpost-source-progress-1")
        with mock.patch.object(self.agent, "_call", return_value=help_info) as call:
            self.agent.verify_manual_cli()
            call.assert_called_once_with("help")
            for bad in (dict(format="outpost-cli-1"), dict(help_info, format="new"),
                        dict(help_info, sourceProgress="other")):
                call.return_value = bad
                with self.assertRaises(RuntimeError):
                    self.agent.verify_manual_cli()

    def test_progress_sample_accepts_only_bounded_capture_measurements(self):
        limit = 128 << 30
        for change in (dict(phase="PLANNED"), dict(totalFiles=4096),
                       dict(currentFileBytes=1, currentFileSize=limit),
                       dict(currentFileBytes=limit, currentFileSize=limit),
                       dict(phase="COMPLETE", completedFiles=1)):
            with self.subTest(change=change):
                sample = dict(self.sample, **change)
                raw = document(sample)
                del sample["format"]
                self.assertEqual(adapter.progress_sample(raw), sample)
        for read, size in ((0, 1), (-1, 1), (2, 1), (1, limit + 1), (True, 1), (1, True), (1.0, 1), (1, "2")):
            with self.subTest(read=read, size=size), self.assertRaises(ValueError):
                adapter.progress_sample(document(dict(self.sample, currentFileBytes=read, currentFileSize=size)))

    def test_progress_sample_rejects_extra_duplicate_oversized_and_inconsistent_fields(self):
        pair = dict(currentFileBytes=1, currentFileSize=2)
        for change in (dict(format="unknown"), dict(path="private"), dict(operation=self.operation),
                       dict(**pair, extra=True), dict(currentFileSize=1), dict(currentFileBytes=1),
                       dict(phase="PLANNED", **pair), dict(completedFiles=1, **pair),
                       dict(phase="SEALED", completedFiles=1, **pair), dict(phase="VERIFYING"),
                       dict(phase="PLANNED", completedFiles=1), dict(phase="COMPLETE"),
                       dict(totalFiles=0), dict(totalFiles=4097), dict(completedFiles=True),
                       dict(completedFiles=2), dict(observedUnix=0), dict(observedUnix=self.now + 86400)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                adapter.progress_sample(document(dict(self.sample, **change)))
        raw = document(self.sample)
        for data in (b"", raw.ljust(257), raw[:-1] + b',"totalFiles":1}'):
            with self.assertRaises(ValueError):
                adapter.progress_sample(data)

    def active(self, operation):
        self.state.update(phase="ACTIVE", operation=operation, receiver=self.receiver,
                          pending=dict(action="RESUME", intentExpiresUnix=self.now + 900))

    def test_manual_active_verifies_the_previous_generation_without_advancing(self):
        self.completed()
        path = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        original = path.stat().st_ino, path.read_bytes()
        pending = "7" * 64
        self.active(pending)
        # A receiver readback for the new operation does not move the signed head.
        upcoming = "8" * 64
        self.state["job"] = dict(generation=upcoming, receipt=dict(
            self.checkpoint["receipt"], operation=pending, generation=upcoming))
        self.state["primaryIngressReadback"] = dict(
            target=self.receiver, generation=upcoming, verification="CIPHERTEXT_READBACK",
            provenance="RECEIVER_ATTESTED", verifiedUnix=self.now)
        result = self.agent.recover_manual(pending, 1, self.generation)
        self.assertEqual(result, dict(sequence=1, generation=self.generation, resumable=True))
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.state["primaryIngressReadback"]["generation"] = self.generation
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(pending, 1, self.generation)
        self.state["primaryIngressReadback"]["generation"] = upcoming
        self.checkpoint["signature"] = fixture.encoded(6, 64)
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(pending, 1, self.generation)
        self.assertEqual((path.stat().st_ino, path.read_bytes()), original)
        self.assertEqual(list(self.checkpoints.iterdir()), [path])

    def test_manual_lost_result_recovers_exact_completion_once_and_preserves_export(self):
        self.active(self.operation)
        progress = mock.Mock(generation="")

        def lost_reply(argv, observer):
            self.assertEqual(argv, [self.agent.op, "source-run", "--bootstrap", self.agent.profile])
            self.assertIs(observer, progress)
            progress.bind.assert_called_once_with(self.operation, "")
            self.completed()
            raise TimeoutError("private diagnostic")

        with mock.patch.object(adapter, "observed_run", side_effect=lost_reply) as run:
            with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                self.agent.capture(0, resume=True, progress=progress)
            run.assert_called_once()
        progress.verifying.assert_called_once_with()
        self.assertEqual(list(self.checkpoints.iterdir()), [])
        expected = dict(sequence=1, generation=self.generation, resumable=False)
        self.assertEqual(self.agent.recover_manual(self.operation, 0, ""), expected)
        path = self.checkpoints / "1.json"
        original = path.stat().st_ino, path.read_bytes()
        self.assertEqual(original[1], document(self.checkpoint))
        self.assertEqual(self.agent.recover_manual(self.operation, 0, ""), expected)
        self.checkpoint["signature"] = fixture.encoded(7, 64)
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(self.operation, 0, "")
        self.assertEqual((path.stat().st_ino, path.read_bytes()), original)
        self.assertEqual(list(self.checkpoints.iterdir()), [path])
        self.assertEqual(self.commands, ["source-status"] + ["source-status", "source-checkpoint"] * 3)

    def test_manual_recovery_refuses_replaced_operation_gap_and_stale_or_missing_head(self):
        self.active(self.operation)
        self.assertEqual(self.agent.recover_manual(self.operation, 0, ""),
                         dict(sequence=0, generation="", resumable=True))
        for operation, previous, generation in (("9" * 64, 0, ""), (self.operation, 1, self.generation),
                                                (self.operation, True, self.generation), (self.operation, 0, "bad")):
            with self.assertRaises(RuntimeError):
                self.agent.recover_manual(operation, previous, generation)
        self.state["pending"]["intentExpiresUnix"] = self.now
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(self.operation, 0, "")
        self.completed()
        for seq, previous, generation in ((1, 1, self.generation), (2, 0, ""), (2, 1, self.generation),
                                          (0, 0, ""), (True, 0, "")):
            self.state["sequence"] = seq
            with self.subTest(seq=seq, previous=previous), self.assertRaises(RuntimeError):
                self.agent.recover_manual(self.operation, previous, generation)
        self.state["sequence"] = 1
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual("9" * 64, 0, "")
        self.assertEqual(set(self.commands), {"source-status"})
        self.active("7" * 64)
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual("7" * 64, 1, self.generation)
        self.assertEqual(self.commands[-1], "source-checkpoint")
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_manual_recovery_rechecks_operation_during_checkpoint_export(self):
        self.completed()

        def replace(argv, **kwargs):
            if argv[1] == "source-checkpoint":
                self.state["operation"] = "9" * 64
            return self.cli(argv, **kwargs)

        with mock.patch.object(adapter.subprocess, "run", side_effect=replace), self.assertRaises(RuntimeError):
            self.agent.recover_manual(self.operation, 0, "")
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_observed_run_separates_datagrams_from_stdout_and_stops_only_its_child(self):
        # No executable or worker thread. Keep the stdout pipe open until
        # observe or terminate, and bound polling even if an event is lost.
        argv = [self.agent.op, "source-run", "--bootstrap", self.agent.profile]
        for stop in (False, True):
            with self.subTest(stop=stop):
                read, write = os.pipe()
                with os.fdopen(read, "rb") as stdout, os.fdopen(write, "wb") as sink:
                    child = mock.MagicMock(stdout=stdout, returncode=None)
                    child.__enter__.return_value = child
                    child.poll.side_effect = lambda: child.returncode
                    progress = mock.Mock()
                    progress.stop.is_set.return_value = stop

                    def finish(code):
                        if code == 0:
                            sink.write(b"only stdout")
                        sink.close()
                        child.returncode = code

                    progress.observe.side_effect = lambda sample: finish(0)
                    child.terminate.side_effect = lambda: finish(-15)

                    def launch(command, **kwargs):
                        fd, = kwargs["pass_fds"]
                        self.assertEqual(command, [*argv, "--capture-progress-fd", str(fd)])
                        self.assertEqual(kwargs["env"], {})
                        self.assertEqual(kwargs["stderr"], adapter.subprocess.DEVNULL)
                        if not stop:
                            with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                                sender.setblocking(False)
                                sender.send(document(dict(self.sample, path="private")))
                                sender.send(document(self.sample).ljust(257))
                                sender.send(document(self.sample))
                        return child

                    with mock.patch.object(adapter.subprocess, "Popen", side_effect=launch) as popen, \
                            mock.patch.object(adapter.time, "monotonic", side_effect=[0] * 12 + [601]):
                        if stop:
                            with self.assertRaises(ValueError):
                                adapter.observed_run(argv, progress)
                            child.terminate.assert_called_once_with()
                            progress.observe.assert_not_called()
                        else:
                            self.assertEqual(adapter.observed_run(argv, progress), b"only stdout")
                            child.terminate.assert_not_called()
                            sample = dict(self.sample)
                            del sample["format"]
                            progress.observe.assert_called_once_with(sample)
                    popen.assert_called_once()
                    child.kill.assert_not_called()
                    child.wait.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
