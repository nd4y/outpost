#!/usr/bin/env python3
"""Exercise the private CLI runner with local synthetic Python children only."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import queue
import signal
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import recovery_child as runner


PRELUDE = """
import os, signal, socket, sys
guard = int(sys.argv[1])
if os.read(0, 1) != b"":
    raise RuntimeError("unexpected input")
def wait():
    os.write(guard, b"R")
    if os.read(guard, 1) != b"X":
        raise RuntimeError("missing release")
"""
CHANNEL = """
if len(sys.argv) != 4 or sys.argv[2] != "--restore-control-fd":
    raise RuntimeError("unexpected arguments")
channel = socket.socket(fileno=int(sys.argv[3]))
if (channel.family != socket.AF_UNIX or channel.type != socket.SOCK_DGRAM
        or channel.getsockname() or channel.getpeername()):
    raise RuntimeError("unexpected progress transport")
"""


def sample(checked, total=3, **other):
    return json.dumps(dict(format="outpost-restore-progress-1", checked=checked, total=total, **other)).encode()


class RecoveryChildTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name).resolve()
        self.child = runner.RecoveryChild()
        # The inherited guard doubles as a barrier. No sleeps or named sockets.
        self.parent, self.guard = socket.socketpair()
        self.parent.settimeout(5)
        self.addCleanup(self.guard.close)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(self.pool.shutdown)
        self.addCleanup(self.parent.close)

    def argv(self, script):
        return [sys.executable, "-I", "-B", "-c", PRELUDE + script, str(self.guard.fileno())]

    def start(self, script, *, progress):
        return self.pool.submit(self.child.run, self.argv(script), self.state, self.guard.fileno(), 10,
                                progress=progress)

    def observe_samples(self):
        observed = queue.Queue()
        accept = self.child._sample

        def record(raw):
            accept(raw)
            observed.put(self.child.view())

        patch = mock.patch.object(self.child, "_sample", side_effect=record)
        patch.start()
        self.addCleanup(patch.stop)
        return observed

    def test_exact_environment_guard_and_bounded_result_without_progress(self):
        argv = self.argv("""
if len(sys.argv) != 2:
    raise RuntimeError("unexpected progress arguments")
with open("/proc/self/environ", "rb") as f:
    env = dict(item.split(b"=", 1) for item in f.read().split(b"\\0") if item)
if set(env) != {b"HOME", b"TMPDIR", b"PATH"} or env[b"PATH"] != b"/usr/bin:/bin" or env[b"HOME"] != env[b"TMPDIR"]:
    raise RuntimeError("unexpected environment")
os.write(guard, env[b"HOME"])
os.write(1, b"a" * 8192)
os.write(2, b"b" * 8192)
sys.exit(4)
""")
        with mock.patch.object(runner.socket, "socketpair", side_effect=AssertionError):
            result = self.child.run(argv, self.state, self.guard.fileno(), 10, progress=False)
        self.assertEqual(self.parent.recv(4096), os.fsencode(self.state))
        self.assertEqual(vars(result), dict(returncode=4, stdout=b"a" * 8192, stderr=b"b" * 8192))
        self.assertEqual(self.child.view(), dict(stopping=False))
        self.assertFalse(self.child.stop())
        with self.assertRaises(RuntimeError):
            self.child.run(argv, self.state, self.guard.fileno(), 10, progress=False)

    def test_progress_ignores_invalid_regressing_and_oversized_datagrams(self):
        invalid = [b"", b"\xff", b"[]", b"{", b'{"checked":0}', sample(1, path="private"),
                   sample(1).replace(b'"checked": 1', b'"checked": 0, "checked": 1'),
                   sample(1).replace(b"progress-1", b"progress-2"),
                   sample(1).ljust(257), sample(True), sample(1.0), sample(-1), sample(4),
                   sample(1, True), sample(1, "3"), sample(0, 0), sample(1, 524289)]
        frames = invalid + [sample(0), sample(2), sample(1), sample(2), sample(3, 5), sample(3)]
        observed = self.observe_samples()
        script = CHANNEL + f"""
for frame in {frames!r}:
    channel.send(frame)
wait()
os.write(1, b"receipt")
"""
        future = self.start(script, progress=True)
        self.assertEqual(self.parent.recv(1), b"R")
        for _ in invalid:
            self.assertEqual(observed.get(timeout=5), dict(stopping=False))
        for checked in (0, 2, 2, 2, 2, 3):
            self.assertEqual(observed.get(timeout=5), dict(stopping=False, checked=checked, total=3))
        self.parent.sendall(b"X")
        result = future.result(timeout=5)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"receipt", b""))
        self.assertFalse(self.child.stop())

    def test_legacy_invalid_and_unrequested_controls_never_enable_actions(self):
        self.assertFalse(self.child.pause())
        self.assertFalse(self.child.resume())
        invalid = [sample(1, control=0), sample(1, paused=False),
                   sample(1, control=False, paused=False), sample(1, control=0.0, paused=False),
                   sample(1, control=-1, paused=False), sample(1, control=2147483648, paused=False),
                   sample(1, control=0, paused=0), sample(1, control=0, paused=True),
                   sample(1, control=1, paused=True), sample(1, control=0, paused=False, extra=True)]
        observed = self.observe_samples()
        frames = invalid + [sample(1)]
        future = self.start(CHANNEL + f"""
for frame in {frames!r}:
    channel.send(frame)
wait()
channel.send({sample(1, control=0, paused=False)!r})
channel.send({sample(2, control=1, paused=True)!r})
channel.send({sample(2)!r})
channel.send({sample(3, control=0, paused=False)!r})
wait()
""", progress=True)
        for _ in invalid:
            self.assertEqual(observed.get(timeout=5), dict(stopping=False))
        self.assertEqual(observed.get(timeout=5), dict(stopping=False, checked=1, total=3))
        self.assertEqual(self.parent.recv(1), b"R")
        self.assertFalse(self.child.pause())
        self.assertFalse(self.child.resume())
        self.parent.sendall(b"X")
        for checked in (1, 1, 1, 3):
            self.assertEqual(observed.get(timeout=5), dict(stopping=False, checked=checked, total=3,
                                                           control=0, paused=False, transition=""))
        self.assertEqual(self.parent.recv(1), b"R")
        self.assertFalse(self.child.pause())
        self.assertFalse(self.child.resume())
        self.parent.sendall(b"X")
        self.assertEqual(future.result(timeout=5).returncode, 0)

    def test_pause_resume_retries_and_confirms_same_block_count(self):
        observed = self.observe_samples()
        invalid = [sample(1, control=2, paused=False), sample(2, control=1, paused=False),
                   sample(0, control=1, paused=True), sample(3, control=1, paused=True),
                   sample(1, 4, control=1, paused=True)]
        stale = [sample(2, control=0, paused=False), sample(2, control=1, paused=True),
                 sample(2, control=1, paused=False), sample(2, control=2, paused=False)]
        script = CHANNEL + f"""
def expect(command, previous=None):
    raw = channel.recv(128)
    while raw == previous:
        raw = channel.recv(128)
    if raw != command:
        raise RuntimeError("incorrect control command")
channel.send({sample(0, control=0, paused=False)!r})
expect(b"pause 1")
channel.send({sample(1, control=0, paused=False)!r})
expect(b"pause 1")  # no acknowledgment on the first attempt
for frame in {invalid!r}:
    channel.send(frame)
channel.send({sample(1, control=1, paused=True)!r})
for frame in {stale!r}:
    channel.send(frame)
expect(b"resume 2", b"pause 1")
channel.send({sample(1, control=2, paused=False)!r})
expect(b"pause 3", b"resume 2")
channel.send({sample(2, control=3, paused=True)!r})
wait()
"""
        future = self.start(script, progress=True)
        initial = dict(stopping=False, checked=0, total=3, control=0, paused=False, transition="")
        self.assertEqual(observed.get(timeout=5), initial)
        self.assertFalse(self.child.resume())
        with ThreadPoolExecutor(max_workers=4) as requests:
            self.assertEqual(sum(requests.map(lambda _: self.child.pause(), range(12))), 1)
        pending = dict(initial, checked=1, transition="pause", sent=True)
        for _ in range(1 + len(invalid)):
            self.assertEqual(observed.get(timeout=5), pending)
        paused = dict(initial, checked=1, control=1, paused=True)
        for _ in range(1 + len(stale)):
            self.assertEqual(observed.get(timeout=5), paused)
        self.assertFalse(self.child.pause())
        self.assertTrue(self.child.resume())
        self.assertEqual(observed.get(timeout=5), dict(initial, checked=1, control=2))
        self.assertTrue(self.child.pause())
        self.assertEqual(observed.get(timeout=5), dict(paused, checked=2, control=3))
        self.assertEqual(self.parent.recv(1), b"R")
        self.parent.sendall(b"X")
        self.assertEqual(future.result(timeout=5).returncode, 0)
        self.assertFalse(self.child.resume())

    def test_backpressure_does_not_authorize_an_unsent_pause(self):
        self.child._control_open = True
        self.child._sample(sample(1, control=0, paused=False))
        self.assertTrue(self.child.pause())
        self.assertFalse(self.child.resume())
        wire = mock.Mock()
        wire.send.side_effect = [BlockingIOError(), len(b"pause 1")]
        with mock.patch.object(runner, "time") as clock:
            clock.monotonic.side_effect = (1, 1.24, 1.25)
            with self.child._lock:
                self.child._send_locked(wire)
            self.child._sample(sample(1, control=1, paused=True))
            self.assertEqual(self.child.view()["transition"], "pause")
            self.assertNotIn("sent", self.child.view())
            self.assertFalse(self.child.pause())
            with self.child._lock:
                self.child._send_locked(wire)
                self.assertEqual(wire.send.call_count, 1)
                self.child._send_locked(wire)
        self.assertEqual(wire.send.call_args_list, [mock.call(b"pause 1")] * 2)
        self.assertIs(self.child.view()["sent"], True)
        self.assertFalse(self.child.view()["paused"])
        self.child._sample(sample(1, control=1, paused=True))
        self.assertTrue(self.child.resume())
        self.assertFalse(self.child.resume())
        self.assertEqual(self.child.view()["transition"], "resume")
        self.assertNotIn("sent", self.child.view())

    def test_stop_supersedes_pending_pause_and_rejects_late_acknowledgment(self):
        observed = self.observe_samples()
        future = self.start(CHANNEL + f"""
def interrupt(*args):
    channel.send({sample(1, control=1, paused=True)!r})
signal.signal(signal.SIGINT, interrupt)
channel.send({sample(1, control=0, paused=False)!r})
if channel.recv(128) != b"pause 1":
    raise RuntimeError("expected pause")
wait()
sys.exit(130)
""", progress=True)
        initial = observed.get(timeout=5)
        self.assertTrue(self.child.pause())
        self.assertEqual(self.parent.recv(1), b"R")
        self.assertEqual(self.child.view(), dict(initial, transition="pause", sent=True))
        self.assertTrue(self.child.stop())
        self.assertFalse(self.child.resume())
        self.assertFalse(self.child.pause())
        self.assertEqual(observed.get(timeout=5), dict(initial, stopping=True))
        self.parent.sendall(b"X")
        self.assertEqual(future.result(timeout=5).returncode, 130)

    def test_last_block_can_finish_before_pause_takes_effect(self):
        observed = self.observe_samples()
        future = self.start(CHANNEL + f"""
channel.send({sample(2, control=0, paused=False)!r})
if channel.recv(128) != b"pause 1":
    raise RuntimeError("expected pause")
channel.send({sample(3, control=0, paused=False)!r})
wait()
os.write(1, b"receipt")
""", progress=True)
        initial = observed.get(timeout=5)
        self.assertTrue(self.child.pause())
        self.assertEqual(observed.get(timeout=5), dict(initial, checked=3))
        self.assertFalse(self.child.pause())
        self.assertFalse(self.child.resume())
        self.assertEqual(self.parent.recv(1), b"R")
        self.parent.sendall(b"X")
        result = future.result(timeout=5)
        self.assertEqual((result.returncode, result.stdout), (0, b"receipt"))

    def test_confirmed_pause_keeps_original_deadline(self):
        observed = self.observe_samples()
        script = CHANNEL + f"""
channel.send({sample(1, control=0, paused=False)!r})
if channel.recv(128) != b"pause 1":
    raise RuntimeError("expected pause")
channel.send({sample(1, control=1, paused=True)!r})
wait()
"""
        with mock.patch.object(runner, "time") as clock:
            clock.monotonic.return_value = 100
            future = self.start(script, progress=True)
            try:
                self.assertEqual(observed.get(timeout=5)["control"], 0)
                clock.monotonic.return_value = 104
                self.assertTrue(self.child.pause())
                self.assertTrue(observed.get(timeout=5)["paused"])
                self.assertEqual(self.parent.recv(1), b"R")
                clock.monotonic.return_value = 110
                with self.assertRaisesRegex(TimeoutError, "^recovery child timeout$"):
                    future.result(timeout=5)
                self.assertTrue(future.done())
                self.assertFalse(self.child.resume())
            finally:
                clock.monotonic.return_value = 200

    def test_stop_before_run_is_distinct_and_never_launches(self):
        self.assertTrue(self.child.stop())
        self.assertFalse(self.child.stop())
        self.assertEqual(self.child.view(), dict(stopping=True))
        with mock.patch.object(runner.subprocess, "Popen") as launch:
            with self.assertRaises(runner.NotStarted):
                self.child.run(self.argv("wait()"), self.state, self.guard.fileno(), 10, progress=True)
            launch.assert_not_called()
        self.assertFalse(self.child.stop())

    def test_stop_once_with_progress_preserves_actual_result_and_ignores_late_samples(self):
        observed = self.observe_samples()
        script = CHANNEL + f"""
def interrupt(*args):
    os.write(guard, b"I")
    channel.send({sample(524288, 524288)!r})
signal.signal(signal.SIGINT, interrupt)
channel.send({sample(1, 524288)!r})
wait()
os.write(1, b"finished despite stop")
"""
        future = self.start(script, progress=True)
        self.assertEqual(self.parent.recv(1), b"R")
        self.assertEqual(observed.get(timeout=5), dict(stopping=False, checked=1, total=524288))
        with ThreadPoolExecutor(max_workers=4) as requests:
            self.assertEqual(sum(requests.map(lambda _: self.child.stop(), range(12))), 1)
        self.assertEqual(self.parent.recv(1), b"I")
        self.assertEqual(observed.get(timeout=5), dict(stopping=True, checked=1, total=524288))
        self.parent.sendall(b"X")
        result = future.result(timeout=5)
        self.assertEqual((result.returncode, result.stdout), (0, b"finished despite stop"))
        self.assertFalse(self.child.stop())

    def test_stop_during_spawn_targets_only_owned_child_without_progress(self):
        popen = runner.subprocess.Popen
        spawned = threading.Event()
        release = threading.Event()

        def during_spawn(*args, **kwargs):
            child = popen(*args, **kwargs)
            spawned.set()
            release.wait(5)
            return child

        with mock.patch.object(runner.subprocess, "Popen", side_effect=during_spawn) as launch:
            future = self.start("signal.signal(signal.SIGINT, signal.SIG_DFL)\nwait()", progress=False)
            try:
                self.assertTrue(spawned.wait(5))
                self.assertEqual(self.parent.recv(1), b"R")
                self.assertTrue(self.child.stop())
                with self.assertRaises(RuntimeError):
                    self.child.run(self.argv("wait()"), self.state, self.guard.fileno(), 10, progress=False)
            finally:
                release.set()
            self.assertEqual(future.result(timeout=5).returncode, -signal.SIGINT)
            launch.assert_called_once()
        self.assertFalse(self.child.stop())

    def test_stop_racing_with_exit_never_signals_a_reaped_child(self):
        popen = runner.subprocess.Popen
        exited = threading.Event()
        release = threading.Event()
        sent = mock.Mock()

        def after_exit(*args, **kwargs):
            child = popen(*args, **kwargs)
            child.wait(timeout=5)
            child.send_signal = sent
            exited.set()
            release.wait(5)
            return child

        with mock.patch.object(runner.subprocess, "Popen", side_effect=after_exit):
            future = self.start("os.write(1, b'complete')", progress=True)
            try:
                self.assertTrue(exited.wait(5))
                self.child.stop()
            finally:
                release.set()
            result = future.result(timeout=5)
        sent.assert_not_called()
        self.assertEqual((result.returncode, result.stdout), (0, b"complete"))
        self.assertFalse(self.child.stop())

    def test_timeout_and_excess_output_reap_and_close_owned_descriptors(self):
        for script, timeout, expected in (("wait()", 0.3, TimeoutError),
                                          ("os.write(1, b'x' * 8193)", 10, ValueError),
                                          ("os.write(2, b'x' * 8193)", 10, ValueError)):
            with self.subTest(script=script):
                child = runner.RecoveryChild()
                before = set(os.listdir("/proc/self/fd"))
                with self.assertRaises(expected):
                    child.run(self.argv(script), self.state, self.guard.fileno(), timeout, progress=True)
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)
                self.assertFalse(child.stop())
                os.fstat(self.guard.fileno())


if __name__ == "__main__":
    unittest.main()
