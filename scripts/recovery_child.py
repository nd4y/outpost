"""One private recovery CLI invocation. Progress never substitutes for its receipt."""

from contextlib import ExitStack
import math
import os
import selectors
import signal
import socket
import subprocess
import threading
import time
from types import SimpleNamespace

from peer_recovery_state import decode


MAX_OUTPUT = 8192
MAX_PROGRESS = 256
MAX_BLOCKS = 524288  # filekit.MaxBlocks for the one selected version.


class NotStarted(InterruptedError):
    """Stop was requested before the console launched the CLI."""


class RecoveryChild:
    def __init__(self):
        self._lock = threading.Lock()
        self._used = False
        self._done = False
        self._stopping = False
        self._counts = None

    def stop(self) -> bool:
        # Only the run thread owns the Popen object, sends signals and reaps it.
        # Neither a pid nor a process handle escapes to a request thread.
        with self._lock:
            if self._stopping or self._done:
                return False
            self._stopping = True
            return True

    def view(self) -> dict:
        with self._lock:
            result = dict(stopping=self._stopping)
            if self._counts is not None:
                result["checked"], result["total"] = self._counts
            return result

    def _sample(self, raw):
        if not raw or len(raw) > MAX_PROGRESS:
            return
        try:
            item = decode(raw)
        except (ValueError, TypeError, RecursionError):
            return
        if set(item) != {"format", "checked", "total"} or item["format"] != "outpost-restore-progress-1":
            return
        checked, total = item["checked"], item["total"]
        if not (type(checked) is int and type(total) is int and 0 <= checked <= total and 1 <= total <= MAX_BLOCKS):
            return
        with self._lock:
            if self._stopping or self._done:
                return
            if self._counts is None or total == self._counts[1] and checked > self._counts[0]:
                self._counts = checked, total

    def run(self, argv, state, guard, timeout, *, progress: bool):
        with self._lock:
            if self._used:
                raise RuntimeError("recovery child already used")
            self._used = True
            if self._stopping:
                self._done = True
                raise NotStarted()
        try:
            if type(progress) is not bool or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("invalid recovery child options")
            deadline = time.monotonic() + timeout
            env = {"PATH": "/usr/bin:/bin", "HOME": str(state), "TMPDIR": str(state)}
            command = list(argv)
            if type(guard) is not int or guard < 3:
                raise ValueError("invalid recovery guard")
            os.fstat(guard)
            passed = (guard,)
            reader = writer = None
            with ExitStack() as stack:
                if progress:
                    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                    stack.enter_context(reader)
                    stack.enter_context(writer)
                    reader.setblocking(False)
                    fd = writer.fileno()
                    passed += (fd,)
                    command.extend(["--restore-progress-fd", str(fd)])
                with self._lock:
                    if self._stopping:
                        raise NotStarted()
                with subprocess.Popen(command, env=env, pass_fds=passed, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        if writer is not None:
                            writer.close()
                        return self._collect(child, reader, deadline)
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.wait()
        finally:
            with self._lock:
                self._done = True

    def _collect(self, child, reader, deadline):
        sent = False
        outputs = {child.stdout: bytearray(), child.stderr: bytearray()}
        with selectors.DefaultSelector() as events:
            for stream in outputs:
                events.register(stream, selectors.EVENT_READ)
            if reader is not None:
                events.register(reader, selectors.EVENT_READ)
            open_pipes = len(outputs)
            while True:
                running = child.poll() is None
                if not running and not open_pipes:
                    return SimpleNamespace(returncode=child.returncode, stdout=bytes(outputs[child.stdout]),
                                           stderr=bytes(outputs[child.stderr]))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("recovery child timeout")
                with self._lock:
                    if not running:
                        self._done = True
                    stopping = self._stopping
                if running and stopping and not sent:
                    child.send_signal(signal.SIGINT)
                    sent = True
                for key, _ in events.select(min(0.05, remaining)):
                    stream = key.fileobj
                    if stream is reader:
                        try:
                            raw = reader.recv(MAX_PROGRESS + 1)
                        except BlockingIOError:
                            continue
                        except OSError:
                            events.unregister(reader)
                            continue
                        if child.poll() is None:
                            self._sample(raw)
                    else:
                        output = outputs[stream]
                        block = os.read(stream.fileno(), MAX_OUTPUT + 1 - len(output))
                        if not block:
                            events.unregister(stream)
                            open_pipes -= 1
                        elif len(output) + len(block) > MAX_OUTPUT:
                            raise ValueError("recovery child output too large")
                        else:
                            output.extend(block)
