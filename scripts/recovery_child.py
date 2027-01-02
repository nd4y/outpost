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
MAX_CONTROL = 2147483646  # Reserve a matching resume for every allowed pause.
RETRY_SECONDS = 0.25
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
        self._control_open = False
        self._control = None
        self._paused = False
        self._transition = ""
        self._dispatched = False
        self._retry_at = 0.0

    def stop(self) -> bool:
        # Only the run thread owns the Popen object, sends signals and reaps it.
        # Neither a pid nor a process handle escapes to a request thread.
        with self._lock:
            if self._stopping or self._done:
                return False
            self._stopping = True
            self._transition = ""
            return True

    def pause(self) -> bool:
        return self._request("pause")

    def resume(self) -> bool:
        return self._request("resume")

    def _request(self, action):
        with self._lock:
            if (not self._control_open or self._done or self._stopping or self._transition
                    or self._control is None or self._control >= MAX_CONTROL
                    or self._counts[0] == self._counts[1] or self._paused != (action == "resume")):
                return False
            self._transition = action
            self._dispatched = False
            self._retry_at = 0.0
            return True

    def _send_locked(self, reader):
        # The run thread owns the socket. Retry one identical datagram until
        # the child confirms that sequence, including after a lost reply.
        now = time.monotonic()
        if not self._transition or now < self._retry_at:
            return
        command = f"{self._transition} {self._control + 1}".encode("ascii")
        self._retry_at = now + RETRY_SECONDS
        try:
            if reader.send(command) == len(command):
                self._dispatched = True
        except BlockingIOError:
            pass
        except OSError:
            self._control_open = False
            self._transition = ""

    def view(self) -> dict:
        with self._lock:
            result = dict(stopping=self._stopping)
            if self._counts is not None:
                result["checked"], result["total"] = self._counts
            if self._control is not None:
                result.update(control=self._control, paused=self._paused, transition=self._transition)
                if self._transition and self._dispatched:
                    result["sent"] = True
            return result

    def _sample(self, raw):
        if not raw or len(raw) > MAX_PROGRESS:
            return
        try:
            item = decode(raw)
        except (ValueError, TypeError, RecursionError):
            return
        fields = {"format", "checked", "total"}
        controlled = set(item) == fields | {"control", "paused"}
        if (not controlled and set(item) != fields) or item["format"] != "outpost-restore-progress-1":
            return
        checked, total = item["checked"], item["total"]
        if not (type(checked) is int and type(total) is int and 0 <= checked <= total and 1 <= total <= MAX_BLOCKS):
            return
        with self._lock:
            if self._stopping or self._done:
                return
            if self._counts is not None and (total != self._counts[1] or checked < self._counts[0]):
                return
            if controlled:
                control, paused = item["control"], item["paused"]
                if (type(control) is not int or not 0 <= control <= MAX_CONTROL
                        or type(paused) is not bool or paused and checked == total):
                    return
                if self._control is None:
                    if control != 0 or paused:
                        return
                elif control == self._control:
                    if paused != self._paused or paused and checked != self._counts[0]:
                        return
                elif (control == self._control + 1 and self._transition and self._dispatched
                      and paused == (self._transition == "pause")):
                    self._transition = ""
                else:
                    return
                self._control, self._paused = control, paused
                if checked == total:
                    # The last block can win a race against a pause request.
                    self._transition = ""
            elif self._control is not None:
                return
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
                    command.extend(["--restore-control-fd", str(fd)])
                with self._lock:
                    if self._stopping:
                        raise NotStarted()
                with subprocess.Popen(command, env=env, pass_fds=passed, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        if writer is not None:
                            writer.close()
                            with self._lock:
                                self._control_open = True
                        return self._collect(child, reader, deadline)
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.wait()
        finally:
            with self._lock:
                self._done = True
                self._control_open = False
                self._transition = ""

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
                if not running:
                    with self._lock:
                        self._done = True
                if not running and not open_pipes:
                    return SimpleNamespace(returncode=child.returncode, stdout=bytes(outputs[child.stdout]),
                                           stderr=bytes(outputs[child.stderr]))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("recovery child timeout")
                with self._lock:
                    stopping = self._stopping
                    if running and not stopping and self._control_open:
                        self._send_locked(reader)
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
                            with self._lock:
                                self._control_open = False
                                self._transition = ""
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
