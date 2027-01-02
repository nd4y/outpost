"""Browser-only fixture. Serve the actual owner panel with synthetic CLI results."""

import json
import os
from pathlib import Path
import socket
import sys
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import management_socket as web
import peer_recovery_console as console
from test_peer_recovery_console import Fixture


class FirstRestore:
    """Hold only the first synthetic restore until the browser has requested a stop."""

    def __init__(self):
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.operation = self.version = None

    def cancel(self, intent, child):
        if self.operation is not None:
            if intent["operation"] == self.operation or intent["version"] != self.version:
                raise ValueError("the retry needs a new operation for the reviewed version")
            return False
        self.operation, self.version = intent["operation"], intent["version"]
        self.started.set()
        if not self.stopped.wait(30) or not child.view()["stopping"]:
            raise TimeoutError("expected a confirmed stop request")
        return True

    def in_progress(self, session):
        # The Unix server handles requests sequentially. Let the controller
        # render its 202 before the mock acknowledges the requested command.
        with session.lock:
            if session.current["phase"] != "RESTORING" or self.stopped.is_set():
                return False
            child = session.child
        if not self.started.wait(5):
            raise TimeoutError("missing synthetic restore")
        state = child.view()
        if state["stopping"]:
            if state.get("control") != 2 or state["paused"] or state["transition"]:
                raise ValueError("stop must follow acknowledged pause and resume")
            self.stopped.set()
            return False
        if "control" not in state:
            with child._lock:
                child._control_open = True
            control = 0
        elif state["transition"]:
            control = state["control"] + 1
            expected = {1: b"pause 1", 2: b"resume 2"}[control]
            # Exercise the actual nonblocking sender. Never advance on a GET
            # alone or manufacture a confirmation for the wrong action.
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            with sender, receiver:
                sender.setblocking(False)
                receiver.setblocking(False)
                with child._lock:
                    child._send_locked(sender)
                if receiver.recv(128) != expected:
                    raise ValueError("unexpected control request")
        else:
            return True
        child._sample(json.dumps(dict(format="outpost-restore-progress-1", checked=1, total=2,
                                      control=control, paused=control == 1)).encode())
        return True


def exercise(directory, port):
    fixture = Fixture(directory, count=21)
    # The mock never executes anything. Use a fixed executable even on a
    # noexec temp filesystem, to exercise normal path validation.
    fixture.args.outpost = Path("/usr/bin/true").resolve(strict=True)
    fixture.pending.add("restore")
    fixture.entries[-1]["names"] = ["<test>&-" + "д" * 100 + ".txt"]
    app = fixture.session()
    first = FirstRestore()

    def launch(args, profile, action, intent, guard, child):
        if action == "restore" and first.cancel(intent, child):
            with patch.dict(fixture.failures, restore="CANCELED"):
                return fixture.launch(args, profile, action, intent, guard, child)
        return fixture.launch(args, profile, action, intent, guard, child)

    with web.listener(fixture.args.directory) as server, patch.object(console, "launch", launch):
        server.host = "127.0.0.1:" + port
        server.inbox, server.setup_only = fixture.args.state, app.handle
        print("ready", flush=True)
        server.timeout = 0.1
        while not (directory / "done").exists():
            server.handle_request()
            first.in_progress(app)
        if fixture.calls != ["list", "restore", "restore", "release"]:
            raise ValueError("unexpected action sequence")


if __name__ == "__main__":
    os.umask(0o077)
    exercise(Path(sys.argv[1]), sys.argv[2])
