"""Browser-only fixture. Serve the actual owner panel with synthetic CLI results."""

import os
from pathlib import Path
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
        self.sampled = threading.Event()
        self.stopped = threading.Event()
        self.operation = self.version = None

    def cancel(self, intent, child):
        if self.operation is not None:
            if intent["operation"] == self.operation or intent["version"] != self.version:
                raise ValueError("the retry needs a new operation for the reviewed version")
            return False
        self.operation, self.version = intent["operation"], intent["version"]
        child._sample(b'{"format":"outpost-restore-progress-1","checked":1,"total":2}')
        self.sampled.set()
        if not self.stopped.wait(30) or not child.view()["stopping"]:
            raise TimeoutError("expected a confirmed stop request")
        return True

    def in_progress(self, session):
        # The Unix server handles requests sequentially. Make the first sample
        # visible before the browser refresh, and release the mock only after
        # the controller has accepted the stop and rendered its 202 response.
        with session.lock:
            if session.current["phase"] != "RESTORING" or self.stopped.is_set():
                return False
            if session.child.view()["stopping"]:
                self.stopped.set()
                return False
        if not self.sampled.wait(5):
            raise TimeoutError("missing synthetic progress")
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
