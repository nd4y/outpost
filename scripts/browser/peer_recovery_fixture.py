"""Browser-only fixture. Serve the actual owner panel with synthetic CLI results."""

import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import management_socket as web
import peer_recovery_console as console
from test_peer_recovery_console import Fixture


def exercise(directory, port):
    fixture = Fixture(directory, count=21)
    # The mock never executes anything. Use a fixed executable even on a
    # noexec temp filesystem, to exercise normal path validation.
    fixture.args.outpost = Path("/usr/bin/true").resolve(strict=True)
    fixture.pending.add("restore")
    fixture.entries[-1]["names"] = ["<test>&-" + "д" * 100 + ".txt"]
    app = fixture.session()
    with web.listener(fixture.args.directory) as server, patch.object(console, "launch", fixture.launch):
        server.host = "127.0.0.1:" + port
        server.inbox, server.setup_only = fixture.args.state, app.handle
        print("ready", flush=True)
        server.timeout = 0.1
        while not (directory / "done").exists():
            server.handle_request()
        if fixture.calls != ["list", "restore", "release"]:
            raise ValueError("unexpected action sequence")


if __name__ == "__main__":
    os.umask(0o077)
    exercise(Path(sys.argv[1]), sys.argv[2])
