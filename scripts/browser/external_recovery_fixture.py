"""Use the private Unix handler and synthetic external CLI for one browser journey."""

import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import external_recovery_console as console
import management_socket as web
from test_external_recovery_console import ExternalRecoveryConsoleTests, PAYLOAD


def exercise(root, port, kind):
    fixture = ExternalRecoveryConsoleTests()
    try:
        fixture.reset(kind)
        # Select the second version so that a default to the first cannot pass.
        name = "<test>&-" + "д" * 100 + ".txt"
        fixture.entries[0]["names"] = ["other.txt"]
        fixture.entries[1]["names"] = [name, "alias.txt"]
        args = fixture.args
        args.directory = root / "web"
        args.directory.mkdir(mode=0o700)
        fixture.reopen()
        with web.listener(args.directory) as server, patch.object(console, "launch", fixture.fake_cli):
            server.host = "127.0.0.1:" + port
            server.inbox = args.state
            server.timeout = 30
            print("ready", flush=True)
            # The two 202 responses still expose their actual transient phases.
            # Finish each synthetic read before serving the explicit refresh.
            for index in range(7):
                if index == 6:
                    fixture.reopen()
                server.setup_only = fixture.session.handle
                server.handle_request()
                fixture.wait()
        fixture.assertEqual(fixture.calls, ["list", "restore"])
        fixture.assertEqual(fixture.session.current["restore"]["version"], fixture.entries[1]["version"])
        fixture.assertEqual({p.name for p in args.output.iterdir()}, {name, "alias.txt"})
        fixture.assertEqual((args.output / name).read_bytes(), PAYLOAD)
        fixture.assertTrue((args.output / name).samefile(args.output / "alias.txt"))
        fixture.assertFalse((args.state / "request.json").exists())
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    os.umask(0o077)
    exercise(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
