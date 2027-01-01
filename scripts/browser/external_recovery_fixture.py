"""Use the private Unix handler and synthetic external CLI for one browser journey."""

import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import external_recovery_console as console
import management_socket as web
from peer_recovery_fixture import FirstRestore
from test_external_recovery_console import ExternalRecoveryConsoleTests, PAYLOAD, encode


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
        first = FirstRestore()

        def launch(args, profile, action, intent, guard, child):
            if action != "restore" or not first.cancel(intent, child):
                return fixture.fake_cli(args, profile, action, intent, guard, child)
            # Use the failure branch so no destination is created. Both the
            # local audit record and the CLI response must prove cancellation.
            with patch.object(fixture, "denied", action):
                proc = fixture.fake_cli(args, profile, action, intent, guard, child)
            path = fixture.audit_path(action)
            event = json.loads(path.read_bytes())
            event["failureCode"] = "CANCELED"
            path.write_bytes(encode(event))
            proc.returncode = 130
            proc.stderr = encode(dict(format="outpost-cli-1", error=dict(code="CANCELED", exitCode=130)))
            return proc

        with web.listener(args.directory) as server, patch.object(console, "launch", launch):
            server.host = "127.0.0.1:" + port
            server.inbox = args.state
            server.timeout = 30
            print("ready", flush=True)
            # Reopen both durable results before the browser reads them.
            for step in ("ready", "list", "listed", "choose", "restore", "progress",
                         "pause", "paused", "resume", "resumed", "stop", "stopped",
                         "choose", "retry", "verified", "reopened"):
                if step in ("stopped", "reopened"):
                    fixture.reopen()
                server.setup_only = fixture.session.handle
                server.handle_request()
                if not first.in_progress(fixture.session):
                    fixture.wait()
        fixture.assertEqual(fixture.calls, ["list", "restore", "restore"])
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
