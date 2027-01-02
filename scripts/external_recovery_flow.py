"""Private Unix HTTP process check with the real owner CLI and synthetic storage."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from peer_recovery_flow import HOST, check, check_retry, interrupt_restore, pause_retry, request


@contextmanager
def console(args):
    command = [sys.executable, "-I", "-B", str(Path(__file__).with_name("external_recovery_console.py")),
               "--port", HOST.split(":")[1], "--destination", "Recovery station", "--timeout-seconds", "30"]
    for name in ("directory", "state", "outpost", "bootstrap", "trust", "key", "output", "generation"):
        command.extend(["--" + name, str(getattr(args, name))])
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        def wait(expected, *intermediate):
            until = time.monotonic() + 35
            while time.monotonic() < until:
                check(process.poll() is None, "server exited")
                try:
                    page = request()
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.03)
                    continue
                if page.phase == expected:
                    return page
                check(page.phase in intermediate, "unexpected recovery state")
                time.sleep(0.04)
            raise RuntimeError("recovery timeout")

        try:
            yield wait
        finally:
            process.terminate()
            try:
                output, error = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            check(not output and not error, "unexpected server output")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("directory", "state", "outpost", "bootstrap", "trust", "key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--interrupt", action="store_true")
    args = parser.parse_args()
    check(Path.cwd() == args.directory, "wrong socket directory")
    with console(args) as wait:
        ready = wait("READY")
        check(args.generation in ready.text and "Recovery station" in ready.text
              and 'id="external-cost"' in ready.body, "wrong external selection")
        fields = ready.form("list")
        request({k: v for k, v in fields.items() if k != "confirm"}, reject=True)
        request(fields, lose_reply=True)
        listed = wait("LISTED", "READY", "LISTING")
        listed.form("choose", args.version)
        request(fields, reject=True)
        check(not args.output.exists(), "listing created output")
    with console(args) as wait:
        def review(phase="LISTED"):
            chosen = request(wait(phase).form("choose", args.version))
            check(chosen.phase == "REVIEW" and args.generation in chosen.text, "missing review")
            return chosen.form("restore", args.version)

        request(dict(review(), version="0" * 64), reject=True)
        request({k: v for k, v in review().items() if k != "confirm"}, reject=True)
        fields = review()
        if args.interrupt:
            interrupted = interrupt_restore(fields, args.state, args.output)
            fields = review("STOPPED")
        request(fields, lose_reply=True)
        if args.interrupt:
            resumed = pause_retry(fields, args.state, args.output)
        previous = "STOPPED" if args.interrupt else "LISTED"
        verified = wait("VERIFIED", previous, "REVIEW", "RESTORING")
        if args.interrupt:
            check_retry(args.state, interrupted, resumed)
        request(fields, reject=True)
    with console(args) as wait:
        reopened = wait("VERIFIED")
        check(not reopened.forms and args.generation in reopened.text and args.version in reopened.text
              and reopened.body == verified.body, "unstable confirmed result")
        request(fields, reject=True)
        if args.interrupt:
            check_retry(args.state, interrupted, resumed)
    session = json.loads((args.state / "session.json").read_bytes())
    check(not session["cleanupPending"] and not (args.state / "request.json").exists()
          and session["restore"]["version"] == args.version and args.output.is_dir(),
          "unexpected hold or version")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Keep the stage useful for CI without exporting paths, version IDs
        # or exception messages from a private reader.
        trace = error.__traceback__
        while trace.tb_next is not None and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        print("EXTERNAL_CONSOLE_FAILURE", trace.tb_lineno)
        sys.exit(1)
    print("EXTERNAL_CONSOLE_PASS")
