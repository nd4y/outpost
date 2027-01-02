"""Synthetic private enrollment, restart and manual captures through the real HTTP handler."""
from html import unescape
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_manual_flow import wait_for
from source_schedule_flow import FixtureEnrollment, check, request, submit


def enroll(server):
    app = server.app
    check(isinstance(app, FixtureEnrollment), "expected a new enrollment")
    for lang in ("en", "ru"):
        form, = re.findall(r'<form\b[^>]*action="/setup"[^>]*>.*?</form>', request(server, lang=lang), re.S)
        check(f'name="lang" value="{lang}"' in form and 'type="checkbox" name="confirm"' in form,
              "missing localized confirmation")
        for field, maximum in (("limit", 128), ("entryLimit", 256)):
            tag, = re.findall(fr'<input\b[^>]*name="{field}"[^>]*>', form)
            check(f'max="{maximum}"' in tag and 'type="number"' in tag, "unexpected form ceiling")
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    tree, receiver = map(unescape, re.findall(r'<option value="([^"]+)">', form))
    fields = dict(lang="ru", token=token, tree=tree, receiver=receiver, label="Документы",
                  targetLabel="Приёмник", exclusions="", limit="96", entryLimit="129", confirm="yes")
    request(server, dict(fields, entryLimit="257"), post_status=409)
    request(server, dict(fields, limit="129"), post_status=409)
    check(not app.dest.exists() and app.review is None, "out-of-bounds selection staged")
    request(server, fields)
    check(server.app is app and not app.dest.exists() and app.token() != token, "unexpected installation on review")
    for lang, unit in (("ru", "МиБ"), ("en", "MiB")):
        page = request(server, lang=lang)
        check(f"96 {unit}" in page and re.search(r"<dd>\s*129\b", page), "missing limits in review")
        apply, = [f for f in re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
                  if 'name="action" value="apply"' in f]
        check(f'name="lang" value="{lang}"' in apply and 'type="checkbox" name="confirm"' in apply
              and 'name="limit"' not in apply and 'name="entryLimit"' not in apply, "invalid consent form")
    request(server, dict(lang="en", token=app.token(), action="apply"), post_status=409)
    check(server.app is app and not app.dest.exists(), "installed without consent")
    submit(server, "apply")
    check(isinstance(server.app, console.Console) and server.app.state["phase"] == "UNCONFIGURED",
          "expected separate activation")


def capture(server, step):
    if step == 1:
        enroll(server)
    app = server.app
    name, = app.paths
    installed = console.read(app.paths[name])
    profile = installed["profile"]
    check(profile["maxSourceBytes"] == 96 << 20 and profile["selection"]["entryLimit"] == 129,
          "selected limits did not survive installation")
    if step == 1:
        check(not Path(installed["local"]["directory"]).exists(), "unexpected initialization during enrollment")
        submit(server, "configure", profile=name)
        check(app.state["phase"] == "READY", "activation failed")
    else:
        check(app.state["phase"] == "COMPLETE" and app.state["selected"] == name
              and app.state["sequence"] == 1 and len(app.state["history"]) == 1, "unexpected restart state")
    submit(server, "capture", attemptMinutes="10")
    wait_for(server, lambda: app.state["phase"] == "COMPLETE", "manual capture failed")
    history = app.state["history"]
    check(app.state["sequence"] == step and [row["sequence"] for row in history] == list(range(1, step + 1))
          and history[-1]["generation"] == app.state["generation"], "unexpected capture history")


def run(binary, revision, installation, step):
    check(step in (1, 2), "unexpected cycle")
    directory = installation.parent / "console"
    console.ENROLLMENT_LIMITS = installation / "limits.json"
    console.Enrollment = FixtureEnrollment
    sys.argv = ["source_console.py", "--enroll", str(installation), "--directory", str(directory),
                "--port", "18765", "--op", binary, "--revision", revision]
    if step == 1:
        directory.mkdir(mode=0o700)
        sys.argv.extend(["--enrollment-limits", str(console.ENROLLMENT_LIMITS)])
    else:
        check(not console.ENROLLMENT_LIMITS.exists(), "restart must not need the enrollment offer")

    # Run the production argument parser and application. Use socket pairs
    # instead of opening a persistent listener in the fixture directory.
    application = console.application

    def serve(args):
        server = SimpleNamespace(app=application(args))
        try:
            capture(server, step)
        finally:
            server.app.lock.close()
        print("ok")
        raise SystemExit(0)

    console.application = serve
    console.main()


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2], Path(sys.argv[3]), int(sys.argv[4]))
