"""Confirm a pre-signed renewal through the private console and reopen it."""
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_schedule_flow import check, request, submit


def run(binary, revision, profile, step):
    base = Path(profile).parent
    config, state, candidate = base / "console.json", base / "console", base / "successor.json"
    if step == "1":
        state.mkdir(mode=0o700)
        console.persist(config, dict(format="outpost-source-console-1", port=18765,
                                     directory=str(state), op=binary, revision=revision, profiles=[
                                         dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    args = SimpleNamespace(config=config, directory=None, op=None, revision=None, port=None,
                           upgrade_from=None, renewal_input=None if step == "1" else candidate)
    app = console.application(args)
    server = SimpleNamespace(app=app)
    try:
        if step == "1":
            submit(server, "configure", profile="documents")
        elif step == "2":
            original = app.path.read_bytes()
            for lang in ("en", "ru"):
                html = request(server, lang=lang)
                check('id="renewal-review"' in html and 'data-phase="COMPLETE"' in html
                      and app.state["generation"] in html and 'value="capture"' not in html, "review")
            token, = re.findall(r'name="token" value="([a-f0-9]{64})"', html)
            approval, = re.findall(r'name="approval" value="([a-f0-9]{64})"', html)
            fields = dict(action="renewal-apply", token=token, approval=approval, lang="ru")
            request(server, fields, post_status=409)
            request(server, dict(fields, receiverReady="yes", approval="0"*64), post_status=409)
            check(original == app.path.read_bytes() and app.renewal is not None, "rejected review")
            fields["receiverReady"] = "yes"
            request(server, fields)
            request(server, fields, post_status=409)
            check(original == app.path.read_bytes() and app.manual is None and app.renewed["revision"] == 2,
                  "preserved head")
            return
        else:
            html = request(server)
            check('id="renewed-source"' in html and 'id="renewal-form"' not in html, "reopen")
            check(app.renewed["revision"] == 2 and app.state["phase"] == "COMPLETE", "current authority")
            if step == "4":
                check([item["sequence"] for item in app.state["history"]] == [1, 2], "retained history")
                return
            check(step == "3" and app.state["sequence"] == 1, "no automatic capture")
        submit(server, "capture")
        job = app.manual
        check(job is not None, "accepted manual job")
        job.worker.join(90)
        check(not job.worker.is_alive(), "capture deadline")
        console.Server.service_actions(server)
        check(app.state["phase"] == "COMPLETE" and app.state["sequence"] == (1 if step == "1" else 2),
              "manual completion")
    finally:
        app.lock.close()


if __name__ == "__main__":
    run(*sys.argv[1:])
    print("ok")
