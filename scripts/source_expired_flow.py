"""A real source installation and the post-expiration read-only view."""
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_schedule_flow import check, request, schedule_console, submit


def run(binary, revision, profile, step):
    check(step in ("1", "2"), "invalid step")
    if step == "1":
        app, name = schedule_console(binary, revision, profile, 1)
        try:
            server = SimpleNamespace(app=app)
            submit(server, "configure", profile=name)
            submit(server, "schedule-create", intervalMinutes="15")
            check(app.scheduler.view()["phase"] == "PAUSED", "missing durable pause")
        finally:
            app.lock.close()
        return
    app = console.Console(Path(profile).parent / "console.json", scheduling=True)
    try:
        # A diagnostic must not use a normal control or schedule method.
        app.control = object()
        server = SimpleNamespace(app=app)
        check(app.expired is not None and app.scheduler is None, "execution path remained available")
        console.Server.service_actions(server)
        for lang in ("ru", "en"):
            page = request(server, lang=lang)
            check(f'<html lang="{lang}">' in page and 'id="expired-source"' in page
                  and 'data-phase="IDLE"' in page and 'data-action="RENEW_AUTHORITY"' in page
                  and "<form" not in page and app.token() not in page, "incomplete local status")
        request(server, dict(action="schedule-enable", intervalMinutes="15", startNow="yes",
                             confirm="yes", token=app.token(), lang="en"), post_status=409)
        console.Server.service_actions(server)
        check(app.state["sequence"] == 0 and not app.state["history"], "unexpected work")
    finally:
        app.lock.close()


if __name__ == "__main__":
    run(*sys.argv[1:])
    print("ok")
