"""Private synthetic process fixture for TestSourceConsoleScheduleProcessRestoresBothGenerations."""
import http.client
from pathlib import Path
import re
import socket
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


def request(server, fields=None):
    """Run the same handler and forms as the local socket, without publishing any ports."""
    host = server.app.host
    if fields is None:
        data = f"GET /?lang=en HTTP/1.0\r\nHost: {host}\r\n\r\n"
    else:
        body = urlencode(fields)
        data = (f"POST /action HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}")
    client, peer = socket.socketpair()
    with client, peer:
        client.settimeout(8)
        client.sendall(data.encode("ascii"))
        console.Request(peer, None, server)
        with http.client.HTTPResponse(client) as response:
            response.begin()
            check(response.status == (200 if fields is None else 303), f"HTTP {response.status}")
            return response.read().decode("utf-8")


def submit(server, action, **kw):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", request(server), re.S)
    form, = [f for f in forms if f'name="action" value="{action}"' in f]
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check(all(f'name="{k}"' in form for k in ("confirm", "lang", *kw)), "missing form field")
    request(server, dict(action=action, token=token, confirm="yes", lang="en", **kw))


def run(binary, revision, profile, step):
    base = Path(profile).parent
    path = base / "console.json"
    if step == 1:
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(path, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                   op=binary, revision=revision, profiles=[
                                       dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    app = console.Console(path, scheduling=True)
    # Scope the fixture to the console and data path. Policy outages and
    # disagreement are exercised separately in test_source_control.py.
    app.control = SimpleNamespace(pin=b"fixture policy", refresh=lambda: True, decorate=lambda page, lang: page)
    server = SimpleNamespace(app=app)
    try:
        if step == 1:
            submit(server, "configure", profile="documents")
            check(app.state["phase"] == "READY", "fresh initialization")
            submit(server, "schedule-create", intervalMinutes="15")
            check(app.scheduler.view()["phase"] == "PAUSED", "disabled at creation")
            before = int(time.time())
            submit(server, "schedule-enable", intervalMinutes="15")
            console.Server.service_actions(server)
            check(app.scheduler.job is None and app.scheduler.view()["nextUnix"] >= before + 900,
                  "no early capture with default start")
        else:
            console.Server.service_actions(server)
            check(app.scheduler.job is None and not app.scheduler.error, "restart readback")
            check(app.state["sequence"] == step - 1 and len(app.state["history"]) == step - 1, "history")
            check(app.state["history"][-1]["generation"] == app.state["generation"], "accepted head")
            check(app.scheduler.view()["attempts"] == step - 1, "no duplicate attempts")
        submit(server, "schedule-pause")
        if step == 3:
            check(app.scheduler.view()["phase"] == "PAUSED", "durable pause")
            return
        submit(server, "schedule-enable", intervalMinutes="15", startNow="yes")
        console.Server.service_actions(server)
        job = app.scheduler.job
        check(job is not None, "immediate pass not admitted")
        job.join(115)
        check(not job.is_alive(), "pass did not finish")
        # Simulate the missing console acknowledgement by exiting before
        # service_actions can append history. The next process must reconcile.
        check(app.state["sequence"] == step - 1 and app.scheduler.record["inFlight"], "lost reply boundary")
    finally:
        app.lock.close()


if __name__ == "__main__":
    run(*sys.argv[1:4], int(sys.argv[4]))
    print("ok")
