"""Synthetic Unix HTTP client for TestSourceConsoleManualProcessPausesAndRestoresOneGeneration."""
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


def request(server, fields=None, *, rejected=False):
    """Use the production handler on a local socket pair, without a listener."""
    host = "127.0.0.1:18765"
    if fields is None:
        data = f"GET /?lang=en HTTP/1.0\r\nHost: {host}\r\n\r\n"
        expected = 200
    else:
        body = urlencode(fields)
        data = (f"POST /action HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}")
        expected = 409 if rejected else 303
    client, peer = socket.socketpair()
    with client, peer:
        client.settimeout(8)
        client.sendall(data.encode("ascii"))
        console.Request(peer, None, server)
        with http.client.HTTPResponse(client) as response:
            response.begin()
            check(response.status == expected, f"HTTP {response.status}, expected {expected}")
            page = response.read().decode("utf-8")
            check("private.bin" not in page, "source filename in response")
            return page


def confirmation(server, page, action, **extra):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
    form, = [f for f in forms if f'name="action" value="{action}"' in f]
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check(token == server.app.token() and 'method="post" action="/action"' in form
          and 'name="lang" value="en"' in form and 'type="checkbox" name="confirm" value="yes"' in form
          and all(f'name="{key}"' in form for key in extra), "invalid confirmation form")
    return dict(action=action, token=token, confirm="yes", lang="en", **extra)


def wait_for(server, ready, stage):
    deadline = time.monotonic() + 115
    while time.monotonic() < deadline:
        console.Server.service_actions(server)
        if ready():
            return
        check(server.app.state["phase"] == "RUNNING", stage)
        time.sleep(0.05)
    raise RuntimeError(stage)


def paused(server):
    console.Server.service_actions(server)
    page = request(server)
    state = server.app.state
    check(state["phase"] == "FAILED" and state["message"] == "RESUME"
          and state["sequence"] == 0 and not state["generation"] and not state["history"]
          and 'name="action" value="capture"' not in page, "paused capture must await explicit resume")
    return confirmation(server, page, "resume")


def pause(server, held):
    app = server.app
    request(server, confirmation(server, request(server), "configure", profile="documents"))
    check(app.state["phase"] == "READY", "fresh initialization")
    start = confirmation(server, request(server), "capture")
    request(server, start)

    def receiving():
        manual = app.view().get("manual") or {}
        return (held.exists() and manual.get("phase") == "CAPTURING"
                and manual.get("canPause") is True and manual.get("pauseRequested") is False)

    wait_for(server, receiving, "no pausable capture during first upload")
    # The receiver has read the first object but is withholding its response.
    # Both GET and the new confirmed POST must work before the client timeout.
    page = request(server)
    check("<dd>Processing files</dd>" in page and 'id="manual-progress"' in page
          and 'value="0" max="1"' in page and 'name="action" value="resume"' not in page
          and 'name="action" value="capture"' not in page, "missing live progress or unexpected action")
    stop = confirmation(server, page, "pause-capture")
    request(server, start, rejected=True)
    request(server, dict(start, token=app.token()), rejected=True)
    request(server, stop)
    request(server, stop, rejected=True)
    wait_for(server, lambda: app.state["phase"] == "FAILED", "no pause reconciliation")
    paused(server)
    request(server, start, rejected=True)
    paused(server)


def resume(server):
    # This is a new process. Loading and inspecting the plan must not resume it.
    app = server.app
    fields = paused(server)
    request(server, fields)
    request(server, fields, rejected=True)
    wait_for(server, lambda: app.state["phase"] == "COMPLETE", "resume did not finish")
    request(server, fields, rejected=True)
    console.Server.service_actions(server)
    page = request(server)
    state = app.state
    check(state["phase"] == "COMPLETE" and state["sequence"] == 1 and len(state["history"]) == 1
          and state["history"][0]["sequence"] == 1 and state["history"][0]["generation"] == state["generation"]
          and "The receiver confirmed receipt of the backup." in page, "not exactly one acknowledged generation")


def run(binary, revision, profile, step):
    base = Path(profile).parent
    path = base / "console.json"
    if step == "pause":
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(path, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                   op=binary, revision=revision, profiles=[
                                       dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    server = SimpleNamespace(app=console.Console(path))
    if step == "pause":
        pause(server, base / "upload-held")
    else:
        check(step == "resume", "unknown step")
        resume(server)


if __name__ == "__main__":
    run(*sys.argv[1:])
    print("ok")
