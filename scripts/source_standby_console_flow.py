"""Drive a fresh private standby console over its real Unix listener."""
import http.client
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from urllib.parse import urlencode


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


class Receivers(HTMLParser):
    def __init__(self):
        super().__init__()
        self.records = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id") == "standby-receiver":
            self.records.append((values.get("data-receiver-role"), values.get("data-generation")))


def request(panel, fields=None, *, lang="en", status=200):
    host = "127.0.0.1:18765"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(30)
        client.connect(str(panel / "console.sock"))
        if fields is None:
            data = f"GET /?lang={lang} HTTP/1.0\r\nHost: {host}\r\n\r\n"
        else:
            body = urlencode(fields)
            data = (f"POST /action HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                    f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}")
        client.sendall(data.encode("ascii"))
        with http.client.HTTPResponse(client) as response:
            response.begin()
            check(response.status == status, f"HTTP {response.status}, expected {status}")
            page = response.read().decode("utf-8")
            check("private.bin" not in page and "standby-authority.json" not in page, "private name in response")
            return page


def submit(panel, page, action, **extra):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
    form, = [f for f in forms if f'name="action" value="{action}"' in f]
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check('method="post" action="/action"' in form and 'name="confirm" value="yes" required' in form
          and 'name="lang" value="en"' in form and all(f'name="{k}"' in form for k in extra), "confirmation")
    fields = dict(action=action, token=token, lang="en", **extra)
    request(panel, fields, status=409)
    fields["confirm"] = "yes"
    if action in ("resume", "check-capture"):
        check('name="action" value="capture"' not in page, "unexpected fresh capture")
        request(panel, dict(fields, action="capture"), status=409)
    request(panel, fields, status=303)
    request(panel, fields, status=409)
    deadline = time.monotonic() + 100
    while True:
        state = json.loads((panel / "state.json").read_bytes())
        if state["phase"] != "RUNNING":
            return state
        check(time.monotonic() < deadline, "console action deadline")
        time.sleep(0.05)


def receipt(panel, state, role):
    english = None
    for lang in ("en", "ru"):
        page = request(panel, lang=lang)
        parser = Receivers()
        parser.feed(page)
        parser.close()
        expected = [(role, state["generation"])] if role else []
        check(parser.records == expected, "wrong confirmed receiver or generation")
        if lang == "en":
            english = page
    return english


def drive(server, panel, step):
    deadline = time.monotonic() + 35
    while True:
        try:
            page = request(panel)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            check(server.poll() is None and time.monotonic() < deadline, "console startup")
            time.sleep(0.05)
    if step == "first":
        prior = submit(panel, page, "configure", profile="documents")
        check(prior["phase"] == "READY" and prior["sequence"] == 0 and not prior["history"], "configuration")
        page = receipt(panel, prior, None)
    else:
        prior = json.loads((panel / "state.json").read_bytes())
        n = 2 if step == "third" else 1
        check(prior["sequence"] == n and len(prior["history"]) == n
              and prior["history"][-1]["generation"] == prior["generation"], "lost prior generation")
        if step == "resume":
            check(prior["phase"] == "FAILED" and prior["message"] == "RESUME"
                  and re.fullmatch("[a-f0-9]{64}", prior["manualOperation"]), "restart did not await resume")
            page = receipt(panel, prior, None)
        else:
            check(prior["phase"] == "COMPLETE" and "manualOperation" not in prior, "unexpected automatic activity")
            page = receipt(panel, prior, "standby" if step == "third" else "primary")

    current = submit(panel, page, "resume" if step == "resume" else "capture")
    if step in ("reject", "interrupt"):
        same = ("sequence", "generation", "history")
        check(all(prior[k] == current[k] for k in same), "refusal or interrupted admission advanced history")
        page = receipt(panel, current, None)
        if step == "interrupt":
            check(current["phase"] == "FAILED" and current["message"] == "RESUME"
                  and 'name="action" value="resume"' in page and 'name="action" value="capture"' not in page,
                  "missing explicit resume")
            return current["manualOperation"]
        check(current["phase"] == "BLOCKED" and "manualOperation" not in current, "missing predecessor was admitted")
        current = submit(panel, page, "check-capture")
        check(current["message"] == "RECEIVER_HEAD_CONFIRMED" and all(prior[k] == current[k] for k in same),
              "readback changed previous completion")
    else:
        check(current["sequence"] == prior["sequence"] + 1 and current["generation"] != prior["generation"]
              and current["history"][:-1] == prior["history"]
              and current["history"][-1]["generation"] == current["generation"]
              and current["history"][-1]["sequence"] == current["sequence"], "capture history")
    check(current["phase"] == "COMPLETE" and "manualOperation" not in current, "missing completed receipt")
    page = receipt(panel, current, "standby" if step == "resume" else "primary")
    check('name="action" value="capture"' in page, "missing next confirmation")
    return current["generation"]


def run(config, step):
    check(step in ("first", "reject", "interrupt", "resume", "third"), "unknown step")
    panel = Path(json.loads(Path(config).read_bytes())["directory"])
    console = Path(__file__).resolve().with_name("source_console.py")
    with subprocess.Popen([sys.executable, "-I", "-B", console, "--config", config],
                          stdin=subprocess.DEVNULL) as server:
        try:
            return drive(server, panel, step)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise


if __name__ == "__main__":
    print(run(*sys.argv[1:]))
