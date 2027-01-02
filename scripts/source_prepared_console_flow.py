"""Drive the real private source console on its Unix socket. Never retry a POST."""
import http.client
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import socket
import sys
import time
from urllib.parse import urlencode


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


class Export(HTMLParser):
    def __init__(self):
        super().__init__()
        self.records = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id") == "prepared-export":
            self.records.append(values)


def request(directory, fields=None, lang="en"):
    host = "127.0.0.1:18765"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(15)
        client.connect(str(directory / "console.sock"))
        if fields is None:
            data = f"GET /?lang={lang} HTTP/1.0\r\nHost: {host}\r\n\r\n"
        else:
            body = urlencode(fields)
            data = (f"POST /action HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                    f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}")
        client.sendall(data.encode("ascii"))
        with http.client.HTTPResponse(client) as response:
            response.begin()
            check(response.status == (200 if fields is None else 303), f"HTTP {response.status}")
            return response.read().decode("utf-8")


def submit(directory, html, action, **extra):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", html, re.S)
    form, = [f for f in forms if f'name="action" value="{action}"' in f]
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check('method="post" action="/action"' in form and 'name="confirm" value="yes" required' in form
          and all(f'name="{k}"' in form for k in ("lang", *extra)), "missing confirmation")
    request(directory, dict(action=action, token=token, lang="en", confirm="yes", **extra))


def verify_export(html, sequence, snapshot):
    parser = Export()
    parser.feed(html)
    parser.close()
    record, = parser.records
    check(record.get("data-export-sequence") == sequence and record.get("data-snapshot-unix") == snapshot,
          "incorrect producer sequence or snapshot")
    stamp = datetime.fromtimestamp(int(snapshot), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    check("sqlite-online-backup-v1" in html and f'datetime="{stamp}"' in html, "missing method or snapshot time")
    check("application.sqlite" not in html and "current-export.json" not in html, "exposed private file name")


def run(panel, step, sequence, snapshot, previous_sequence, previous_snapshot):
    directory = Path(panel)
    state = directory / "state.json"
    deadline = time.monotonic() + 30
    while True:
        try:
            html = request(directory)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            check(time.monotonic() < deadline, "console startup deadline")
            time.sleep(0.05)
    if step == "1":
        check(json.loads(state.read_bytes())["phase"] == "UNCONFIGURED", "unexpected initial state")
        submit(directory, html, "configure", profile="database")
        html = request(directory)
    prior = json.loads(state.read_bytes())
    check(prior["selected"] == "database" and "schedulePlan" not in prior and "manualOperation" not in prior,
          "unexpected automatic activity")
    if step == "1":
        check(prior["phase"] == "READY" and prior["sequence"] == 0 and not prior["history"], "configuration")
    else:
        phase = "BLOCKED" if step == "check" else "COMPLETE"
        check(step in ("unchanged", "reopened", "corrupt", "check", "2") and prior["phase"] == phase
              and prior["sequence"] == 1
              and len(prior["history"]) == 1 and prior["history"][0]["generation"] == prior["generation"],
              "lost first generation or automatic capture")
        if step == "unchanged":
            verify_export(html, sequence, snapshot)
        elif step != "check":
            verify_export(html, previous_sequence, previous_snapshot)
        if step == "reopened":
            return prior["generation"]
        if step == "2":
            check(prior["message"] == "EXPORT_HEAD_CONFIRMED", "new capture without confirmed previous head")
    submit(directory, html, "check-capture" if step == "check" else "capture")
    deadline = time.monotonic() + 90
    while True:
        current = json.loads(state.read_bytes())
        if current["phase"] != "RUNNING":
            break
        check(time.monotonic() < deadline, "capture deadline")
        time.sleep(0.05)
    check("manualOperation" not in current and current["nonce"] != prior["nonce"], "action not settled")
    expected = {"unchanged": "EXPORT_NOT_ADVANCED", "check": "EXPORT_HEAD_CONFIRMED"}.get(step)
    if step == "corrupt" or expected:
        check(all(current[k] == prior[k] for k in ("sequence", "generation", "history")), "previous head changed")
        if step == "corrupt":
            page = request(directory)
            check(current["phase"] == "BLOCKED" and 'name="action" value="check-capture"' in page
                  and 'name="action" value="capture"' not in page, "invalid manifest did not block capture")
            return current["generation"]
        check(current["message"] == expected, "wrong status after checking previous head")
        if step == "check":
            sequence, snapshot = previous_sequence, previous_snapshot
    else:
        check(not current["message"] and current["sequence"] == int(step)
              and current["generation"] != prior["generation"] and current["history"][:-1] == prior["history"]
              and current["history"][-1]["sequence"] == int(step)
              and current["history"][-1]["generation"] == current["generation"], "capture history")
    check(current["phase"] == "COMPLETE", "missing confirmed source head")
    for lang in ("en", "ru"):
        page = request(directory, lang=lang)
        verify_export(page, sequence, snapshot)
        check('name="action" value="capture"' in page and (not expected or expected in page)
              and ("EXPORT_NOT_ADVANCED" in page) == (step == "unchanged"), "incorrect capture action or notice")
    return current["generation"]


if __name__ == "__main__":
    print(run(*sys.argv[1:]))
