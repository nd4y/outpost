"""Synthetic HTTP client for the private peer recovery process test."""

import http.client
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import select
import socket
import sys
import time
from urllib.parse import urlencode


HOST = "127.0.0.1:39876"
ROUTE = "/setup?lang=en"
CONSENT = {"reason": "RECOVERY_DRILL", "confirm": "yes"}


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


class Connection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("management.sock")


class Page(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.phase = None
        self.forms = []
        self.current = None
        self.progress = self.stop_form = None
        self.stopped = False
        self.text = []
        self.body = body.decode("utf-8")
        self.feed(self.body)
        self.close()
        check(self.phase and self.current is None, "incomplete page")

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if fields.get("id") == "read-stopped":
            self.stopped = True
        if fields.get("id") == "restore-progress":
            check(tag == "progress" and self.progress is None, "invalid progress indicator")
            self.progress = (fields.get("value"), fields.get("max"))
        if tag == "main":
            check(self.phase is None, "multiple page states")
            self.phase = fields.get("data-phase")
        elif tag == "form":
            check(self.current is None and fields.get("action") == ROUTE and
                  fields.get("method", "").lower() == "post", "unexpected form")
            self.current = {}
            if fields.get("id") == "stop-read":
                check(self.stop_form is None, "duplicate stop form")
                self.stop_form = self.current
        elif tag == "input" and self.current is not None:
            name = fields.get("name")
            check(name not in self.current and "disabled" not in fields, "invalid field")
            if name == "confirm":
                check(fields.get("type") == "checkbox" and "required" in fields and
                      "checked" not in fields, "missing explicit confirmation")
            else:
                check(fields.get("type") == "hidden", "unexpected editable field")
            self.current[name] = fields.get("value")
        elif tag == "option" and self.current is not None and fields.get("value") == CONSENT["reason"]:
            self.current["reason"] = fields["value"]

    def handle_endtag(self, tag):
        if tag == "form":
            check(self.current and re.fullmatch("[0-9a-f]{64}", self.current.get("token", "")), "missing token")
            self.forms.append(self.current)
            self.current = None

    def handle_data(self, data):
        self.text.append(data)

    def form(self, action, version=None):
        matches = [f for f in self.forms if f.get("action") == action and f.get("version") == version]
        check(len(matches) == 1, "missing or ambiguous form")
        fields = matches[0]
        expected = {"token": fields["token"], "action": action}
        if version is not None:
            expected["version"] = version
        if action in ("list", "restore"):
            expected.update(CONSENT)
        if action == "stop":
            check(fields is self.stop_form, "wrong stop form")
            expected["confirm"] = "yes"
        check(fields == expected, "form fields differ")
        return fields


def request(fields=None, *, reject=False, lose_reply=False, accepted=False):
    client = Connection(HOST, timeout=8)
    try:
        if fields is None:
            client.request("GET", ROUTE)
        else:
            client.request("POST", ROUTE, urlencode(fields), {
                "Origin": "http://" + HOST, "Content-Type": "application/x-www-form-urlencoded",
            })
        if lose_reply:
            # The request is complete, but the client never reads a response.
            # Observe the operation through GET instead of replaying the POST.
            client.sock.shutdown(socket.SHUT_WR)
            return
        with client.getresponse() as response:
            check(response.status == (403 if reject else 202 if accepted else 200), f"HTTP {response.status}")
            body = response.read((1 << 20) + 1)
            check(len(body) <= 1 << 20, "oversized page")
            if not reject and not accepted:
                return Page(body)
    finally:
        client.close()


def wait_page(expected, *intermediate):
    until = time.monotonic() + 55
    while time.monotonic() < until:
        try:
            page = request()
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.05)
            continue
        if page.phase == expected:
            return page
        check(page.phase in intermediate, "unexpected recovery state")
        time.sleep(0.1)
    raise RuntimeError("recovery state timeout")


def interrupt_restore(fields, state, output):
    request(fields, accepted=True)
    # Only this test client inherits fd 3. The holder or external store
    # signals that the last GET is waiting for its client to disconnect.
    check(select.select([3], [], [], 25)[0] and os.read(3, 1) == b"\x01", "missing second block request")
    until = time.monotonic() + 5
    while True:
        page = request()
        check(page.phase == "RESTORING" and not page.stopped, "reading ended before interruption")
        if page.progress == ("1", "2"):
            break
        check(page.progress in (None, ("0", "2")) and time.monotonic() < until, "incorrect block progress")
        time.sleep(0.02)
    active = json.loads((state / "session.json").read_bytes())
    op = active["restore"]["operation"]
    check(active["phase"] == "RESTORING" and active["restore"]["version"] == fields["version"]
          and re.fullmatch("[0-9a-f]{64}", op) and op != active["list"]["operation"]
          and not os.path.lexists(output), "incorrect in-flight restore")
    stop = page.form("stop")
    request({k: v for k, v in stop.items() if k != "confirm"}, reject=True)
    stop = request().form("stop")
    request(stop, accepted=True)
    request(stop, reject=True)
    stopped = wait_page("STOPPED", "RESTORING")
    check(stopped.stopped and stopped.stop_form is None and stopped.progress is None
          and not os.path.lexists(output) and not any(output.parent.glob(".outpost-restore-*")),
          "unconfirmed stop or partial publication")
    stopped.form("choose", fields["version"])
    request(fields, reject=True)
    record = json.loads((state / "session.json").read_bytes())
    check(record["phase"] == "STOPPED" and record["cleanupPending"] is False
          and record["list"] == active["list"], "stop changed the selection or left a hold")
    event = (state / "audit" / (op + ".json")).read_bytes()
    failed = json.loads(event)
    check(failed["operationId"] == op and failed["result"] == "FAILED"
          and failed["failureCode"] == "CANCELED", "missing cancellation audit")
    return op, event


def check_retry(state, interrupted):
    old, event = interrupted
    record = json.loads((state / "session.json").read_bytes())
    new = record["restore"]["operation"]
    check(record["phase"] == "VERIFIED" and re.fullmatch("[0-9a-f]{64}", new)
          and new not in (old, record["list"]["operation"])
          and (state / "audit" / (old + ".json")).read_bytes() == event,
          "retry reused a previous operation or changed the cancellation audit")
    complete = json.loads((state / "audit" / (new + ".json")).read_bytes())
    check(complete["operationId"] == new and complete["result"] == "COMPLETE", "missing retry audit")


def check_selected(page, selected, other):
    text = "".join(page.text)
    check("sample.txt" in text and selected in text and "Recovery station" in text and
          "other.txt" not in text and other not in text, "unexpected selection")


def run(step, selected, other, generation, size):
    if step == "list":
        ready = wait_page("READY")
        check(generation in ready.text and "Recovery station" in ready.text, "wrong generation or destination")
        fields = ready.form("list")
        request({k: v for k, v in fields.items() if k != "confirm"}, reject=True)
        fields = wait_page("READY").form("list")
        request(fields, lose_reply=True)
        listed = wait_page("LISTED", "READY", "LISTING")
        check(len(listed.forms) == 2 and "sample.txt" in "".join(listed.text) and "other.txt" in "".join(listed.text),
              "incomplete file list")
        listed.form("choose", selected)
        listed.form("choose", other)
        request(fields, reject=True)
        return
    if step == "restore":
        def review(phase="LISTED"):
            page = request(wait_page(phase).form("choose", selected))
            check(page.phase == "REVIEW", "missing selection review")
            check_selected(page, selected, other)
            return page.form("restore", selected)

        fields = review()
        request(dict(fields, version=other), reject=True)
        fields = review()
        request({k: v for k, v in fields.items() if k != "confirm"}, reject=True)
        state = Path("../console-state")
        interrupted = interrupt_restore(review(), state, Path("../restored/chosen"))
        fields = review("STOPPED")
        request(fields, lose_reply=True)
        verified = wait_page("VERIFIED", "STOPPED", "LISTED", "REVIEW", "RESTORING")
        check_retry(state, interrupted)
        request(fields, reject=True)
    else:
        check(step == "restart", "unexpected step")
        verified = wait_page("VERIFIED")
    check_selected(verified, selected, other)
    receipt = json.loads(Path("../console-state/session.json").read_bytes())["restore"]["result"]
    observed = time.gmtime(receipt["verifiedUnix"])
    stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", observed)
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", observed)
    check(not verified.forms and generation in verified.text and receipt["version"] == selected
          and receipt["generation"] == generation and receipt["cleanupPending"] is False
          and receipt["recovery"]["restored"]["bytes"] == int(size)
          and f'<time datetime="{iso}">{stamp}</time>' in verified.body
          and f"<dt>Bytes restored</dt><dd>{size}</dd>" in verified.body,
          "inconsistent verified outcome or unreleased lease")


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except RuntimeError as error:
        print(str(error))
        sys.exit(1)
    print("ok")
