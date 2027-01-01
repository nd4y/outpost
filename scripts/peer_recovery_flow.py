"""Synthetic HTTP client for the private peer recovery process test."""

import http.client
from html.parser import HTMLParser
import json
from pathlib import Path
import re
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
        self.text = []
        self.body = body.decode("utf-8")
        self.feed(self.body)
        self.close()
        check(self.phase and self.current is None, "incomplete page")

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "main":
            check(self.phase is None, "multiple page states")
            self.phase = fields.get("data-phase")
        elif tag == "form":
            check(self.current is None and fields.get("action") == ROUTE and
                  fields.get("method", "").lower() == "post", "unexpected form")
            self.current = {}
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
        check(fields == expected, "form fields differ")
        return fields


def request(fields=None, *, reject=False, lose_reply=False):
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
            check(response.status == (403 if reject else 200), f"HTTP {response.status}")
            body = response.read((1 << 20) + 1)
            check(len(body) <= 1 << 20, "oversized page")
            if not reject:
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
        def review():
            page = request(wait_page("LISTED").form("choose", selected))
            check(page.phase == "REVIEW", "missing selection review")
            check_selected(page, selected, other)
            return page.form("restore", selected)

        fields = review()
        request(dict(fields, version=other), reject=True)
        fields = review()
        request({k: v for k, v in fields.items() if k != "confirm"}, reject=True)
        fields = review()
        request(fields, lose_reply=True)
        verified = wait_page("VERIFIED", "LISTED", "REVIEW", "RESTORING")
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
