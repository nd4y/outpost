#!/usr/bin/env python3
"""Expose one private management identity through an owner-only Unix socket."""
import argparse
from contextlib import contextmanager
import fcntl
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import stat
import sys
import threading


HTML = "text/html; charset=utf-8"
JSON = "application/json"
ASSETS = {
    "/": HTML,
    "/ui/app.js": "text/javascript; charset=utf-8",
    "/ui/locales.js": "text/javascript; charset=utf-8",
    "/ui/journal.js": "text/javascript; charset=utf-8",
    "/ui/recovery-list.js": "text/javascript; charset=utf-8",
    "/ui/retention.js": "text/javascript; charset=utf-8",
    "/ui/retention-panel.js": "text/javascript; charset=utf-8",
    "/ui/app.css": "text/css; charset=utf-8",
}
API = re.compile(r"/api/v1/[a-z0-9-]+(?:/[a-z0-9-]+)*(?:\?[a-zA-Z]+=[a-zA-Z0-9_-]+(?:&[a-zA-Z]+=[a-zA-Z0-9_-]+)*)?")
SETUP = {"/setup": "ru", "/setup?lang=ru": "ru", "/setup?lang=en": "en"}
# The native preview can carry 32 MiB configuration + 8 MiB catalog, both base64.
MAX_BODY = 54 << 20
MAX_REPLY = 12 << 20  # Same limit as the embedded browser client.
MAX_FORM = 64 << 10
# Match the signed command request bound. A preview is the only traffic
# that needs an unusually large body allowance.
COMMAND = re.compile(r"/api/v1/tenants/[a-f0-9]{64}/nodes/[a-f0-9]{64}/commands")
OPERATION = re.compile(r"/api/v1/tenants/[a-f0-9]{64}/operations/([a-f0-9]{64})")
COMMAND_STAGE = "Outpost-Command-Stage"
COMMAND_STAGES = {"UNPUBLISHED", "PUBLISHED", "ACKNOWLEDGED", "ABANDONED"}
MAX_COMMAND = 2 << 20
MAX_SMALL = 1 << 20
MAX_ASSET = 1 << 20
REGULAR_SLOTS = 3
CLIENT_SLOTS = 10
BUSY = b'{"format":"outpost-management-error-1","code":"BUSY"}'
BASE_CSP = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; "
UI_CSP = BASE_CSP + "script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'"
SETUP_CSP = BASE_CSP + "style-src 'unsafe-inline'; form-action 'self'"
DENY_CSP = BASE_CSP + "form-action 'none'"


def require(condition):
    if not condition:
        raise ValueError("invalid management socket input")


def directory(path):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)


def tls_context(private):
    directory(private)
    ca, cert, key = (private / name for name in ("ca.crt", "client.crt", "client.key"))
    for path in (ca, cert, key):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and 0 < info.st_size <= 1 << 20)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name = False
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(cert, key, password=b"")
    return ctx


def unique_json_fields(fields):
    result = dict(fields)
    require(len(result) == len(fields))
    return result


def invalid_json_constant(_):
    raise ValueError("invalid JSON constant")


def command_stage(headers, data, operation):
    values = headers.get_all(COMMAND_STAGE)
    if headers.defects or not values or len(values) != 1 or values[0] not in COMMAND_STAGES:
        return None
    try:
        receipt = json.loads(data.decode("utf-8"), object_pairs_hook=unique_json_fields,
                             parse_constant=invalid_json_constant)
    except (ValueError, RecursionError):
        return None
    if (isinstance(receipt, dict) and receipt.get("format") == "outpost-management-receipt-1"
            and receipt.get("operationId") == operation):
        return values[0]
    return None


class Management:
    def __init__(self, origin, private):
        match = re.fullmatch(r"https://([a-z0-9][a-z0-9.-]{0,252}):([1-9][0-9]{0,4})", origin)
        require(match and int(match[2]) <= 65535)
        self.origin, self.host, self.port = origin, match[1], int(match[2])
        self.context = tls_context(private)

    def request(self, method, path, body=b""):
        status, data, _ = self._request(method, path, body)
        return status, data

    def get_operation(self, path):
        match = OPERATION.fullmatch(path)
        require(match is not None)
        return self._request("GET", path, b"", operation=match[1])

    def _request(self, method, path, body, *, operation=None):
        require(len(path) <= 2048 and (API.fullmatch(path) or method == "GET" and path in ASSETS))
        headers = {"Host": self.origin[8:], "Origin": self.origin, "Connection": "close"}
        if method == "GET":
            require(not body)
        else:
            require(method in ("POST", "PUT") and 0 < len(body) <= MAX_BODY)
            headers.update({"Content-Type": JSON, "Sec-Fetch-Site": "same-origin", "X-Outpost-Request": "1"})
        conn = HTTPSConnection(self.host, self.port, context=self.context, timeout=11)
        try:
            conn.request(method, path, body or None, headers)
            with conn.getresponse() as reply:
                status = reply.status
                require(200 <= status < 300 or 400 <= status < 600)
                media = ASSETS.get(path, JSON) if status < 300 else JSON
                require(reply.headers.get_all("Content-Type") == [media] and "Content-Encoding" not in reply.headers)
                limit = MAX_ASSET if path in ASSETS else MAX_REPLY
                sizes = reply.headers.get_all("Content-Length")
                if sizes:
                    require("Transfer-Encoding" not in reply.headers and len(sizes) == 1
                            and re.fullmatch("[0-9]{1,8}", sizes[0]) and int(sizes[0]) <= limit)
                buf = reply.read(limit + 1)
                require(len(buf) <= limit and (not sizes or len(buf) == int(sizes[0])))
                if status >= 400:
                    # Only the public API error code is useful to the browser.
                    require(len(buf) <= 1024)
                    code = json.loads(buf)["code"]
                    require(code in ("DENIED", "CONFLICT", "CAPACITY", "BUSY", "UNAVAILABLE", "INVALID"))
                    buf = json.dumps(dict(format="outpost-management-error-1", code=code)).encode()
                stage = command_stage(reply.headers, buf, operation) if status == 200 and operation else None
                return status, buf, stage
        finally:
            conn.close()


class Request(BaseHTTPRequestHandler):
    server_version = "Outpost"
    sys_version = ""
    timeout = 8

    def log_message(self, *args):
        pass

    def reply(self, status, data=b"", media="text/plain", csp=DENY_CSP, *, stage=None):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Referrer-Policy", "same-origin" if csp == SETUP_CSP else "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if stage is not None:
            self.send_header(COMMAND_STAGE, stage)
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        self.reply(code)

    def validate(self, setup, landing=False):
        # Validate all headers before admission. Only a client holding the
        # appropriate slot may allocate or wait for the request body.
        headers = self.headers
        require(self.requestline == f"{self.command} {self.path} {self.request_version}"
                and self.request_version in ("HTTP/1.0", "HTTP/1.1") and len(self.path) <= 2048)
        require(not headers.defects and headers.get_all("Host") == [self.server.host])
        require(not any(k in headers for k in ("Transfer-Encoding", "Content-Encoding", "Expect", "Upgrade")))
        origin = headers.get_all("Origin")
        site = headers.get_all("Sec-Fetch-Site")
        length = headers.get_all("Content-Length")
        local = ["http://" + self.server.host]
        if self.command == "GET":
            require(origin in (None, local) and (landing or site in (None, ["none"], ["same-origin"])))
            require(length in (None, ["0"]))
            return 0
        require(origin == local)
        if setup:
            require(site in (None, ["same-origin"]) and headers.get_all("Content-Type")
                    == ["application/x-www-form-urlencoded"])
        else:
            require(site == ["same-origin"] and headers.get_all("X-Outpost-Request") == ["1"]
                    and headers.get_all("Content-Type") == [JSON])
        require(length and len(length) == 1 and re.fullmatch("[1-9][0-9]{0,7}", length[0]))
        size = int(length[0])
        limit = MAX_FORM if setup else MAX_COMMAND if self.is_command() else MAX_BODY
        require(size <= limit)
        return size

    def is_command(self):
        return self.command == "POST" and COMMAND.fullmatch(self.path) is not None

    def admission(self, setup, size):
        if not isinstance(self.server, ManagementServer):
            return ()  # Dedicated setup and recovery listeners remain serial.
        if self.is_command():
            return (self.server.commands,)
        if self.command == "GET" and self.path == "/api/v1/session":
            # The UI must refresh its identity before it submits a command.
            return (self.server.sessions,)
        if self.command == "GET" and self.path in ASSETS:
            return ()  # Bounded by CLIENT_SLOTS and the smaller asset limit.
        slots = [self.server.regular]
        if setup:
            slots.append(self.server.setup)
        if size > MAX_SMALL:
            slots.append(self.server.large)
        return slots

    def dispatch(self):
        setup = self.server.inbox is not None and self.path in SETUP and self.command in ("GET", "POST")
        setup_only = getattr(self.server, "setup_only", None)
        if setup_only is not None and not setup:
            return self.reply(404)
        if not (setup or self.command == "GET" and self.path in ASSETS or API.fullmatch(self.path)):
            return self.reply(404)
        # Extension-initiated top-level navigation can arrive as cross-site.
        # Serve only a static link here. Never forward the original request.
        if (self.command == "GET" and (setup or self.path == "/")
                and self.headers.get_all("Sec-Fetch-Site") in (["cross-site"], ["same-site"])
                and self.headers.get_all("Sec-Fetch-Mode") == ["navigate"]
                and self.headers.get_all("Sec-Fetch-Dest") == ["document"]
                and not self.headers.get_all("Origin")):
            try:
                self.validate(setup, landing=True)
            except ValueError:
                return self.reply(403)
            page = ('<!doctype html><meta charset="utf-8"><title>Outpost</title>'
                    '<h1>Outpost</h1><a href="' + self.path + '">Открыть панель / Open dashboard</a>')
            return self.reply(200, page.encode(), HTML, DENY_CSP)
        try:
            size = self.validate(setup)
        except ValueError:
            return self.reply(403)
        held = []
        try:
            for slot in self.admission(setup, size):
                if not slot.acquire(blocking=False):
                    return self.reply(429, BUSY, JSON)
                held.append(slot)
            body = self.rfile.read(size) if size else b""
            if len(body) != size:
                return self.reply(403)
            self.forward(setup, setup_only, body)
        finally:
            for slot in reversed(held):
                slot.release()

    def forward(self, setup, setup_only, body):
        stage = None
        try:
            if setup_only is not None:
                status, data = setup_only(self.command, body, SETUP[self.path])
                media, policy = HTML, SETUP_CSP
            elif setup:
                import management_setup
                status, page = management_setup.handle(self.command, body, SETUP[self.path], self.server.inbox,
                                                       self.server.management.request)
                data, media, policy = page.encode(), HTML, SETUP_CSP
            else:
                service = self.server.management
                if self.command == "GET" and OPERATION.fullmatch(self.path) and isinstance(service, Management):
                    status, data, stage = service.get_operation(self.path)
                else:
                    status, data = service.request(self.command, self.path, body)
                media = ASSETS.get(self.path, JSON) if status < 300 else JSON
                policy = UI_CSP if media != JSON else DENY_CSP
            require((200 <= status < 300 or 400 <= status < 600) and len(data) <= MAX_REPLY)
        except Exception:
            return self.reply(502)
        self.reply(status, data, media, policy, stage=stage)

    do_GET = do_POST = do_PUT = dispatch


class Server(socketserver.UnixStreamServer):
    def handle_error(self, request, client_address):
        pass


class ManagementServer(socketserver.ThreadingMixIn, Server):
    """Bound client threads before parsing and drain them on listener close."""

    def __init__(self, path, handler):
        self.clients = threading.BoundedSemaphore(CLIENT_SLOTS)
        self.regular = threading.BoundedSemaphore(REGULAR_SLOTS)
        self.commands = threading.BoundedSemaphore(1)
        self.sessions = threading.BoundedSemaphore(1)
        self.setup = threading.BoundedSemaphore(1)
        self.large = threading.BoundedSemaphore(1)
        super().__init__(path, handler)

    def process_request(self, request, client_address):
        if not self.clients.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.clients.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.clients.release()


@contextmanager
def listener(root, *, relative=False, concurrent=False):
    directory(root)
    if relative:
        # Keep the Unix name short under a deeply nested private volume.
        # The dedicated foreground server keeps this cwd for its lifetime.
        require(Path.cwd() == root)
        root = Path(".")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(root / "management.lock", flags, 0o600), "r+b") as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = root / "management.sock"
        if path.exists() or path.is_symlink():
            old = path.lstat()
            require(stat.S_ISSOCK(old.st_mode) and old.st_uid == os.geteuid()
                    and old.st_nlink == 1 and stat.S_IMODE(old.st_mode) == 0o600)
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    require(os.path.samestat(old, path.lstat()))
                    path.unlink()
                else:
                    raise ValueError("management socket busy")
        transport = ManagementServer if concurrent else Server
        with transport(str(path), Request) as server:
            bound = path.lstat()
            try:
                path.chmod(0o600)
                yield server
            finally:
                if path.exists() and os.path.samestat(bound, path.lstat()):
                    path.unlink()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--private", type=Path, required=True)
    parser.add_argument("--inbox", type=Path)
    args = parser.parse_args()
    require(1024 <= args.port <= 65535)
    os.umask(0o077)
    if args.inbox is not None:
        directory(args.inbox)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    service = Management(args.upstream, args.private)
    with listener(args.directory, concurrent=True) as server:
        server.host = f"127.0.0.1:{args.port}"
        server.management, server.inbox = service, args.inbox
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("management socket unavailable")
