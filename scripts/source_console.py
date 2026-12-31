#!/usr/bin/env python3
"""Local web console for one manually configured Outpost source."""
import argparse
import datetime
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socketserver
import stat
import sys
import tempfile
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_console_agent import Agent
from source_console_ui import render


def require(ok):
    if not ok:
        raise ValueError("invalid console input")


def private(path, directory=False):
    mode = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and mode.st_uid == os.getuid())
    if directory:
        require(stat.S_ISDIR(mode.st_mode) and stat.S_IMODE(mode.st_mode) == 0o700)
    else:
        require(stat.S_ISREG(mode.st_mode) and stat.S_IMODE(mode.st_mode) in (0o400, 0o600)
                and mode.st_nlink == 1 and mode.st_size <= 1048576)
    return path


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def read(path):
    return json.loads(private(path).read_bytes(), object_pairs_hook=unique)


def persist(path, value):
    body = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    require(len(body) <= 1048576)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Console:
    def __init__(self, path):
        conf = read(path)
        require(set(conf) == {"format", "port", "op", "revision", "profiles", "directory"})
        require(conf["format"] == "outpost-source-console-1" and re.fullmatch("[0-9a-f]{40}", conf["revision"]))
        require(type(conf["port"]) is int and 1024 <= conf["port"] <= 65535)
        self.host = "127.0.0.1:" + str(conf["port"])
        self.dir = private(Path(conf["directory"]), True)
        self.lock = (self.dir / "console.lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.path = self.dir / "state.json"
        self.key = secrets.token_bytes(32)
        self.profiles = []
        self.agents = {}
        self.revision = conf["revision"]
        op = Path(conf["op"])
        require(op.is_absolute() and op.resolve(strict=True) == op and op.is_file()
                and os.access(op, os.X_OK) and not op.stat().st_mode & 0o022)
        require(1 <= len(conf["profiles"]) <= 64)
        digest = hashlib.sha256()
        for item in conf["profiles"]:
            require(set(item) == {"id", "label", "target", "bootstrap"})
            name = item["id"]
            require(re.fullmatch("[a-z][a-z0-9-]{0,62}", name) and name not in self.agents)
            require(all(isinstance(item[k], str) and item[k].isprintable() and 0 < len(item[k]) <= 96
                        for k in ("label", "target")))
            profile = private(Path(item["bootstrap"]))
            checkpoints = self.dir / name
            checkpoints.mkdir(mode=0o700, exist_ok=True)
            agent = Agent(op, profile, private(checkpoints, True))
            agent.revision = self.revision
            self.agents[name] = agent
            self.profiles.append(dict(id=name, label=item["label"], target=item["target"],
                                      limitBytes=agent.validate()))
            digest.update(hashlib.sha256(profile.read_bytes()).digest())
        digest.update(json.dumps(conf["profiles"], sort_keys=True).encode())
        self.plan = digest.hexdigest()
        self.profile_pins = {name: hashlib.sha256(private(Path(item["bootstrap"])).read_bytes()).digest()
                             for name, item in zip(self.agents, conf["profiles"], strict=True)}
        self.paths = {item["id"]: Path(item["bootstrap"]) for item in conf["profiles"]}
        if self.path.is_symlink() or self.path.exists():
            self.state = read(self.path)
            require(self.state["plan"] == self.plan)
            if self.state["phase"] in ("RUNNING", "READY", "COMPLETE", "FAILED"):
                self.reconcile()
        else:
            self.state = dict(plan=self.plan, selected="", phase="UNCONFIGURED",
                              sequence=0, generation="", history=[], message="")
            self.save()

    def save(self, **values):
        state = dict(self.state, **values, nonce=secrets.token_hex(16))
        persist(self.path, state)
        self.state = state

    def token(self):
        return hmac.digest(self.key, self.state["nonce"].encode(), "sha256").hex()

    def view(self):
        return dict(self.state, profiles=self.profiles, revision=self.revision)

    def reconcile(self):
        # Never submit new work on startup or infer completion after a crash.
        try:
            status = self.agents[self.state["selected"]].status()
            seq = self.state["sequence"]
            if (status["resumable"] and status["sequence"] == seq
                    and status["generation"] == self.state["generation"]):
                self.save(phase="FAILED", message="RESUME")
                return
            if (self.state["phase"] in ("COMPLETE", "READY")
                    and status["phase"] == ("COMPLETE" if seq else "IDLE")
                    and (status["sequence"], status["generation"]) == (seq, self.state["generation"])):
                return
        except Exception:
            pass
        self.save(phase="BLOCKED", message="CHECK_SOURCE")

    def act(self, fields):
        action = fields.get("action")
        expected = {"action", "confirm", "lang", "token"}
        if action == "configure":
            expected.add("profile")
        require(set(fields) == expected and fields["confirm"] == "yes" and fields["lang"] in ("ru", "en"))
        require(hmac.compare_digest(self.token(), fields["token"]))
        phase = self.state["phase"]
        if action == "configure":
            selected = fields["profile"]
            require(phase == "UNCONFIGURED" and selected in self.agents)
        else:
            selected = self.state["selected"]
            require((action == "capture" and phase in ("READY", "COMPLETE")) or
                    (action == "resume" and phase == "FAILED" and self.state["message"] == "RESUME"))
        agent = self.agents[selected]
        require(hashlib.sha256(private(self.paths[selected]).read_bytes()).digest() == self.profile_pins[selected])
        self.save(phase="RUNNING", selected=selected, message="")
        try:
            agent.validate()
            if action == "configure":
                agent.initialize()
                self.save(phase="READY")
                return
            previous = self.state["sequence"]
            result = agent.capture(previous, resume=action == "resume")
            require(result["sequence"] == previous + 1 and re.fullmatch("[0-9a-f]{64}", result["generation"])
                    and result["generation"] != self.state["generation"])
            row = dict(sequence=result["sequence"], generation=result["generation"],
                       when=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
            self.save(phase="COMPLETE", sequence=row["sequence"], generation=row["generation"],
                      history=self.state["history"][-99:] + [row])
        except Exception:
            self.reconcile()


class Request(BaseHTTPRequestHandler):
    server_version = "Outpost"
    sys_version = ""
    timeout = 8

    def log_message(self, *args):
        pass

    def reply(self, status, body="", location=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        app = self.server.app
        if self.headers.get_all("Host") != [app.host] or self.path not in ("/", "/?lang=ru", "/?lang=en"):
            return self.reply(404)
        return self.reply(200, render(app.view(), app.token(), "en" if self.path.endswith("=en") else "ru"))

    def do_POST(self):
        app = self.server.app
        try:
            require(self.path == "/action" and self.headers.get_all("Host") == [app.host])
            require(self.headers.get_all("Origin") == ["http://" + app.host])
            require(self.headers.get_all("Content-Type") == ["application/x-www-form-urlencoded"])
            require("Transfer-Encoding" not in self.headers and len(self.headers.get_all("Content-Length", [])) == 1)
            size = int(self.headers["Content-Length"])
            require(0 < size <= 1024)
            fields = unique(parse_qsl(self.rfile.read(size).decode("ascii"), strict_parsing=True,
                                      keep_blank_values=True, max_num_fields=5))
            app.act(fields)
        except (ValueError, KeyError, TypeError):
            return self.reply(409, "Check the current source plan and reload.")
        return self.reply(303, location="/?lang=" + fields["lang"])


class Server(socketserver.UnixStreamServer):
    def handle_error(self, request, client_address):
        print("console request failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    os.umask(0o077)
    app = Console(parser.parse_args().config)
    path = app.dir / "console.sock"
    if path.exists():
        require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == os.getuid())
        path.unlink()
    with Server(str(path), Request) as server:
        path.chmod(0o600)
        server.app = app
        server.serve_forever()


if __name__ == "__main__":
    main()
