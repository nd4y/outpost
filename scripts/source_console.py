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
import time
import tempfile
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_console_agent import Agent, parse_exclusions, receiver_window, selection_rules
from source_console_ui import render, render_setup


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
    control = None
    scheduler = None

    schedule_authority = None

    def __init__(self, path, *, enrollment=None, scheduling=False, schedule_authority=None):
        require(schedule_authority is None or scheduling and re.fullmatch("[0-9a-f]{64}", schedule_authority))
        self.schedule_authority = schedule_authority
        self.scheduling = scheduling
        conf = read(path)
        require(set(conf) == {"format", "port", "op", "revision", "profiles", "directory"})
        require(conf["format"] == "outpost-source-console-1" and re.fullmatch("[0-9a-f]{40}", conf["revision"]))
        require(type(conf["port"]) is int and 1024 <= conf["port"] <= 65535)
        self.revision = conf["revision"]
        if enrollment is not None:
            require((conf["directory"], conf["op"], conf["port"])
                    == (str(enrollment.directory), str(enrollment.op), enrollment.port))
            if enrollment.upgrade_from is None:
                require(self.revision == enrollment.revision)
            else:
                require(self.revision == enrollment.upgrade_from and self.revision != enrollment.revision)
                self.revision = enrollment.revision
        self.host = "127.0.0.1:" + str(conf["port"])
        self.dir = private(Path(conf["directory"]), True)
        self.lock = (self.dir / "console.lock").open("a")
        try:
            self._load(conf)
        except Exception:
            self.lock.close()
            raise

    def _load(self, conf):
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.path = self.dir / "state.json"
        saved = read(self.path) if self.path.is_symlink() or self.path.exists() else None
        owned = None
        if saved is not None and "schedulePlan" in saved:
            from source_console_schedule import owner
            owned = owner(saved, self.scheduling, self.schedule_authority)
        self.key = secrets.token_bytes(32)
        self.profiles = []
        self.agents = {}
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
            if name == owned:
                agent.schedule_owned = True
            self.agents[name] = agent
            limit = agent.validate()
            self.profiles.append(dict(id=name, label=item["label"], target=item["target"],
                                      limitBytes=limit, exclusions=agent.exclusions))
            digest.update(hashlib.sha256(profile.read_bytes()).digest())
        digest.update(json.dumps(conf["profiles"], sort_keys=True).encode())
        self.plan = digest.hexdigest()
        self.profile_pins = {name: hashlib.sha256(private(Path(item["bootstrap"])).read_bytes()).digest()
                             for name, item in zip(self.agents, conf["profiles"], strict=True)}
        self.paths = {item["id"]: Path(item["bootstrap"]) for item in conf["profiles"]}
        if self.revision != conf["revision"]:
            # All profiles share one executable. The adapter also checks the envelope revision.
            require(next(iter(self.agents.values()))._call("version")["revision"] == self.revision)
        if self.scheduling:
            from source_console_schedule import ConsoleSchedule
            self.scheduler = ConsoleSchedule(self)
        if saved is not None:
            self.state = saved
            require(self.state["plan"] == self.plan)
            if owned is not None:
                require(owned in self.agents)
            elif self.state["phase"] in ("RUNNING", "READY", "COMPLETE", "FAILED"):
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
        view = dict(self.state, profiles=self.profiles, revision=self.revision)
        view.pop("schedulePlan", None)
        if self.scheduler and (self.scheduler.owned or self.state["phase"] in ("READY", "COMPLETE")):
            view["schedule"] = self.scheduler.view()
        return view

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
        elif action in ("schedule-create", "schedule-enable", "schedule-delegate"):
            expected.add("intervalMinutes")
            if action == "schedule-enable" and "startNow" in fields:
                require(fields["startNow"] == "yes")
                expected.add("startNow")
        require(set(fields) == expected and fields["confirm"] == "yes" and fields["lang"] in ("ru", "en"))
        require(hmac.compare_digest(self.token(), fields["token"]))
        phase = self.state["phase"]
        if action in ("schedule-create", "schedule-enable", "schedule-pause",
                      "schedule-delegate", "schedule-hold", "schedule-release"):
            require(self.scheduler is not None)
            return self.scheduler.act(fields)
        require(not self.scheduler or not self.scheduler.owned)
        if action == "configure":
            selected = fields["profile"]
            require(phase == "UNCONFIGURED" and selected in self.agents)
        else:
            selected = self.state["selected"]
            require((action == "capture" and phase in ("READY", "COMPLETE")) or
                    (action == "resume" and phase == "FAILED" and self.state["message"] == "RESUME"))
        agent = self.agents[selected]
        require(hashlib.sha256(private(self.paths[selected]).read_bytes()).digest() == self.profile_pins[selected])
        if self.control and not self.control.refresh():
            # Consume this confirmation. A later policy recovery needs a fresh review.
            self.save()
            return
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


class Enrollment:
    """The root and destination come from the installation. Only relative denials can be added."""
    control = None

    def __init__(self, args):
        from urllib.parse import urlsplit
        self.args = args
        self.dir = private(args.directory, True)
        self.dest = self.dir / "enrollment"
        self.host = "127.0.0.1:" + str(args.port)
        self.secret = secrets.token_hex(32)
        self.review = self.editing = None
        self.lock = (self.dir / "console.lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.inputs = self.inventory()
        volume, tree, grant, policy, public = self.inputs
        receiver = grant["ingress"]
        source = grant["source"]
        require(policy["node"] == receiver and receiver != source and policy["ingress"] == [grant])
        require(volume["scope"] == source and volume["epoch"] == 1 and not policy.get("targets"))
        domain, = policy["domains"]
        trusted = domain["placement"]
        require(domain["trust"] == grant["trust"] and trusted["domain"] == grant["trust"]["domain"])
        require(trusted["allowedClasses"] == ["trusted"] and trusted["holders"] == [receiver]
                and trusted["transit"] == [source] and not trusted.get("targets") and not trusted.get("cloudEdges"))
        edge, = trusted["edges"]
        require(edge["from"] == source and edge["to"] == receiver and edge["mode"] == "push")
        nodes = policy["nodes"]
        require(len(nodes) == 2 and {n["id"] for n in nodes} == {source, receiver}
                and all(n["class"] == "trusted" for n in nodes))
        node, = [n for n in nodes if n["id"] == receiver]
        self.endpoint = node["endpoint"]
        parts = urlsplit(self.endpoint)
        require(parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
                and self.endpoint == "https://" + parts.netloc and parts.port != 0)
        require(re.fullmatch("[0-9a-f]{64}", grant["profile"]) and re.fullmatch("[0-9a-f]{64}", receiver))
        self.start, self.expiry = receiver_window(policy, grant)
        self.limit = min(64, grant["maxBytes"] // (2 << 20))
        require(self.limit > 0 and self.start <= time.time() < self.expiry)

    def inventory(self):
        return (read(self.args.enroll / "volume.json"), read(self.args.enroll / "tree.json"),
                read(self.args.enroll / "authority.json"), read(Path("/policy.json")),
                read(self.args.enroll / "public.json"))

    def token(self):
        return self.secret

    def view(self):
        return dict(tree=self.inputs[1]["path"], receiver=self.inputs[2]["ingress"], target=self.endpoint,
                    maxMiB=self.limit, revision=self.args.revision, review=self.review, editing=self.editing,
                    expires=datetime.datetime.fromtimestamp(self.expiry, datetime.timezone.utc).isoformat())

    def form(self, fields):
        require(set(fields) == {"token", "tree", "receiver", "label", "targetLabel",
                                "limit", "confirm", "lang", "exclusions"})
        require(all(type(v) is str for v in fields.values()))
        require(fields["token"].isascii() and hmac.compare_digest(self.token(), fields["token"]))
        require(fields["lang"] in ("ru", "en") and fields["confirm"] == "yes")
        view = self.view()
        require(fields["tree"] == view["tree"] and fields["receiver"] == view["receiver"])
        require(re.fullmatch("[1-9][0-9]?", fields["limit"]) and int(fields["limit"]) <= view["maxMiB"])
        for k in ("label", "targetLabel"):
            value = fields[k]
            require(value.isprintable() and value.strip() == value and 1 <= len(value) <= 80)
        return fields["label"], fields["targetLabel"], int(fields["limit"]), parse_exclusions(fields["exclusions"])

    def unchanged(self):
        require(self.inventory() == self.inputs and self.start <= time.time() < self.expiry)
        require(not self.dest.exists() and not self.dest.is_symlink())

    def submit(self, fields):
        if self.review is None:
            label, target, mib, exclusions = self.form(fields)
            self.unchanged()
            self.review = dict(label=label, targetLabel=target, limit=mib, exclusions=exclusions)
            self.editing = None
            self.secret = secrets.token_hex(32)
            return self
        # The second form carries only an intent and a single-use token. Never
        # reconstruct paths, receiver or limits from hidden confirmation fields.
        require(all(type(v) is str for v in fields.values()))
        require(fields["token"].isascii() and hmac.compare_digest(self.token(), fields["token"]))
        require(fields["lang"] in ("ru", "en"))
        keys = {"token", "lang", "action"}
        if fields["action"] == "edit":
            require(set(fields) == keys)
            self.editing, self.review = self.review, None
            self.secret = secrets.token_hex(32)
            return self
        require(fields["action"] == "apply" and set(fields) == keys | {"confirm"} and fields["confirm"] == "yes")
        self.secret = secrets.token_hex(32)
        if self.control and not self.control.refresh():
            return self
        self.unchanged()
        label, target, mib = self.review["label"], self.review["targetLabel"], self.review["limit"]
        volume, tree, grant, _, public = self.inputs
        domain = grant["trust"]["domain"]
        base = self.args.enroll
        local = dict(format="outpost-bootstrap-2", volume=volume, directory=str(Path(volume["root"]) / "runtime"),
                     node=grant["source"], ownerPublicKey=public["publicKey"], credentialFiles={},
                     certificateFile=str(base / "source.crt"), privateKeyFile=str(base / "source.key"),
                     caFile=str(base / "ca.crt"))
        selection = dict(rules=selection_rules(domain, self.review["exclusions"]),
                         domains={domain: True}, entryLimit=128)
        profile = dict(id=grant["profile"], origin=tree["origin"], consistency="best-effort", selection=selection,
                       maxSourceBytes=mib << 20, minimumCopies=1, copyTargets=[grant["ingress"]])
        boot = dict(format="outpost-source-agent-1", local=local, profile=profile, tree=tree,
                    dataKeyFile=str(base / "data-owner.json"), writerKeyFile=str(base / "writer-key.json"),
                    authorityFile=str(base / "authority.json"), endpoint=self.endpoint,
                    limits=dict(capacity=256 << 20, reserve=54 << 20, spool=64 << 20, telemetry=1 << 20))
        if self.control:
            self.control.bind(boot)
        name = "source-" + grant["profile"][:32]
        offer = dict(id=name, label=label, target=target, bootstrap=str(self.dest / "source.json"))
        config = dict(format="outpost-source-console-1", op=str(self.args.op), directory=str(self.dir),
                      port=self.args.port, revision=self.args.revision, profiles=[offer])
        # Both documents must appear in one rename. There is still no job or CLI invocation.
        staging = Path(tempfile.mkdtemp(dir=self.dir, prefix=".enrolling-"))
        try:
            persist(staging / "source.json", boot)
            persist(staging / "console.json", config)
            agent = Agent(self.args.op, staging / "source.json", staging)
            require(agent.validate() == mib << 20)
            os.rename(staging, self.dest)
        finally:
            if staging.exists():
                for entry in ("source.json", "console.json"):
                    (staging / entry).unlink(missing_ok=True)
                staging.rmdir()
        parent = os.open(self.dir, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        self.lock.close()
        app = Console(self.dest / "console.json", **schedule_options(self.args))
        app.control = self.control
        return app


def schedule_options(args):
    opts = dict(scheduling=getattr(args, "schedule_console", False),
                schedule_authority=getattr(args, "schedule_authority", None))
    require(opts["schedule_authority"] is None or opts["scheduling"]
            and re.fullmatch("[0-9a-f]{64}", opts["schedule_authority"]))
    return opts


def application(args):
    require(not schedule_options(args)["scheduling"] or getattr(args, "control_endpoint", None))
    app = local_application(args)
    if getattr(args, "control_endpoint", None) is not None:
        from source_control import PinnedControl
        try:
            if not args.config:
                require(args.enroll == Path("/private"))
            app.control = PinnedControl(args.control_endpoint, app.dir, persist)
            if isinstance(app, Console):
                for path in app.paths.values():
                    app.control.bind(read(path))
        except Exception:
            app.lock.close()
            raise
    return app


def local_application(args):
    if args.config:
        require(args.upgrade_from is None and not any((args.directory, args.op, args.revision, args.port)))
        return Console(args.config, **schedule_options(args))
    require(args.directory and args.op and args.revision and args.port and 1024 <= args.port <= 65535)
    require(re.fullmatch("[0-9a-f]{40}", args.revision) and args.op.resolve() == args.op)
    private(args.directory, True)
    private(args.enroll, True)
    path = args.directory / "enrollment"
    if path.exists() or path.is_symlink():
        saved = private(path, True) / "console.json"
        return Console(saved, enrollment=args, **schedule_options(args))
    require(args.upgrade_from is None)
    return Enrollment(args)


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
        page = render_setup if isinstance(app, Enrollment) else render
        lang = "en" if self.path.endswith("=en") else "ru"
        body = page(app.view(), app.token(), lang)
        if app.control:
            body = app.control.decorate(body, lang)
        return self.reply(200, body)

    def do_POST(self):
        app = self.server.app
        try:
            setup = isinstance(app, Enrollment)
            require(self.path == ("/setup" if setup else "/action") and self.headers.get_all("Host") == [app.host])
            require(self.headers.get_all("Origin") == ["http://" + app.host])
            require(self.headers.get_all("Content-Type") == ["application/x-www-form-urlencoded"])
            require("Transfer-Encoding" not in self.headers and len(self.headers.get_all("Content-Length", [])) == 1)
            require(re.fullmatch("[1-9][0-9]{0,4}", self.headers["Content-Length"]))
            size = int(self.headers["Content-Length"])
            require(size <= (32768 if setup else 1024))
            raw = self.rfile.read(size)
            # Decoding with replacement could silently turn a denial into a
            # different path. Bound the encoded request before decoding it.
            require(len(raw) == size and not re.search(rb"%(?![0-9A-Fa-f]{2})", raw))
            fields = unique(parse_qsl(raw.decode("ascii"), strict_parsing=True, errors="strict",
                                      keep_blank_values=True, max_num_fields=9 if setup else 8))
            if setup:
                self.server.app = app.submit(fields)
            else:
                app.act(fields)
        except (ValueError, KeyError, TypeError, RuntimeError):
            return self.reply(409, "Check the current source plan and reload.")
        return self.reply(303, location="/?lang=" + fields["lang"])


class Server(socketserver.UnixStreamServer):
    def service_actions(self):
        if isinstance(self.app, Console) and self.app.scheduler:
            self.app.scheduler.tick()

    def handle_error(self, request, client_address):
        print("console request failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config", type=Path)
    mode.add_argument("--enroll", type=Path)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--op", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--upgrade-from", metavar="COMMIT",
                        help="use --revision for this run with an existing enrollment pinned to COMMIT")
    parser.add_argument("--port", type=int)
    parser.add_argument("--schedule-console", action="store_true",
                        help="offer the private schedule editor for a control-bound source")
    parser.add_argument("--schedule-authority", metavar="SERVICE_SPKI_SHA256",
                        help="offer local opt-in to schedules signed by this pinned control service")
    parser.add_argument("--control-endpoint", metavar="HTTPS_ORIGIN",
                        help="compare the receiver policy with /policy.json over mutual TLS")
    os.umask(0o077)
    app = application(parser.parse_args())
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
