#!/usr/bin/env python3
"""Single-checkpoint local recovery console. No management or public listener."""

import argparse
import fcntl
import hmac
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent))
import management_socket as web
from recovery_child import MAX_CONTROL, NotStarted, RecoveryChild
from peer_recovery_state import (Profile, REASONS, audit, common_receipt, decode, digest, encode,
                                 persist, private, read_list, verified_restore)
from peer_recovery_view import PAGE_SIZE, identifier, number, page, require


def fields(body):
    require(0 < len(body) <= 1024)
    parsed = parse_qs(body.decode("ascii"), strict_parsing=True, errors="strict",
                      keep_blank_values=True, max_num_fields=5)
    require(all(len(items) == 1 for items in parsed.values()))
    form = {k: v[0] for k, v in parsed.items()}
    keys = {"list": {"confirm", "reason"}, "page": {"page"}, "choose": {"version"},
            "restore": {"confirm", "reason", "version"}, "release": {"confirm"}, "stop": {"confirm"},
            "pause": set(), "resume": set()}
    require(set(form) == keys[form["action"]] | {"token", "action"})
    require(form.get("confirm", "yes") == "yes" and form.get("reason", REASONS[0]) in REASONS)
    if "version" in form:
        identifier(form["version"])
    return form


def distinct(left, right):
    require(left != right and left not in right.parents and right not in left.parents)


def launch(args, profile, action, intent, guard, child):
    argv = [str(args.outpost), "release-peer-restore" if action == "release" else action + "-peer",
            "--bootstrap", str(args.bootstrap), "--input", str(args.state / "request.json"),
            "--generation", args.generation]
    if action != "release":
        target = args.output if action == "restore" else args.state / "versions.json"
        argv.extend(["--key", str(args.key), "--output", str(target), "--audit-dir", str(args.state / "audit"),
                     "--operation", intent["operation"], "--reason", intent["reason"]])
        if action == "restore":
            argv.extend(["--version", intent["version"]])
        return child.run(argv, args.state, guard, profile.timeout, progress=action == "restore")
    # Release is a separate, non-interruptible owner action.
    # The child retains the directory lock even if its web process is killed.
    return subprocess.run(argv, env={"PATH": "/usr/bin:/bin", "HOME": str(args.state), "TMPDIR": str(args.state)},
                          pass_fds=(guard,), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=profile.timeout, check=False)


class Session:
    session_format = "outpost-peer-console/v1"
    uses_hold = True

    def profile_for(self):
        return Profile(self.args)

    def locations(self):
        args = self.args
        return ((args.directory, args.state, args.output, self.profile.reader),
                (args.bootstrap, args.key, args.enrollment, args.policy, args.outpost))

    def run_child(self, action, intent):
        return launch(self.args, self.profile, action, intent, self.guard, self.child)

    def verified_time(self, intent):
        return intent["result"]["verifiedUnix"]

    def __init__(self, args, guard):
        self.args, self.guard = args, guard
        self.lock = threading.Lock()
        self.thread = self.child = None
        self.secret = secrets.token_bytes(32)
        self.review = None
        self.profile = profile = self.profile_for()
        self.path = args.state / "session.json"
        self.request = args.state / "request.json"
        self.listfile = args.state / "versions.json"
        require(args.output.is_absolute() and args.output.name not in ("", ".", ".."))
        locations, inputs = self.locations()
        for i, folder in enumerate(locations):
            for other in locations[:i]:
                distinct(folder, other)
            for item in inputs:
                distinct(folder, item)
        self.current = dict(format=self.session_format, binding=profile.binding,
                            phase="READY", cleanupPending=False)
        self.saved = None
        if os.path.lexists(self.path):
            raw = private(self.path, 65536)
            record = decode(raw)
            require(record["binding"] == profile.binding and record["format"] == self.current["format"]
                    and record["phase"] in ("PREPARING", "READY", "LISTING", "LISTED", "RESTORING", "VERIFIED", "FAILED", "UNCONFIRMED", "STOPPED")
                    and ("stopped" in record) == (record["phase"] == "STOPPED")
                    and type(record["cleanupPending"]) is bool
                    and (self.uses_hold or not record["cleanupPending"]))
            self.current, self.saved = record, digest(raw)
            if record["phase"] == "PREPARING":
                self.prepare()
            # Never rerun an operation that might have reached disk or the holder.
            if record["phase"] in ("LISTING", "RESTORING"):
                self.commit(dict(record, phase="UNCONFIRMED", cleanupPending=self.uses_hold))
        else:
            self.current["resources"] = self.resources()
        self.snapshot()

    def resources(self):
        web.directory(self.args.output.parent)
        parent = self.args.output.parent.stat()
        return digest(encode([parent.st_dev, parent.st_ino, private(self.args.key, 1 << 20, read=False)]))

    def elements(self):
        # A power loss can leave a private stage before the first rename.
        # Stages are never authoritative and are preserved for inspection.
        return {p.name for p in self.args.state.iterdir() if not re.fullmatch(r"[.]pending-[0-9a-f]{32}", p.name)}

    def prepare(self):
        require(self.current["phase"] == "PREPARING")
        allowed = {"session.json", "audit"}
        if self.uses_hold:
            allowed.add("request.json")
        require(self.elements() <= allowed)
        directory = self.args.state / "audit"
        directory.mkdir(mode=0o700, exist_ok=True)
        web.directory(directory)
        require(not any(directory.iterdir()))
        if self.uses_hold:
            if not os.path.lexists(self.request):
                persist(self.request, self.profile.request)
            require(private(self.request, 128 << 10) == self.profile.request)
        self.commit(dict(self.current, phase="READY"))

    def validate(self):
        web.directory(self.args.state)
        web.directory(self.args.directory)
        require(self.profile_for().binding == self.profile.binding)
        if self.saved is None:
            require(not self.elements() and not os.path.lexists(self.args.output))
        else:
            require(digest(private(self.path, 65536)) == self.saved)
            if self.uses_hold:
                require(private(self.request, 128 << 10) == self.profile.request)
            else:
                require(not os.path.lexists(self.request))
        if self.current["phase"] == "READY":
            require(not os.path.lexists(self.args.output) and self.current["resources"] == self.resources())

    def commit(self, record):
        raw = encode(record)
        require(len(raw) <= 65536)
        persist(self.path, raw, replace=self.saved is not None)
        self.current, self.saved = record, digest(raw)

    def verify_list(self, intent):
        event = audit(self.args.state, self.profile, intent)
        require(event["result"] == "COMPLETE" and intent["action"] == "list")
        result = intent["result"]
        common_receipt(self.profile, result, "list")
        checksum, sequence, entries = read_list(self.listfile, self.profile)
        require(result["metadataOnly"] is True and checksum == intent["listSHA256"])
        number(result["listed"], len(entries), len(entries))
        return sequence, entries

    def verify_output(self, intent, entry, sequence):
        record = audit(self.args.state, self.profile, intent)
        require(intent["action"] == "restore" and intent["version"] == entry["version"])
        count = verified_restore(intent["result"], self.profile, record, entry, sequence)
        self.verify_published(intent)
        return count

    def verify_published(self, intent):
        # The CLI validated and published these bytes. This is a historical
        # result. Never open a restored path or follow a link to render a page.
        output = self.args.output
        require(output.is_dir() and output.resolve(strict=True) == output)
        info = output.stat()
        require(intent["published"] == [info.st_dev, info.st_ino])

    def _stopped(self, action, intent, proc=None):
        # The request is advisory. Only a proven non-start or matching CLI and
        # audit results can authorize another read. A committed result wins.
        require(self.child is not None and self.child.view()["stopping"] and action in ("list", "restore")
                and self.current[action] == intent and self.current["phase"] == {"list": "LISTING", "restore": "RESTORING"}[action])
        evidence = None
        if proc is not None:
            require(type(proc.returncode) is int and proc.returncode == 130 and not proc.stdout and len(proc.stderr) <= 8192)
            result = decode(proc.stderr)
            require(set(result) == {"format", "error"} and result["format"] == "outpost-cli-1"
                    and result["error"] == {"code": "CANCELED", "exitCode": 130}
                    and type(result["error"]["exitCode"]) is int)
            evidence = self._stop_evidence(intent)
        record = dict(self.current, phase="STOPPED", stopped=dict(action=action, evidence=evidence))
        self._verify_stop(record)
        return record

    def _stop_evidence(self, intent):
        event = audit(self.args.state, self.profile, intent, external=not self.uses_hold)
        require(set(event) == {"format", "operationId", "actorUID", "command", "reason", "target", "scope",
                              "startedUnix", "completedUnix", "result", "failureCode"}
                and event["result"] == "FAILED" and event["failureCode"] == "CANCELED")
        return digest(encode(event))

    def _verify_stop(self, record):
        self.validate()
        require(not record["cleanupPending"] and not os.path.lexists(self.args.output)
                and record["resources"] == self.resources())
        web.directory(self.args.state / "audit")
        saved = record["stopped"]
        action = saved["action"]
        require(set(saved) == {"action", "evidence"} and action in ("list", "restore"))
        intent = record[action]
        keys = {"action", "operation", "reason"}
        require(set(intent) == (keys if action == "list" else keys | {"version"})
                and intent["action"] == action and intent["reason"] in REASONS)
        op = identifier(intent["operation"])
        if action == "list":
            require("restore" not in record and not os.path.lexists(self.listfile))
        else:
            require(op != record["list"]["operation"])
            identifier(intent["version"])
        if saved["evidence"] is None:
            require(not os.path.lexists(self.args.state / "audit" / (op + ".json")))
        else:
            require(self._stop_evidence(intent) == identifier(saved["evidence"]))

    def snapshot(self, index=0, choice=None):
        self.validate()
        record = self.current
        phase = record["phase"]
        model = dict(self.profile.labels, phase=phase, cleanupPending=record["cleanupPending"])
        if self.thread is not None and phase not in ("LISTING", "RESTORING"):
            model["phase"] = "RELEASING"
            return model
        if phase in ("LISTING", "RESTORING") and self.child is not None:
            model["progress"] = progress = self.child.view()
            if (phase == "RESTORING" and "control" in progress and not progress["stopping"]
                    and not progress["transition"] and progress["checked"] < progress["total"]
                    and progress["control"] < MAX_CONTROL):
                model["controlToken"] = self.read_token(progress)
        if phase not in ("LISTED", "VERIFIED", "STOPPED"):
            return model
        try:
            if phase == "STOPPED":
                self._verify_stop(record)
                if record["stopped"]["action"] == "list":
                    return model
            require(self.resources() == record["resources"])
            web.directory(self.args.state / "audit")
            sequence, versions = self.verify_list(record["list"])
            if phase == "STOPPED":
                require(record["restore"]["version"] in versions)
            if phase == "VERIFIED":
                intent = record["restore"]
                entry = versions[intent["version"]]
                size = self.verify_output(intent, entry, sequence)
                model.update(entry=entry, restoredBytes=size, verifiedUnix=self.verified_time(intent),
                             operation=intent["operation"])
            elif choice is not None:
                model.update(phase="REVIEW", entry=versions[choice])
            else:
                pages = (len(versions) + PAGE_SIZE - 1) // PAGE_SIZE
                number(index, 0, pages - 1)
                start = index * PAGE_SIZE
                model.update(entries=list(versions.values())[start:start + PAGE_SIZE], page=index,
                             pages=pages, listed=len(versions))
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            if choice is not None or index:
                raise
            # A missing destination or list invalidates the displayed result,
            # but must not prevent release of an already authorized hold.
            model = dict(self.profile.labels, phase="UNCONFIRMED", cleanupPending=record["cleanupPending"])
        return model

    def read_token(self, progress):
        # A refreshed page may advance the block count. Its control is still
        # valid only until one command for this particular turn is accepted.
        value = [self.token(), "resume" if progress["paused"] else "pause", progress["control"]]
        return hmac.digest(self.secret, encode(value), "sha256").hex()

    def token(self, choice=None):
        # A reviewed version has a different capability from the catalog.
        if choice is not None:
            require(self.review is not None and self.review[0] == choice)
        return hmac.digest(self.secret, encode([self.current, self.review if choice is not None else None]), "sha256").hex()

    def handle(self, method, body, lang):
        with self.lock:
            try:
                if method == "GET" and not body:
                    self.review = None
                    return 200, page(lang, self.snapshot(), self.token())
                require(method == "POST")
                data = fields(body)
                action = data["action"]
                if action in ("pause", "resume"):
                    require(self.thread is not None and self.child is not None
                            and self.current["phase"] == "RESTORING" and not self.current["cleanupPending"])
                    visible = self.snapshot()
                    require("controlToken" in visible and visible["progress"]["paused"] == (action == "resume")
                            and hmac.compare_digest(identifier(data["token"]), visible["controlToken"]))
                    require(self.child.resume() if action == "resume" else self.child.pause())
                    # The read may advance while the response is being built.
                    return 202, page(lang, self.snapshot(), self.token())
                if action == "stop":
                    require(self.thread is not None and self.child is not None
                            and self.current["phase"] in ("LISTING", "RESTORING")
                            and hmac.compare_digest(identifier(data["token"]), self.token()) and self.child.stop())
                    model = dict(self.profile.labels, phase=self.current["phase"], cleanupPending=False,
                                 progress=self.child.view())
                    return 202, page(lang, model, self.token())
                require(self.thread is None)
                require(self.uses_hold or action != "release")
                choice = data.get("version")
                expected = self.token(choice if action == "restore" else None)
                require(hmac.compare_digest(identifier(data["token"]), expected))
                model = self.snapshot()
                if model["cleanupPending"]:
                    require(action == "release")
                elif model["phase"] == "READY" or model["phase"] == "STOPPED" and "entries" not in model:
                    require(action == "list")
                else:
                    require(model["phase"] in ("LISTED", "STOPPED") and "entries" in model
                            and action in ("page", "choose", "restore"))
                    if action == "page":
                        self.review = None
                        require(re.fullmatch(r"0|[1-9][0-9]{0,2}", data["page"]))
                        return 200, page(lang, self.snapshot(index=int(data["page"])), expected)
                    review = self.snapshot(choice=choice)
                    if action == "choose":
                        self.review = (choice, secrets.token_hex(32))
                        return 200, page(lang, review, self.token(choice))
                self.review = None
                self.start(action, data)
                return 202, page(lang, self.snapshot(), self.token())
            except Exception:
                # Reject malformed/stale forms without echoing paths or upstream errors.
                if method == "POST":
                    return 403, b""
                return 503, page(lang, dict(self.profile.labels, phase="UNCONFIRMED", cleanupPending=False), "")

    def start(self, action, data):
        require(self.thread is None and (self.uses_hold or action in ("list", "restore")))
        intent = None
        if action != "release":
            require(not os.path.lexists(self.args.output))
            intent = dict(action=action, operation=secrets.token_hex(32), reason=data["reason"])
            record = dict(self.current)
            record.pop("stopped", None)
            if action == "list":
                if self.saved is None:
                    self.commit(dict(self.current, phase="PREPARING"))
                    self.prepare()
                record["phase"] = "LISTING"
            else:
                intent["version"] = data["version"]
                record["phase"] = "RESTORING"
            require(self.resources() == self.current["resources"])
            web.directory(self.args.state / "audit")
            record[action] = intent
            self.commit(record)
        try:
            self.child = RecoveryChild() if action != "release" else None
            self.thread = threading.Thread(target=self.process, args=(action, intent))
            self.thread.start()
        except Exception:
            self.thread = self.child = None
            self.interrupted(action)
            raise

    def reconcile(self, action, intent, proc):
        self.validate()
        require(len(proc.stdout) <= 8192 and len(proc.stderr) <= 8192)
        record = dict(self.current)
        if proc.returncode:
            if action == "release":
                return record
            error = decode(proc.stderr)
            event = audit(self.args.state, self.profile, intent)
            require(error["format"] == "outpost-cli-1" and event["result"] == "FAILED"
                    and error["error"]["exitCode"] == proc.returncode
                    and error["error"]["code"] == event["failureCode"])
            record.update(phase="FAILED", cleanupPending=event["failureCode"] == "PEER_RELEASE_PENDING")
            return record
        if action != "release":
            require(self.resources() == self.current["resources"])
            web.directory(self.args.state / "audit")
        envelope = decode(proc.stdout)
        require(envelope["format"] == "outpost-cli-1" and not proc.stderr)
        result = envelope["result"]
        if action == "release":
            require(result == dict(format="outpost-peer-release/v1", generation=self.args.generation,
                                   operationId=self.profile.pull, state="RELEASED"))
            record["cleanupPending"] = False
            return record
        return self.accept(record, action, intent, result)

    def accept(self, record, action, intent, result):
        confirmed = dict(intent, result=result)
        if action == "list":
            confirmed["listSHA256"] = digest(private(self.listfile, 4 << 20))
            self.verify_list(confirmed)
            record["phase"] = "LISTED"
        else:
            sequence, versions = self.verify_list(record["list"])
            info = self.args.output.lstat()
            confirmed["published"] = [info.st_dev, info.st_ino]
            self.verify_output(confirmed, versions[intent["version"]], sequence)
            record["phase"] = "VERIFIED"
        record[action] = confirmed
        record["cleanupPending"] = result["cleanupPending"] if self.uses_hold else False
        return record

    def interrupted(self, action):
        # A failed release cannot erase a verified restore. If an outcome
        # write fails, keep the existing intent as a fence across restart.
        if action != "release":
            record = dict(self.current, phase="UNCONFIRMED", cleanupPending=self.uses_hold)
            try:
                self.commit(record)
            except Exception:
                self.current = record

    def process(self, action, intent):
        not_started = False
        try:
            proc = self.run_child(action, intent)
        except NotStarted:
            not_started, proc = True, None
        except Exception:
            proc = None
        # A terminal result and its idle state must become visible together.
        # Otherwise a concurrent refresh can mistake the end of a read for
        # a request to release a hold.
        with self.lock:
            try:
                if not_started or (proc is not None and proc.returncode == 130 and self.child is not None
                                   and self.child.view()["stopping"]):
                    record = self._stopped(action, intent, proc)
                else:
                    require(proc is not None)
                    record = self.reconcile(action, intent, proc)
                self.commit(record)
            except Exception:
                self.interrupted(action)
            finally:
                self.thread = self.child = None


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("directory", "state", "outpost", "bootstrap", "policy", "enrollment", "key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--generation", required=True)
    serve(parser.parse_args(), Session)


def serve(args, session_type):
    require(1024 <= args.port <= 65535)
    os.umask(0o077)
    web.directory(args.directory)
    web.directory(args.state)
    lock = os.open(args.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        application = session_type(args, lock)
        os.chdir(args.directory)
        with web.listener(args.directory, relative=True) as server:
            server.host = f"127.0.0.1:{args.port}"
            server.inbox, server.setup_only = args.state, application.handle
            server.serve_forever()
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("private recovery console unavailable")
