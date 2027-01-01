#!/usr/bin/env python3
"""Private owner UI for one online S3 or WebDAV generation. No cloud writes."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import peer_recovery_console as peer
from external_recovery_state import Profile
from peer_recovery_state import audit, decode, digest, encode, read_list, restored_size
from peer_recovery_view import number, require


def launch(args, profile, action, intent, guard):
    require(action in ("list", "restore") and intent["action"] == action)
    target = args.output if action == "restore" else args.state / "versions.json"
    argv = [str(args.outpost), action + "-external", "--bootstrap", str(args.bootstrap),
            "--trust", str(args.trust), "--key", str(args.key), "--generation", args.generation,
            "--output", str(target), "--audit-dir", str(args.state / "audit"),
            "--operation", intent["operation"], "--reason", intent["reason"]]
    if action == "restore":
        argv.extend(["--version", intent["version"]])
    # Keep the session lock until the last reader exits, including after a
    # console crash. No credentials in arguments or inherited environment.
    return subprocess.run(argv, env={"PATH": "/usr/bin:/bin", "HOME": str(args.state), "TMPDIR": str(args.state)},
                          pass_fds=(guard,), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=profile.timeout, check=False)


class Session(peer.Session):
    session_format = "outpost-external-console/v1"
    uses_hold = False

    def profile_for(self):
        return Profile(self.args)

    def locations(self):
        return (self.args.directory, self.args.state, self.args.output), self.profile.inputs

    def run_child(self, action, intent):
        return launch(self.args, self.profile, action, intent, self.guard)

    def event(self, intent):
        record = audit(self.args.state, self.profile, intent, external=True)
        fields = {"format", "operationId", "actorUID", "command", "reason", "target",
                  "scope", "startedUnix", "completedUnix", "result"}
        if record["result"] == "FAILED":
            fields.add("failureCode")
            require(re.fullmatch("[A-Z0-9_]{1,48}", record["failureCode"]))
        require(set(record) == fields)
        return record

    def complete(self, intent):
        record = self.event(intent)
        require(record["result"] == "COMPLETE" and digest(encode(record)) == intent["auditSHA256"])
        number(intent["completedUnix"], record["completedUnix"], record["completedUnix"])

    def verified_time(self, intent):
        # The local audit time is shown only after both events, the catalog,
        # the pinned destination and the selected recovery receipt were checked.
        return intent["completedUnix"]

    def verify_list(self, intent):
        self.complete(intent)
        result = intent["result"]
        require(intent["action"] == "list" and set(result) == {"generation", "listed", "metadataOnly"}
                and result["generation"] == self.args.generation and result["metadataOnly"] is True)
        checksum, sequence, entries = read_list(self.listfile, self.profile)
        require(checksum == intent["listSHA256"])
        number(result["listed"], len(entries), len(entries))
        return sequence, entries

    def verify_output(self, intent, entry, sequence):
        self.complete(intent)
        result = intent["result"]
        require(intent["action"] == "restore" and intent["version"] == entry["version"]
                and intent["operation"] != self.current["list"]["operation"]
                and set(result) == {"generation", "epoch", "sequence", "checkpointMatch", "restored"}
                and set(result["restored"]) == {"files", "symlinks", "directories", "aliases",
                                                "bytes", "implicitDirectories"})
        size = restored_size(result, self.profile, entry, sequence)
        self.verify_published(intent)
        return size

    def reconcile(self, action, intent, proc):
        self.validate()
        require(action in ("list", "restore") and action == intent["action"]
                and len(proc.stdout) <= 8192 and len(proc.stderr) <= 8192
                and self.resources() == self.current["resources"])
        peer.web.directory(self.args.state / "audit")
        event = self.event(intent)
        if proc.returncode:
            require(not proc.stdout and not os.path.lexists(self.args.output)
                    and (action != "list" or not os.path.lexists(self.listfile)))
            failure = decode(proc.stderr)
            require(set(failure) == {"format", "error"} and failure["format"] == "outpost-cli-1"
                    and set(failure["error"]) == {"exitCode", "code"} and event["result"] == "FAILED"
                    and failure["error"]["code"] == event["failureCode"])
            number(proc.returncode, 1, 255)
            number(failure["error"]["exitCode"], proc.returncode, proc.returncode)
            return dict(self.current, phase="FAILED")
        require(event["result"] == "COMPLETE" and not proc.stderr
                and (action != "list" or not os.path.lexists(self.args.output)))
        envelope = decode(proc.stdout)
        require(set(envelope) == {"format", "revision", "result"} and envelope["format"] == "outpost-cli-1"
                and re.fullmatch("development|[0-9a-f]{40}", envelope["revision"]))
        confirmed = dict(intent, auditSHA256=digest(encode(event)), completedUnix=event["completedUnix"])
        return self.accept(dict(self.current), action, confirmed, envelope["result"])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("directory", "state", "outpost", "bootstrap", "trust", "key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=3600)
    peer.serve(parser.parse_args(), Session)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("private external recovery console unavailable")
