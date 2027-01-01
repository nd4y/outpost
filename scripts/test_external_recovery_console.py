#!/usr/bin/env python3
"""Exercise the local external recovery controller without a provider or CLI."""

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import external_recovery_console as console
import test_external_recovery_state as profiles
from test_peer_recovery_console import PAYLOAD, PRIVATE, REASON, STAMP, create, encode, form, synthetic_entry


class ExternalRecoveryConsoleTests(unittest.TestCase):
    def setUp(self):
        self.launch = console.launch
        replacement = patch.object(console, "launch", self.fake_cli)
        replacement.start()
        self.addCleanup(replacement.stop)
        self.reset()

    def reset(self, kind="s3", count=2):
        # Reuse the private reader fixture, including its independently computed target.
        fixture = self.fixture = profiles.ExternalRecoveryStateTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.args = args = fixture.args
        if kind == "webdav":
            fixture.profile.pop("region")
            fixture.profile["kind"] = kind
            fixture.reader["target"] = profiles.target(fixture.profile)
            profiles.write(args.bootstrap, fixture.reader)
        self.entries = [synthetic_entry(i + 1) for i in range(count)]
        self.version = self.entries[0]["version"]
        self.state = args.state / "session.json"
        self.listing = args.state / "versions.json"
        self.calls = []
        self.completed = []
        self.pending = {}
        self.operations = {}
        self.denied = self.lose = self.mutate = None
        self.reopen()

    def reopen(self):
        self.session = console.Session(self.args, -1)

    def audit_path(self, action):
        return self.args.state / "audit" / (self.operations[action] + ".json")

    def fake_cli(self, args, profile, action, intent, guard, child):
        # Persist only the artifacts the real CLI would publish. The session
        # must independently reconcile them with its already recorded intent.
        self.calls.append(action)
        self.pending[action] = self.state.read_bytes()
        operation = self.operations[action] = intent["operation"]
        failed = action == self.denied
        event = dict(format=1, operationId=operation, actorUID=os.geteuid(), command=action + "-external",
                     reason=intent["reason"], target=args.generation,
                     scope="METADATA" if action == "list" else "SELECTED",
                     startedUnix=STAMP - 1, completedUnix=STAMP, result="FAILED" if failed else "COMPLETE")
        if failed:
            event["failureCode"] = "DENIED"
        create(self.audit_path(action), encode(event))
        if failed:
            error = dict(format="outpost-cli-1", error=dict(code="DENIED", exitCode=3))
            proc = subprocess.CompletedProcess([], 3, b"", encode(error) + b"\n")
        else:
            if action == "list":
                listing = dict(format="outpost-recovery-list-1", generation=args.generation, epoch=profile.epoch,
                               sequence=1, snapshotUnix=STAMP - 60, entries=self.entries)
                create(self.listing, encode(listing) + b"\n")
                result = dict(generation=args.generation, listed=len(self.entries), metadataOnly=True)
            elif action == "restore":
                item, = (e for e in self.entries if e["version"] == intent["version"])
                args.output.mkdir(mode=0o700)
                first = args.output / item["names"][0]
                create(first, PAYLOAD)
                for name in item["names"][1:]:
                    os.link(first, args.output / name)
                restored = dict(files=1, directories=0, symlinks=0, aliases=len(item["names"]) - 1,
                                bytes=len(PAYLOAD), implicitDirectories=0)
                result = dict(generation=args.generation, epoch=profile.epoch, sequence=1,
                              checkpointMatch=True, restored=restored)
            else:
                raise ValueError("unexpected external action")
            envelope = dict(format="outpost-cli-1", revision="a" * 40, result=result)
            proc = subprocess.CompletedProcess([], 0, encode(envelope) + b"\n", b"")
        if self.mutate:
            self.mutate(action, proc)
        # A broken mock must not masquerade as an expected uncertain outcome.
        self.completed.append(action)
        if action == self.lose:
            raise TimeoutError(PRIVATE)
        return proc

    def check(self, response, phase, status=200):
        code, html = response
        self.assertEqual(code, status)
        self.assertIn(f'<main data-phase="{phase}">'.encode(), html)
        self.assertIn(f'data-storage-kind="{self.fixture.profile["kind"]}"'.encode(), html)
        for value in (self.fixture.reader["target"], self.fixture.trust["domain"], self.args.generation):
            self.assertIn(value.encode(), html)
        for value in (str(self.args.state.parent), "example.invalid", "opaque access data", "opaque owner data",
                      "private test roots", PRIVATE, 'value="release"', "RELEASING"):
            self.assertNotIn(value.encode(), html)
        if phase in ("LISTING", "RESTORING") and b'id="read-stopping"' not in html:
            self.assertEqual(html.count(b"<form"), 1)
            self.assertIn(b'id="stop-read"', html)
        elif phase in ("LISTING", "RESTORING", "UNCONFIRMED", "FAILED", "VERIFIED"):
            self.assertNotIn(b"<form", html)
        if phase in ("UNCONFIRMED", "FAILED"):
            for value in (b"sample.txt", b"alias.txt", self.version.encode(), b"<time"):
                self.assertNotIn(value, html)
        return html

    def get(self, phase):
        return self.check(self.session.handle("GET", b"", "en"), phase)

    def post(self, data, phase, status=200):
        return self.check(self.session.handle("POST", data, "ru"), phase, status)

    def reject(self, data):
        before = list(self.calls)
        self.assertEqual(self.session.handle("POST", data, "en"), (403, b""))
        self.assertEqual(self.calls, before)

    def wait(self):
        with self.session.lock:
            thread = self.session.thread
        if thread:
            thread.join(10)
            self.assertFalse(thread.is_alive(), "synthetic reader did not finish")
        self.assertEqual(self.completed, self.calls)

    def start(self, data, action):
        self.post(data, "LISTING" if action == "list" else "RESTORING", 202)
        self.wait()
        self.assertEqual(self.calls, ["list"] if action == "list" else ["list", "restore"])
        self.assertIs(json.loads(self.state.read_bytes())["cleanupPending"], False)
        self.assertFalse((self.args.state / "request.json").exists())

    def listed(self):
        self.start(form(self.get("READY"), "list"), "list")
        return self.get("LISTED")

    def review(self, html):
        return self.post(form(html, "choose", version=self.version), "REVIEW")

    def request(self, action):
        if action == "list":
            return form(self.get("READY"), "list")
        return form(self.review(self.listed()), "restore", version=self.version)

    def terminal(self, phase, replay):
        before = list(self.calls)
        self.get(phase)
        self.reopen()
        self.reject(replay)
        self.get(phase)
        self.assertEqual(self.calls, before)

    def test_select_one_version_restore_aliases_and_reopen_both_readers(self):
        for kind in ("s3", "webdav"):
            with self.subTest(kind=kind):
                self.reset(kind, count=21)
                self.get("READY")
                self.assertEqual(list(self.args.state.iterdir()), [])
                listing = self.listed()
                self.assertIn(b"sample.txt", listing)
                self.assertNotIn(b"alias.txt", listing)
                last = self.post(form(listing, "page", page=1), "LISTED")
                self.assertIn(b"example-21.txt", last)
                self.assertNotIn(b"sample.txt", last)
                self.reopen()
                review = self.review(self.get("LISTED"))
                self.assertIn(b"alias.txt", review)
                self.assertEqual(self.calls, ["list"])
                self.assertFalse(self.args.output.exists())
                request = form(review, "restore", version=self.version)
                self.start(request, "restore")
                page = self.get("VERIFIED")
                self.assertIn(b"2024-01-01 00:00:00 UTC", page)
                self.assertIn(f"<dt>Bytes restored</dt><dd>{len(PAYLOAD)}</dd>".encode(), page)
                self.assertIn(self.operations["restore"].encode(), page)
                self.assertEqual((self.args.output / "sample.txt").read_bytes(), PAYLOAD)
                self.assertTrue((self.args.output / "sample.txt").samefile(self.args.output / "alias.txt"))
                self.assertEqual({p.name for p in self.args.output.iterdir()}, {"sample.txt", "alias.txt"})
                self.assertNotEqual(self.operations["list"], self.operations["restore"])
                for path in (self.state, self.audit_path("list"), self.audit_path("restore")):
                    raw = path.read_bytes()
                    for private in (b"sample.txt", b"alias.txt", b"example.invalid", PAYLOAD):
                        self.assertNotIn(private, raw)
                for action, scope in (("list", "METADATA"), ("restore", "SELECTED")):
                    record = json.loads(self.pending[action])
                    self.assertEqual(record[action]["operation"], self.operations[action])
                    self.assertEqual(record[action]["reason"], REASON)
                    event = json.loads(self.audit_path(action).read_bytes())
                    self.assertEqual((event["command"], event["scope"], event["result"]),
                                     (action + "-external", scope, "COMPLETE"))
                self.assertEqual(json.loads(self.pending["restore"])["restore"]["version"], self.version)
                self.terminal("VERIFIED", request)

    def test_only_confirmed_metadata_request_with_no_browser_paths(self):
        ready = self.get("READY")
        request = form(ready, "list")
        for bad in (b"", request.replace(b"&confirm=yes", b""), request.replace(b"confirm=yes", b"confirm=no"),
                    request.replace(REASON.encode(), b"invalid"), request.replace(b"token=", b"token=x"),
                    request + b"&reason=" + REASON.encode(), request + b"&output=%2Ftmp",
                    request + b"&bootstrap=other", request + b"&target=" + b"7" * 64, request + b"&key=other",
                    request + b"&generation=" + b"1" * 64, form(ready, "release"),
                    form(ready, "choose", version=self.version)):
            self.reject(bad)
        self.assertEqual(list(self.args.state.iterdir()), [])
        self.assertFalse(self.args.output.exists())
        self.reopen()
        self.reject(request)
        self.assertEqual(self.calls, [])

    def test_review_binds_version_and_is_revoked_by_cancel_or_restart(self):
        listing = self.listed()
        self.reject(form(listing, "restore", version=self.version))
        self.reject(form(listing, "release"))
        self.reject(form(listing, "choose", version="a" * 64))
        review = self.review(listing)
        request = form(review, "restore", version=self.version)
        self.reject(form(review, "restore", version=self.entries[1]["version"]))
        self.reject(request.replace(b"&confirm=yes", b""))
        self.reject(request + b"&output=elsewhere")
        self.reject(request.replace(b"&version=" + self.version.encode(), b""))
        self.reject(request.replace(REASON.encode(), b""))
        listing = self.get("LISTED")
        self.reject(request)
        new_request = form(self.review(listing), "restore", version=self.version)
        self.assertNotEqual(request, new_request)
        self.reopen()
        self.reject(new_request)
        self.assertEqual(self.calls, ["list"])
        self.assertFalse(self.args.output.exists())

    def test_stop_requires_cancel_evidence_before_a_new_cloud_request(self):
        for kind in ("s3", "webdav"):
            with self.subTest(kind=kind):
                self.reset(kind)
                request = self.request("restore")
                self.denied = "restore"
                entered, proceed = threading.Event(), threading.Event()

                def held(*args):
                    entered.set()
                    if not proceed.wait(10):
                        raise TimeoutError()
                    proc = self.fake_cli(*args)
                    event = json.loads(self.audit_path("restore").read_bytes())
                    event["failureCode"] = "CANCELED"
                    self.audit_path("restore").write_bytes(encode(event))
                    proc.stderr = encode(dict(format="outpost-cli-1", error=dict(code="CANCELED", exitCode=130)))
                    proc.returncode = 130
                    return proc

                with patch.object(console, "launch", held):
                    try:
                        self.post(request, "RESTORING", 202)
                        self.assertTrue(entered.wait(5))
                        stop = form(self.get("RESTORING"), "stop")
                        self.post(stop, "RESTORING", 202)
                        self.reject(stop)
                    finally:
                        proceed.set()
                        self.wait()
                self.assertFalse(self.args.output.exists())
                self.reopen()
                paused = self.get("STOPPED")
                self.reject(request)
                self.reject(stop)
                self.assertEqual(self.calls, ["list", "restore"])
                prior = self.operations["restore"]
                self.denied = None
                self.post(form(self.review(paused), "restore", version=self.version), "RESTORING", 202)
                self.wait()
                self.get("VERIFIED")
                self.assertNotEqual(self.operations["restore"], prior)

    def test_busy_refresh_cannot_start_a_second_read(self):
        entered, resume = threading.Event(), threading.Event()

        def held(*args):
            entered.set()
            if not resume.wait(10):
                raise TimeoutError(PRIVATE)
            return self.fake_cli(*args)

        request = self.request("restore")
        with patch.object(console, "launch", held):
            try:
                self.post(request, "RESTORING", 202)
                self.assertTrue(entered.wait(10))
                self.get("RESTORING")
                self.reject(request)
            finally:
                resume.set()
                self.wait()
        self.get("VERIFIED")
        self.assertEqual(self.calls, ["list", "restore"])

    def test_denial_requires_matching_error_and_failure_record_without_output(self):
        for action in ("list", "restore"):
            for case in ("confirmed", "code", "exit", "stdout", "partial"):
                with self.subTest(action=action, case=case):
                    self.reset()
                    request = self.request(action)
                    self.denied = action

                    def alter(current, proc):
                        if case == "stdout":
                            proc.stdout = b"{}"
                        elif case == "partial":
                            if current == "list":
                                create(self.listing, b"{}")
                            else:
                                self.args.output.mkdir(mode=0o700)
                        elif case == "code":
                            proc.stderr = proc.stderr.replace(b"DENIED", b"INVALID")
                        elif case == "exit":
                            proc.returncode = 7

                    self.mutate = alter
                    self.start(request, action)
                    self.terminal("FAILED" if case == "confirmed" else "UNCONFIRMED", request)

    def test_timeout_after_publication_never_repeats_a_read(self):
        for action in ("list", "restore"):
            with self.subTest(action=action):
                self.reset("webdav")
                request = self.request(action)
                self.lose = action
                self.start(request, action)
                self.assertTrue(self.listing.exists())
                self.assertEqual(self.args.output.exists(), action == "restore")
                self.assertEqual(json.loads(self.audit_path(action).read_bytes())["result"], "COMPLETE")
                self.terminal("UNCONFIRMED", request)

    def test_restart_after_cli_effects_before_terminal_commit(self):
        for action in ("list", "restore"):
            with self.subTest(action=action):
                self.reset()
                request = self.request(action)
                self.start(request, action)
                self.get("LISTED" if action == "list" else "VERIFIED")
                self.state.write_bytes(self.pending[action])
                before = list(self.calls)
                self.reopen()
                record = json.loads(self.state.read_bytes())
                self.assertEqual(record["phase"], "UNCONFIRMED")
                self.assertIs(record["cleanupPending"], False)
                self.terminal("UNCONFIRMED", request)
                self.assertEqual(self.calls, before)

    def test_thread_start_failure_does_not_authorize_another_read(self):
        request = self.request("list")
        with patch.object(threading.Thread, "start", side_effect=RuntimeError(PRIVATE)):
            self.reject(request)
        self.assertIsNone(self.session.thread)
        self.terminal("UNCONFIRMED", request)
        self.assertEqual(self.calls, [])

    def test_mismatched_audit_never_confirms_metadata_or_restore(self):
        for action in ("list", "restore"):
            for field, wrong in (("actorUID", os.geteuid() + 1), ("operationId", "7" * 64),
                                 ("target", "5" * 64), ("scope", "WHOLE"), ("command", action + "-peer"),
                                 ("reason", "OPERATOR_REQUEST"), ("result", "ADMITTED"),
                                 ("completedUnix", STAMP - 2)):
                with self.subTest(action=action, field=field):
                    self.reset()
                    request = self.request(action)

                    def alter(current, proc):
                        path = self.audit_path(current)
                        event = json.loads(path.read_bytes())
                        event[field] = wrong
                        path.write_bytes(encode(event))

                    self.mutate = alter
                    self.start(request, action)
                    self.terminal("UNCONFIRMED", request)

    def test_rejects_malformed_or_wrong_checkpoint_receipts(self):
        for action, field, wrong in (
            ("list", "envelope.revision", "invalid"), ("restore", "envelope.extra", True),
            ("list", "generation", "5" * 64), ("list", "listed", 1), ("list", "metadataOnly", 1),
            ("list", "cleanupPending", False), ("restore", "generation", "6" * 64),
            ("restore", "epoch", 1), ("restore", "sequence", 2), ("restore", "checkpointMatch", 1),
            ("restore", "restored.aliases", 0), ("restore", "restored.bytes", 0),
            ("restore", "restored.files", True), ("restore", "restored.implicitDirectories", -1),
            ("restore", "restored.extra", 0), ("restore", "version", self.version),
        ):
            with self.subTest(action=action, field=field):
                self.reset()
                request = self.request(action)

                def alter(current, proc):
                    envelope = json.loads(proc.stdout)
                    result = envelope["result"]
                    if field.startswith("envelope."):
                        result = envelope
                    elif field.startswith("restored."):
                        result = result["restored"]
                    result[field.split(".")[-1]] = wrong
                    proc.stdout = encode(envelope) + b"\n"

                self.mutate = alter
                self.start(request, action)
                self.terminal("UNCONFIRMED", request)

    def test_recheck_private_inputs_and_scope_before_restore(self):
        for case in ("key", "trust", "credential", "ca", "bootstrap", "target", "destination", "generation",
                     "peer-request"):
            with self.subTest(case=case):
                self.reset()
                request = self.request("restore")
                if case == "target":
                    self.fixture.profile["endpoint"] = "https://other.invalid"
                    self.fixture.reader["target"] = profiles.target(self.fixture.profile)
                    profiles.write(self.args.bootstrap, self.fixture.reader)
                elif case == "destination":
                    self.args.output = self.args.output.with_name("another")
                elif case == "generation":
                    self.args.generation = "6" * 64
                elif case == "peer-request":
                    create(self.args.state / "request.json", b"{}")
                else:
                    source = self.fixture if case in ("credential", "ca") else self.args
                    path = getattr(source, case)
                    replacement = path.with_name("replacement")
                    create(replacement, path.read_bytes())
                    os.replace(replacement, path)
                self.reject(request)
                with self.assertRaises((ValueError, OSError)):
                    self.reopen()
                self.assertEqual(self.calls, ["list"])
                self.assertFalse(self.args.output.exists())

    def test_lost_listing_or_audit_blocks_restore_and_preserves_existing_output(self):
        for case in ("listing", "audit", "edited", "existing"):
            with self.subTest(case=case):
                self.reset()
                request = self.request("restore")
                if case == "existing":
                    create(self.args.output, b"preserve")
                elif case == "edited":
                    self.listing.write_bytes(self.listing.read_bytes().replace(b"sample.txt", b"edited.txt"))
                else:
                    path = self.listing if case == "listing" else self.audit_path("list")
                    path.rename(path.with_suffix(".missing"))
                self.reject(request)
                if case == "existing":
                    self.assertEqual(self.args.output.read_bytes(), b"preserve")
                else:
                    self.terminal("UNCONFIRMED", request)
                self.assertEqual(self.calls, ["list"])

    def test_loss_of_verified_evidence_disables_readback_and_replay(self):
        for case in ("listing", "list", "restore", "output", "time"):
            with self.subTest(case=case):
                self.reset()
                request = self.request("restore")
                self.start(request, "restore")
                self.get("VERIFIED")
                if case == "output":
                    self.args.output.rename(self.args.output.with_name("original"))
                    self.args.output.mkdir(mode=0o700)
                elif case == "time":
                    path = self.audit_path("restore")
                    event = json.loads(path.read_bytes())
                    event["completedUnix"] += 1
                    path.write_bytes(encode(event))
                else:
                    path = self.listing if case == "listing" else self.audit_path(case)
                    path.rename(path.with_suffix(".missing"))
                self.terminal("UNCONFIRMED", request)
                self.assertEqual(self.calls, ["list", "restore"])

    def test_external_cli_arguments_only_use_bound_inputs(self):
        args = self.args
        child = Mock()
        with self.assertRaises(ValueError):
            self.launch(args, self.session.profile, "release", dict(action="release"), 17, child)
        child.run.assert_not_called()
        for action in ("list", "restore"):
            with self.subTest(action=action):
                intent = dict(action=action, operation="9" * 64, reason=REASON)
                output = self.listing if action == "list" else args.output
                expected = {"--bootstrap": str(args.bootstrap), "--trust": str(args.trust),
                            "--key": str(args.key), "--generation": args.generation, "--output": str(output),
                            "--audit-dir": str(args.state / "audit"), "--operation": intent["operation"],
                            "--reason": REASON}
                if action == "restore":
                    intent["version"] = self.version
                    expected["--version"] = self.version
                child = Mock()
                result = self.launch(args, self.session.profile, action, intent, 17, child)
                self.assertIs(result, child.run.return_value)
                child.run.assert_called_once()
                argv, root, guard, timeout = child.run.call_args.args
                self.assertEqual(argv[:2], [str(args.outpost), action + "-external"])
                self.assertEqual(len(argv), 2 + 2 * len(expected))
                self.assertEqual(dict(zip(argv[2::2], argv[3::2])), expected)
                self.assertEqual((root, guard, timeout), (args.state, 17, self.session.profile.timeout))
                self.assertEqual(child.run.call_args.kwargs, {"progress": action == "restore"})


if __name__ == "__main__":
    unittest.main()
