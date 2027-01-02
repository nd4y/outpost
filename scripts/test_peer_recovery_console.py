#!/usr/bin/env python3
"""Exercise the local peer console with private files and a synthetic CLI boundary."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import peer_recovery_console as console
import peer_recovery_state as state


PRIVATE = "private-cli-diagnostic"
PAYLOAD = b"synthetic selected contents\n"
REASON = "RECOVERY_DRILL"
STAMP = 1704067200


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def create(path, data, mode=0o600):
    with path.open("xb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)


def synthetic_entry(i):
    names = ["sample.txt", "alias.txt"] if i == 1 else [f"example-{i}.txt"]
    return dict(file=f"{i:064x}", version=f"{i + 4096:064x}", names=names, kind="file", size=len(PAYLOAD))


class Fixture:
    """Use with patch.object(console, "launch", fixture.launch) for the entire session.

    No CLI or service is started here. The fake CLI writes the same local artifacts
    that the real controller rereads and reconciles, without signing or decryption.
    """

    def __init__(self, root, count=2):
        root = Path(root).resolve(strict=True)
        for folder in ("web", "state", "target", "reader", "inputs"):
            (root / folder).mkdir(mode=0o700)
        inputs = root / "inputs"
        self.args = args = SimpleNamespace(
            directory=root / "web", state=root / "state", output=root / "target" / "new",
            generation="4" * 64, destination="Recovery A", outpost=inputs / "outpost",
            bootstrap=inputs / "bootstrap.json", enrollment=inputs / "enrollment.json",
            key=inputs / "reader.json", policy=inputs / "policy.json")
        node, domain, peer, repository = ("1" * 64, "2" * 64, "3" * 64, "5" * 64)
        self.pull = "6" * 64
        trust = dict(domain=domain, repository=repository, epoch=1)
        job = dict(peerRevision=1, operationId=self.pull, executor=node, kind="pull",
                   domain=domain, generation=args.generation, peer=peer)
        policy = dict(node=node, jobs=[job], domains=[dict(trust=trust)], limits=dict(attemptMillis=30000))
        enrollment = dict(tenant="7" * 64, node=node, domains=[trust], revoked=False)
        enrollment["class"] = "trusted"
        create(args.outpost, b"synthetic test marker\n", 0o700)
        create(args.bootstrap, encode(dict(node=node, directory=str(root / "reader"))))
        create(args.key, encode(dict(synthetic=PRIVATE)))
        create(args.policy, encode(policy))
        create(args.enrollment, encode(enrollment))
        self.entries = [synthetic_entry(i + 1) for i in range(count)]
        self.calls = []
        self.pending = set()
        self.failures = {}
        self.lost = set()
        self.intents = {}

    def session(self):
        return console.Session(self.args, -1)

    def launch(self, args, profile, action, intent, guard, child):
        self.calls.append(action)
        self.intents[action] = (args.state / "session.json").read_bytes()
        failure = self.failures.get(action)
        if action != "release":
            op = intent["operation"]
            event = dict(format=1, operationId=op, actorUID=os.geteuid(), command=action + "-peer",
                         reason=intent["reason"], target=args.generation,
                         scope="METADATA" if action == "list" else "SELECTED",
                         startedUnix=STAMP - 1, completedUnix=STAMP + 1, result="FAILED" if failure else "COMPLETE")
            if failure:
                event["failureCode"] = failure
            create(args.state / "audit" / (op + ".json"), encode(event))
        if failure:
            status = {"DENIED": 3, "CANCELED": 130}.get(failure, 7)
            error = dict(format="outpost-cli-1", error=dict(code=failure, exitCode=status))
            return subprocess.CompletedProcess([], status, b"", encode(error) + b"\n")

        result = dict(format="outpost-peer-" + action + "/v1", generation=args.generation,
                      policySHA256=hashlib.sha256(args.policy.read_bytes()).hexdigest(),
                      objectBytesReceived=1024, cleanupPending=action in self.pending)
        if action == "list":
            listing = dict(format="outpost-recovery-list-1", generation=args.generation, epoch=1,
                           sequence=1, snapshotUnix=STAMP - 60, entries=self.entries)
            create(args.state / "versions.json", encode(listing) + b"\n")
            result.update(listed=len(self.entries), metadataOnly=True)
        elif action == "restore":
            item, = (entry for entry in self.entries if entry["version"] == intent["version"])
            args.output.mkdir(mode=0o700)
            first = args.output / item["names"][0]
            create(first, PAYLOAD)
            for name in item["names"][1:]:
                os.link(first, args.output / name)
            restored = dict(files=1, directories=0, symlinks=0, aliases=len(item["names"]) - 1,
                            bytes=len(PAYLOAD), implicitDirectories=0)
            receipt = dict(generation=args.generation, epoch=1, sequence=1, checkpointMatch=True, restored=restored)
            result.update(version=item["version"], verifiedUnix=STAMP, recovery=receipt)
        elif action == "release":
            result = dict(format="outpost-peer-release/v1", generation=args.generation,
                          operationId=self.pull, state="RELEASED")
        else:
            raise ValueError("unexpected synthetic CLI action")
        if action in self.lost:
            raise TimeoutError(PRIVATE)
        stdout = encode(dict(format="outpost-cli-1", result=result)) + b"\n"
        return subprocess.CompletedProcess([], 0, stdout, b"")


def form(html, action, **changes):
    tokens = set(re.findall(rb'name="token" value="([a-f0-9]{64})"', html))
    token, = tokens
    data = dict(token=token.decode(), action=action)
    if action in ("list", "restore"):
        data["reason"] = REASON
    if action in ("list", "restore", "release", "stop"):
        data["confirm"] = "yes"
    data.update(changes)
    return urlencode(data).encode()


class PeerRecoveryConsoleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        replacement = patch.object(console, "launch", lambda *args: self.fake(*args))
        replacement.start()
        self.addCleanup(replacement.stop)
        self.reset()

    def reset(self, count=2):
        root = Path(tempfile.mkdtemp(dir=self.root))
        self.f = Fixture(root, count)
        self.args = self.f.args
        self.fake = self.f.launch
        self.session = self.f.session()
        self.version = self.f.entries[0]["version"]

    def check(self, response, phase, status=200):
        code, html = response
        self.assertEqual(code, status)
        self.assertIn(f'<main data-phase="{phase}">'.encode(), html)
        self.assertNotIn(str(self.root).encode(), html)
        self.assertNotIn(PRIVATE.encode(), html)
        if phase in ("UNCONFIRMED", "FAILED"):
            for value in (b"sample.txt", b"alias.txt", self.version.encode(), self.f.pull.encode()):
                self.assertNotIn(value, html)
        return html

    def get(self, phase, status=200):
        return self.check(self.session.handle("GET", b"", "en"), phase, status)

    def post(self, data, phase, status=200):
        return self.check(self.session.handle("POST", data, "ru"), phase, status)

    def reject(self, data):
        before = self.f.calls.copy()
        self.assertEqual(self.session.handle("POST", data, "en"), (403, b""))
        self.assertEqual(self.f.calls, before)

    def wait(self):
        with self.session.lock:
            thread = self.session.thread
        if thread:
            thread.join(10)
            self.assertFalse(thread.is_alive(), "synthetic CLI has not finished")

    def start(self, data, phase):
        self.post(data, phase, 202)
        self.wait()

    def listed(self):
        self.start(form(self.get("READY"), "list"), "LISTING")
        return self.get("LISTED")

    def review(self, html, version=None):
        return self.post(form(html, "choose", version=version or self.version), "REVIEW")

    def restore(self):
        request = form(self.review(self.listed()), "restore", version=self.version)
        self.start(request, "RESTORING")
        return request

    def test_list_page_review_restore_and_reopen(self):
        self.reset(count=21)
        first = self.listed()
        self.assertIn(b"sample.txt", first)
        self.assertNotIn(b"example-21.txt", first)
        last = self.post(form(first, "page", page=1), "LISTED")
        self.assertIn(b"example-21.txt", last)
        self.assertNotIn(b"sample.txt", last)
        for invalid in ("2", "01", "-1", "1.0", "0 ", "0000"):
            self.reject(form(last, "page", page=invalid))
        review = self.review(self.post(form(last, "page", page=0), "LISTED"))
        self.assertIn(b"alias.txt", review)
        request = form(review, "restore", version=self.version)
        self.start(request, "RESTORING")
        self.reject(request)
        page = self.get("VERIFIED")
        self.assertNotIn(b"<form", page)
        self.assertIn(b"2024-01-01 00:00:00 UTC", page)
        self.assertIn(f"<dt>Bytes restored</dt><dd>{len(PAYLOAD)}</dd>".encode(), page)
        self.assertEqual((self.args.output / "sample.txt").read_bytes(), PAYLOAD)
        self.assertTrue((self.args.output / "sample.txt").samefile(self.args.output / "alias.txt"))
        self.assertFalse((self.args.output / "example-2.txt").exists())
        events = [json.loads(p.read_bytes()) for p in (self.args.state / "audit").glob("*.json")]
        self.assertEqual({(r["command"], r["scope"]) for r in events},
                         {("list-peer", "METADATA"), ("restore-peer", "SELECTED")})
        self.assertEqual(len({r["operationId"] for r in events} | {self.f.pull}), 3)
        self.assertEqual(len(events), 2)
        raw = (self.args.state / "request.json").read_bytes()
        self.assertEqual(json.loads(raw), dict(format="outpost-peer-recovery/v1", tenant="7" * 64,
                                              domain="2" * 64, peer="3" * 64, operationId=self.f.pull,
                                              generation=self.args.generation,
                                              policySHA256=hashlib.sha256(self.args.policy.read_bytes()).hexdigest(),
                                              enrollment=json.loads(self.args.enrollment.read_bytes())))
        self.session = self.f.session()
        self.assertEqual(self.get("VERIFIED"), page)
        self.reject(request)
        self.assertEqual(self.f.calls, ["list", "restore"])

    def test_restart_finishes_local_preparation_without_starting_a_read(self):
        for partial in ("intent", "audit", "request"):
            with self.subTest(partial=partial):
                self.reset()
                request = form(self.get("READY"), "list")
                with patch.object(self.session, "prepare", side_effect=OSError(PRIVATE)):
                    self.reject(request)
                self.assertEqual(self.session.current["phase"], "PREPARING")
                state = self.args.state
                if partial != "intent":
                    (state / "audit").mkdir(mode=0o700)
                if partial == "request":
                    console.persist(self.session.request, self.session.profile.request)
                self.session = self.f.session()
                self.get("READY")
                self.assertEqual(self.f.calls, [])
                self.reject(request)
                self.listed()
                self.assertEqual(self.f.calls, ["list"])

    def test_thread_start_failure_leaves_no_fictitious_running_action(self):
        request = form(self.get("READY"), "list")
        with patch.object(threading.Thread, "start", side_effect=RuntimeError(PRIVATE)):
            self.reject(request)
        self.assertIsNone(self.session.thread)
        self.get("UNCONFIRMED")
        self.reject(request)
        self.session = self.f.session()
        self.get("UNCONFIRMED")
        self.assertEqual(self.f.calls, [])

    def test_terminal_read_and_idle_become_visible_together(self):
        session = self.session
        lock = session.lock
        states = []

        class InspectUnlock:
            def __enter__(self):
                lock.acquire()

            def __exit__(self, *exc):
                states.append((session.current["phase"], session.thread is not None))
                lock.release()

        session.lock = InspectUnlock()
        self.restore()
        self.get("VERIFIED")
        for terminal in ("LISTED", "VERIFIED"):
            self.assertIn((terminal, False), states)
            self.assertNotIn((terminal, True), states)

    def test_strict_form_and_no_writes_on_refusal(self):
        ready = self.get("READY")
        valid = form(ready, "list")
        for bad in (b"", valid + b"&reason=" + REASON.encode(), valid + b"&output=" + PRIVATE.encode(),
                    valid.replace(b"&confirm=yes", b""), valid.replace(b"confirm=yes", b"confirm=no"),
                    valid.replace(REASON.encode(), b"%FF"), valid.replace(REASON.encode(), b"unknown"),
                    valid.replace(b"token=", b"token=x"), valid.replace(b"action=list", b"action=other"),
                    valid + b"&x=" + b"0" * 1024, form(ready, "release"),
                    form(ready, "choose", version=self.version)):
            self.reject(bad)
        self.assertEqual(list(self.args.state.iterdir()), [])
        self.assertFalse(self.args.output.exists())
        self.session = self.f.session()
        self.reject(valid)
        self.assertEqual(self.f.calls, [])

    def test_review_token_binds_choice_and_is_revoked_on_get_change_or_restart(self):
        listing = self.listed()
        other = self.f.entries[1]["version"]
        self.reject(form(listing, "restore", version=self.version))
        self.reject(form(listing, "choose", version="a" * 64))
        self.reject(form(listing, "choose", version=self.version, reason=REASON))
        self.reject(form(listing, "release"))
        review = self.review(listing)
        self.reject(form(review, "restore", version=other))
        old = form(review, "restore", version=self.version)
        listing = self.get("LISTED")
        self.reject(old)
        review = self.review(listing)
        self.assertNotEqual(form(review, "restore", version=self.version), old)
        self.reject(old)
        previous = form(review, "restore", version=self.version)
        next_review = self.review(listing, other)
        self.reject(previous)
        self.session = self.f.session()
        self.reject(form(next_review, "restore", version=other))
        active = self.review(self.get("LISTED"), other)
        self.start(form(active, "restore", version=other), "RESTORING")
        self.assertIn(b"example-2.txt", self.get("VERIFIED"))
        self.assertEqual(self.f.calls, ["list", "restore"])

    def stop_read(self, action, failure="CANCELED", *, mutate=None, no_start=False):
        request = (form(self.get("READY"), "list") if action == "list"
                   else form(self.review(self.listed()), "restore", version=self.version))
        phase = "LISTING" if action == "list" else "RESTORING"
        entered, finish = threading.Event(), threading.Event()

        def held(*args):
            entered.set()
            if not finish.wait(10):
                raise TimeoutError()
            if no_start:
                raise console.NotStarted()
            result = self.f.launch(*args)
            if mutate is not None:
                mutate(result)
            return result

        self.f.failures[action] = failure
        self.fake = held
        try:
            self.post(request, phase, 202)
            self.assertTrue(entered.wait(5))
            shown = self.get(phase)
            stop = form(shown, "stop")
            self.reject(form(shown, "stop", confirm="no"))
            self.reject(form(shown, "stop", token="f"*64))
            self.reject(form(shown, "stop", version=self.version))
            waiting = self.post(stop, phase, 202)
            self.assertIn(b'id="read-stopping"', waiting)
            self.assertNotIn(b'id="stop-read"', waiting)
            self.reject(stop)
            self.reject(request)
        finally:
            finish.set()
            self.wait()
            self.fake = self.f.launch
            self.f.failures.clear()
        self.reject(stop)
        self.reject(request)
        return stop

    def test_confirmed_stop_reopens_without_starting_or_reusing_the_intent(self):
        for action in ("list", "restore"):
            for no_start in (False, True):
                with self.subTest(action=action, no_start=no_start):
                    self.reset()
                    stop = self.stop_read(action, no_start=no_start)
                    self.assertFalse(self.args.output.exists())
                    prior = self.session.current[action]["operation"]
                    calls = self.f.calls.copy()
                    self.session = self.f.session()
                    stopped = self.get("STOPPED")
                    self.assertIn(b'id="read-stopped"', stopped)
                    self.assertEqual(self.f.calls, calls)
                    self.reject(stop)
                    if action == "list":
                        self.start(form(stopped, "list"), "LISTING")
                        self.get("LISTED")
                    else:
                        self.reject(form(stopped, "restore", version=self.version))
                        self.start(form(self.review(stopped), "restore", version=self.version), "RESTORING")
                        self.get("VERIFIED")
                    self.assertNotEqual(prior, self.session.current[action]["operation"])

    def test_pause_resume_bound_to_turn_operation_and_exact_action(self):
        request = form(self.review(self.listed()), "restore", version=self.version)
        entered, finish = threading.Event(), threading.Event()

        def held(*args):
            entered.set()
            if not finish.wait(10):
                raise TimeoutError()
            return self.f.launch(*args)

        def sample(control, checked=1):
            child._sample(encode(dict(format="outpost-restore-progress-1", checked=checked, total=3,
                                      control=control, paused=bool(control % 2))))

        def command(html, action):
            cap, = re.findall(rb'<form id="' + action.encode() + rb'-read"[^>]*>'
                              rb'<input type="hidden" name="token" value="([a-f0-9]{64})"', html)
            return urlencode(dict(action=action, token=cap.decode())).encode()

        self.fake = held
        try:
            self.post(request, "RESTORING", 202)
            self.assertTrue(entered.wait(5))
            child = self.session.child
            child._control_open = True
            before = self.session.path.read_bytes()
            sample(0, 0)
            shown = self.get("RESTORING")
            pause, stop = command(shown, "pause"), command(shown, "stop")
            self.assertNotEqual(pause.split(b"token=")[1], stop.split(b"token=")[1])
            self.reject(stop.replace(b"action=stop", b"action=pause"))
            self.reject(pause + b"&confirm=yes")
            self.reject(pause.replace(b"action=pause", b"action=resume"))
            self.reject(pause.replace(b"action=pause", b"action=stop") + b"&confirm=yes")
            sample(0)
            waiting = self.post(pause, "RESTORING", 202)
            self.assertIn(b'id="read-pausing"', waiting)
            self.assertNotIn(b'id="read-command-sent"', waiting)
            self.reject(pause)
            with child._lock:
                child._dispatched = True
            self.assertIn(b'id="read-command-sent"', self.get("RESTORING"))
            sample(1)
            paused = self.get("RESTORING")
            self.assertIn(b'id="read-paused"', paused)
            self.assertIn(b'id="stop-read"', paused)
            resume = command(paused, "resume")
            self.reject(pause)
            self.reject(resume.replace(b"action=resume", b"action=pause"))
            self.assertIn(b'id="read-resuming"', self.post(resume, "RESTORING", 202))
            self.reject(resume)
            with child._lock:
                child._dispatched = True
            sample(2)
            fresh = command(self.get("RESTORING"), "pause")
            self.assertNotEqual(fresh, pause)
            self.reject(pause)
            self.reject(resume)
            self.assertEqual(self.session.path.read_bytes(), before)
            self.assertFalse(self.args.output.exists())
            sample(2, 3)
            self.reject(fresh)
            self.assertNotIn(b'id="pause-read"', self.get("RESTORING"))
        finally:
            finish.set()
            self.wait()
            self.fake = self.f.launch
        self.get("VERIFIED")
        self.reject(fresh)
        self.reject(resume)
        self.assertEqual(self.f.calls, ["list", "restore"])

    def test_stop_cannot_override_success_or_release_pending(self):
        self.stop_read("restore", None)
        self.get("VERIFIED")
        self.assertTrue(self.args.output.exists())
        self.reset()
        self.stop_read("restore", "PEER_RELEASE_PENDING")
        failed = self.get("FAILED")
        self.assertIn(b'value="release"', failed)
        self.assertNotIn(b'value="choose"', failed)

    def test_stop_requires_exact_receipt_and_absent_publication(self):
        for bad in ("extra", "returncode", "output", "result", "late"):
            with self.subTest(bad=bad):
                self.reset()

                def change(proc):
                    if bad == "extra":
                        proc.stdout = b"{}"
                    elif bad == "returncode":
                        proc.returncode = 7
                    elif bad == "output":
                        self.args.output.mkdir()
                    elif bad == "result":
                        proc.stderr = encode(dict(format="outpost-cli-1", error=dict(exitCode=130, code="DENIED")))

                self.stop_read("restore", mutate=change)
                if bad == "late":
                    self.get("STOPPED")
                    op = self.session.current["restore"]["operation"]
                    event = self.args.state / "audit" / (op + ".json")
                    saved = json.loads(event.read_bytes())
                    saved["completedUnix"] += 1
                    event.write_bytes(encode(saved))
                    self.session = self.f.session()
                self.get("UNCONFIRMED")

    def test_duplicate_post_while_in_progress_and_after_lost_http_response(self):
        entered, finish = threading.Event(), threading.Event()

        def blocked(*args):
            entered.set()
            if not finish.wait(10):
                raise TimeoutError(PRIVATE)
            return self.f.launch(*args)

        self.fake = blocked
        request = form(self.get("READY"), "list")
        try:
            self.post(request, "LISTING", 202)
            self.assertTrue(entered.wait(5))
            listing = self.get("LISTING")
            self.assertEqual(listing.count(b"<form"), 1)
            self.assertIn(b'id="stop-read"', listing)
            self.reject(request)
        finally:
            finish.set()
            self.wait()
        self.reject(request)
        self.get("LISTED")
        self.assertEqual(self.f.calls, ["list"])

    def test_release_is_separate_and_preserves_a_verified_restore(self):
        self.f.pending.update(("list", "restore"))
        pending = self.listed()
        self.assertNotIn(b'value="choose"', pending)
        self.reject(form(pending, "choose", version=self.version))
        self.reject(form(pending, "page", page=0))
        release = form(pending, "release")
        self.start(release, "RELEASING")
        self.reject(release)
        restore = form(self.review(self.get("LISTED")), "restore", version=self.version)
        self.start(restore, "RESTORING")
        self.session = self.f.session()
        pending = self.get("VERIFIED")
        self.assertIn(b'value="release"', pending)
        self.reject(restore)
        self.f.lost.add("release")
        self.start(form(pending, "release"), "RELEASING")
        self.f.lost.clear()
        retry = form(self.get("VERIFIED"), "release")
        self.start(retry, "RELEASING")
        self.reject(retry)
        self.session = self.f.session()
        self.assertNotIn(b"<form", self.get("VERIFIED"))
        self.assertEqual(self.f.calls, ["list", "release", "restore", "release", "release"])

    def test_failed_or_missing_cli_response_never_repeats_a_restore(self):
        for failure, phase in (("DENIED", "FAILED"), ("PEER_RELEASE_PENDING", "FAILED"), (None, "UNCONFIRMED")):
            with self.subTest(failure=failure):
                self.reset()
                if failure:
                    self.f.failures["restore"] = failure
                else:
                    self.f.lost.add("restore")
                request = self.restore()
                self.assertEqual(self.args.output.exists(), failure is None)
                self.session = self.f.session()
                self.reject(request)
                page = self.get(phase)
                if failure != "DENIED":
                    release = form(page, "release")
                    self.start(release, "RELEASING")
                    self.reject(release)
                self.assertNotIn(b"<form", self.get(phase))
                self.assertEqual(self.f.calls, ["list", "restore"] + ([] if failure == "DENIED" else ["release"]))

    def test_reopen_durable_inflight_intent_does_not_rerun_cli(self):
        for action in ("list", "restore"):
            with self.subTest(action=action):
                self.reset()
                if action == "list":
                    self.listed()
                else:
                    self.restore()
                # Simulate termination after the CLI effects, before the final
                # session commit. Keep the actual output, listing and audit.
                path = self.args.state / "session.json"
                path.write_bytes(self.f.intents[action])
                before = self.f.calls.copy()
                self.session = self.f.session()
                page = self.get("UNCONFIRMED")
                self.assertIn(b'value="release"', page)
                self.assertEqual(json.loads(path.read_bytes())["phase"], "UNCONFIRMED")
                self.assertEqual(self.f.calls, before)


    def test_release_remains_available_after_losing_local_evidence(self):
        for missing in ("versions.json", "output", "key"):
            with self.subTest(missing=missing):
                self.reset()
                self.f.pending.add("restore")
                replay = self.restore()
                self.get("VERIFIED")
                path = (self.args.state / missing if missing == "versions.json" else getattr(self.args, missing))
                path.rename(path.with_name("moved"))
                self.session = self.f.session()
                page = self.get("UNCONFIRMED")
                self.assertEqual(re.findall(rb'name="action" value="(\w+)"', page), [b"release"])
                self.reject(replay)
                self.reject(form(page, "choose", version=self.version))
                release = form(page, "release")
                self.start(release, "RELEASING")
                self.reject(release)
                self.assertNotIn(b"<form", self.get("UNCONFIRMED"))
                self.assertEqual(self.f.calls, ["list", "restore", "release"])

    def test_private_input_and_destination_rechecked_before_mutation(self):
        for case in ("state", "output-parent", "replace-parent", "key", "policy", "request", "list", "symlink",
                     "audit", "existing"):
            with self.subTest(case=case):
                self.reset()
                request = form(self.review(self.listed()), "restore", version=self.version)
                output, folder = self.args.output, self.args.state
                listing = folder / "versions.json"
                if case == "state":
                    folder.chmod(0o750)
                elif case == "output-parent":
                    output.parent.chmod(0o750)
                elif case == "replace-parent":
                    output.parent.rename(output.parent.with_name("original"))
                    output.parent.mkdir(mode=0o700)
                elif case == "key":
                    key = self.args.key
                    key.rename(key.with_name("old.json"))
                    create(key, key.with_name("old.json").read_bytes())
                elif case == "policy":
                    self.args.policy.write_bytes(self.args.policy.read_bytes() + b"\n")
                elif case == "request":
                    (folder / "request.json").write_bytes(b"{}")
                elif case == "list":
                    listing.write_bytes(listing.read_bytes().replace(b"sample.txt", b"edited.txt"))
                elif case == "symlink":
                    listing.rename(folder / "copy.json")
                    listing.symlink_to(folder / "copy.json")
                elif case == "audit":
                    audit, = (folder / "audit").glob("*.json")
                    audit.write_bytes(encode(dict(json.loads(audit.read_bytes()), target="9" * 64)))
                else:
                    create(output, b"preserve")
                # Try the live review token before GET has a chance to revoke it.
                self.reject(request)
                if case == "existing":
                    self.assertEqual(output.read_bytes(), b"preserve")
                elif case in ("state", "policy", "request"):
                    self.get("UNCONFIRMED", 503)
                else:
                    code, html = self.session.handle("GET", b"", "en")
                    self.assertIn(code, (200, 503))
                    self.check((code, html), "UNCONFIRMED", code)
                    self.assertNotIn(b"<form", html)
                self.assertEqual(self.f.calls, ["list"])

    def test_malformed_list_and_receipt_do_not_confirm_a_result(self):
        for action, field, wrong in (
            ("list", "metadataOnly", 1), ("list", "listed", 3), ("list", "policySHA256", "9" * 64),
            ("list", "objectBytesReceived", -1), ("list", "cleanupPending", 0),
            ("restore", "version", "8" * 64), ("restore", "verifiedUnix", STAMP + 2),
            ("restore", "recovery.checkpointMatch", False), ("restore", "recovery.sequence", 2),
            ("restore", "recovery.restored.aliases", 0), ("restore", "recovery.restored.bytes", 0),
        ):
            with self.subTest(action=action, field=field):
                self.reset()

                def altered(args, profile, kind, intent, guard, child):
                    proc = self.f.launch(args, profile, kind, intent, guard, child)
                    if kind == action:
                        envelope = json.loads(proc.stdout)
                        target = envelope["result"]
                        *parents, key = field.split(".")
                        for segment in parents:
                            target = target[segment]
                        target[key] = wrong
                        proc.stdout = encode(envelope)
                    return proc

                self.fake = altered
                if action == "list":
                    self.start(form(self.get("READY"), "list"), "LISTING")
                else:
                    self.restore()
                self.assertIn(b'value="release"', self.get("UNCONFIRMED"))

    def test_failed_cli_code_must_match_local_audit_and_exit_status(self):
        for field, wrong in (("code", "DENIED"), ("exitCode", 3)):
            with self.subTest(field=field):
                self.reset()
                self.f.failures["list"] = "PEER_RELEASE_PENDING"

                def altered(*args):
                    proc = self.f.launch(*args)
                    error = json.loads(proc.stderr)
                    error["error"][field] = wrong
                    proc.stderr = encode(error)
                    return proc

                self.fake = altered
                self.start(form(self.get("READY"), "list"), "LISTING")
                self.assertIn(b'value="release"', self.get("UNCONFIRMED"))

    def test_list_bounds_name_collisions_and_invalid_paths(self):
        path = self.args.state / "versions.json"
        profile = self.session.profile
        a, b = self.f.entries
        listing = dict(format="outpost-recovery-list-1", generation=self.args.generation, epoch=1,
                       sequence=1, snapshotUnix=STAMP)
        create(path, b"x")
        parent, child = dict(a, names=["folder"]), dict(b, names=["folder/child"])
        for entries in (
            [], [a, a], [b, a], [a, dict(b, version=a["version"])], [a, dict(b, names=["alias.txt"])],
            [parent, child], [dict(a, names=child["names"]), dict(b, names=parent["names"])],
            [dict(a, names=["../outside"])], [dict(a, names=["a" * 256])],
            [dict(a, names=[f"n{i}" for i in range(257)])],
            [synthetic_entry(i) for i in range(1, 4098)],
        ):
            path.write_bytes(encode(dict(listing, entries=entries)) + b"\n")
            with self.assertRaises(ValueError):
                state.read_list(path, profile)
        # A directory is allowed to be an ancestor even if listed last.
        entries = [dict(a, names=["folder/child"]), dict(b, kind="directory", names=["folder"], size=0)]
        raw = encode(dict(listing, entries=entries))
        path.write_bytes(raw + b"\n")
        self.assertEqual(len(state.read_list(path, profile)[2]), 2)
        for malformed in (raw[:-1] + b',"epoch":1}', raw.ljust((4 << 20) + 1, b" ")):
            path.write_bytes(malformed)
            with self.assertRaises(ValueError):
                state.read_list(path, profile)
        self.assertEqual(self.f.calls, [])


if __name__ == "__main__":
    unittest.main()
