#!/usr/bin/env python3
"""Exercise durable dispatch independently of CLI signatures and the HTTP transport."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_control import ObservationUnsupported
from source_console_agent import assignment_metadata, validate_schedule_config
import test_source_schedule_console as fixture


def encoded(data):
    return base64.b64encode(data).decode()


def as_document(value):
    return encoded(json.dumps(value, separators=(",", ":")).encode())


class SourceDispatchTests(unittest.TestCase):
    # Reuse the in-memory source and real console state files, without
    # inheriting or re-running the manual scheduling test cases.
    close = fixture.ScheduleConsoleTests.close
    form = fixture.ScheduleConsoleTests.form
    act = fixture.ScheduleConsoleTests.act
    join = fixture.ScheduleConsoleTests.join
    service = "d" * 64

    def open(self):
        self.close()
        self.agent.schedule_owned = False
        self.app = console.Console(self.path, scheduling=True, schedule_authority=self.service)
        self.app.control = self.control
        self.clock = self.app.scheduler

    def setUp(self):
        fixture.ScheduleConsoleTests.setUp(self)
        self.now = int(time.time())
        self.policy = hashlib.sha256(self.control.pin).hexdigest()
        self.control.status = "match"
        self.control.assignment = mock.Mock(return_value="")
        self.control.acknowledge = mock.Mock(side_effect=self.ack)
        self.agent.apply_assignment = mock.Mock(side_effect=self.apply)
        self.agent.review_assignment = mock.Mock(side_effect=lambda doc, *_: json.loads(
            base64.b64decode(doc))["revision"])
        self.interrupt = ""
        self.saved = {}

    def order(self, revision=1, **values):
        value = dict(format="outpost-source-assignment-1", service=self.service, publicKey=encoded(bytes(32)),
                     tenant="1" * 64, node="2" * 64, domain="3" * 64, source="4" * 64, profile="5" * 64,
                     configurationDigest=self.policy, operationId=fixture.digest(revision), actor="6" * 64,
                     revision=revision, enabled=True, intervalMinutes=30, issuedUnix=self.now - 1,
                     expiresUnix=self.now + 3600, signature=encoded(bytes(64)))
        value.update(values)
        self.control.assignment.return_value = as_document(value)
        return value

    def apply(self, document, expected, service, minimum, **options):
        order, digest = assignment_metadata(document, service, self.policy)
        self.assertEqual(options, {"allow_immediate": True} if order.get("startNow") else {})
        if self.interrupt == "before":
            raise RuntimeError("no response before install")
        if digest not in self.saved:
            self.assertEqual(self.agent.schedule["config"], expected)
            self.assertGreaterEqual(order["intervalMinutes"], minimum)
            interval = order["intervalMinutes"] * 60
            current = dict(expected, revision=expected["revision"] + 1, intervalSeconds=interval,
                           startUnix=self.now + interval, enabled=order["enabled"], assignmentService=service,
                           assignmentDigest=digest, assignmentRevision=order["revision"], assignmentPolicy=self.policy,
                           assignmentAppliedUnix=self.now, assignmentUntilUnix=order["expiresUnix"])
            if order.get("startNow"):
                current.update(startUnix=self.now, assignmentStartNow=True)
            else:
                current.pop("assignmentStartNow", None)
            self.agent.set_schedule(current)
            receipt = {k: order[k] for k in ("tenant", "node", "domain", "source", "profile", "operationId", "revision")}
            receipt.update(format="outpost-source-assignment-receipt-1", localRevision=current["revision"],
                           orderDigest=digest, appliedUnix=self.now, signature=encoded(bytes(64)))
            self.saved[digest] = as_document(receipt)
        if self.interrupt == "after":
            raise RuntimeError("reply lost after commit")
        return self.agent.schedule_status(), self.saved[digest]

    def ack(self, document):
        receipt = json.loads(base64.b64decode(document))
        return {k: receipt[k] for k in ("orderDigest", "revision", "localRevision")}

    def delegate(self, **fields):
        self.act("schedule-delegate", intervalMinutes="30", **fields)

    def poll(self):
        self.clock.check_at = 0
        self.clock.tick()

    def install(self):
        self.delegate()
        self.order()
        self.poll()
        self.assertEqual(self.clock.error, "")
        self.assertTrue(self.clock.view()["acknowledged"])

    def policy_fixture(self):
        self.install()
        self.act("schedule-hold")
        self.base_pin = self.control.pin
        self.control.policy_path = Path("/policy.json")
        self.agent.policy_file = None
        self.control.interlock = mock.Mock()
        self.control.select_reviewed = mock.Mock(side_effect=self.select_policy)
        self.control.candidate = mock.Mock()
        self.agent.review_policy = mock.Mock(side_effect=self.review_policy)
        self.agent.apply_policy = mock.Mock(side_effect=self.apply_policy)
        self.control.assignment.reset_mock()
        self.control.acknowledge.reset_mock()
        self.prepare_policy(2)

    def prepare_policy(self, revision, **kw):
        raw = b" signed receiver policy %d\n" % revision
        digest = hashlib.sha256(raw).hexdigest()
        order = self.order(revision, enabled=False, configurationDigest=digest, **kw)
        self.control.candidate.return_value = (raw, as_document(order))
        return raw

    def select_policy(self, path, digest, restore=False):
        self.assertTrue(restore)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        self.control.pin, self.control.policy_path = path.read_bytes(), path
        self.policy = digest

    def review_policy(self, path, document, expected, service, minimum):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        order, order_digest = assignment_metadata(document, service, digest)
        self.assertEqual(self.control.pin, self.base_pin if self.agent.policy_file is None
                         else self.agent.policy_file.read_bytes())
        self.assertEqual(expected["assignmentPolicy"], hashlib.sha256(self.control.pin).hexdigest())
        self.assertFalse(expected["enabled"])
        self.assertEqual(minimum, 30)
        previous = expected["assignmentRevision"]
        return dict(previousDigest=expected["assignmentPolicy"], configurationDigest=digest, previousRevision=previous,
                    configurationRevision=order["revision"], orderDigest=order_digest, revision=order["revision"],
                    expiresUnix=order["expiresUnix"], approval=hashlib.sha256(document.encode()).hexdigest())

    def apply_policy(self, path, document, expected, service, minimum, approval):
        review = self.review_policy(path, document, expected, service, minimum)
        self.assertEqual(approval, review["approval"])
        old = self.policy
        self.policy = review["configurationDigest"]
        try:
            return self.apply(document, expected, service, minimum)
        finally:
            self.policy = old

    def reopen_policy(self):
        self.control.pin = self.base_pin
        self.control.policy_path = Path("/policy.json")
        self.agent.policy_file = None
        self.open()
        self.clock.dispatch.restore_policy()

    def preview(self):
        self.act("schedule-review-policy")
        return self.app.view()["schedule"]["policyReview"]["approval"]

    def commit(self):
        self.act("schedule-apply-policy", approval=self.preview())

    def test_policy_change_rotates_two_slots_and_never_arms_capture(self):
        self.policy_fixture()
        for revision in range(2, 6):
            raw = self.prepare_policy(revision)
            old_pin = self.control.pin
            self.control.acknowledge.reset_mock()
            self.commit()
            config = self.agent.schedule["config"]
            self.assertFalse(config["enabled"])
            self.assertEqual(config["assignmentRevision"], revision)
            self.assertEqual(self.control.pin, raw)
            self.assertEqual(self.control.policy_path, self.agent.policy_file)
            self.assertEqual(self.agent.policy_file.name, "policy-%d.json" % (revision % 2))
            self.assertEqual(self.agent.policy_file.read_bytes(), raw)
            self.assertEqual(self.agent.policy_file.stat().st_mode & 0o777, 0o600)
            if revision != 2:
                self.assertEqual((self.app.dir / ("policy-%d.json" % ((revision + 1) % 2))).read_bytes(), old_pin)
            self.assertTrue(self.clock.view()["hold"])
            self.assertFalse(self.clock.view()["acknowledged"])
            self.assertNotIn("policyReview", self.clock.view())
            self.reopen_policy()
            self.assertEqual(self.control.pin, raw)
            self.assertEqual(self.agent.policy_file, self.control.policy_path)
            self.control.acknowledge.side_effect = lambda _: None
            self.poll()
            receipt = self.clock.record["dispatch"]["receipt"]
            self.assertIsNotNone(receipt)
            self.control.acknowledge.assert_called_once_with(receipt)
            self.control.acknowledge.side_effect = self.ack
            self.poll()
            self.control.acknowledge.assert_called_with(receipt)
            self.assertTrue(self.clock.view()["acknowledged"])
            self.control.assignment.assert_not_called()
            self.assertEqual(self.agent.passes, [])
        self.control.interlock.assert_called_with()
        self.assertEqual(len(list(self.app.dir.glob("policy-*.json"))), 2)
        self.order(6)
        self.act("schedule-release")
        self.poll()
        self.assertFalse(self.clock.view()["enabled"])
        self.assertEqual(self.clock.record["dispatch"]["floor"], 6)
        self.order(7)
        self.poll()
        self.assertTrue(self.clock.view()["enabled"])
        self.assertTrue(self.clock.view()["acknowledged"])

    def test_policy_change_rejects_replaced_proposal_unknown_fields_and_stale_consent(self):
        self.policy_fixture()
        before = self.app.path.read_bytes()
        for extra in (dict(approval="a" * 64), dict(confirm="no"), dict(path="private"), dict(token="bad")):
            with self.assertRaises(ValueError):
                self.app.act(dict(self.form("schedule-review-policy"), **extra))
        self.control.candidate.assert_not_called()
        approval = self.preview()
        self.assertEqual(self.app.path.read_bytes(), before)
        self.assertEqual(self.control.pin, self.base_pin)
        self.assertFalse(list(self.app.dir.glob("policy-*.json")))
        for fields in ({}, dict(approval=approval, path="foreign"), dict(approval="b" * 64)):
            with self.assertRaises(ValueError):
                self.act("schedule-apply-policy", **fields)
        approval = self.preview()
        self.reopen_policy()
        with self.assertRaises(ValueError):
            self.act("schedule-apply-policy", approval=approval)
        approval = self.preview()
        self.prepare_policy(3)
        with self.assertRaises(ValueError):
            self.act("schedule-apply-policy", approval=approval)
        approval = self.preview()
        self.prepare_policy(3, intervalMinutes=45)
        with self.assertRaises(ValueError):
            self.act("schedule-apply-policy", approval=approval)
        approval = self.preview()
        self.control.assignment.return_value = ""
        self.act("schedule-release")
        with self.assertRaises(ValueError):
            self.act("schedule-apply-policy", approval=approval)
        self.agent.apply_policy.assert_not_called()
        self.assertFalse(list(self.app.dir.glob("policy-*.json")))

    def test_policy_change_needs_a_settled_checkpoint_and_exact_signed_pause(self):
        self.install()
        with self.assertRaises(ValueError):
            self.act("schedule-review-policy")
        self.act("schedule-hold")
        self.agent.head.update(phase="ACTIVE", operation="b" * 64)
        with self.assertRaises(ValueError):
            self.act("schedule-review-policy")
        self.agent.head.update(phase="IDLE", operation="")
        self.control.candidate = mock.Mock()
        self.agent.review_policy = mock.Mock()
        for revision, enabled in ((1, False), (2, True)):
            raw = self.prepare_policy(revision)
            self.control.candidate.return_value = (raw, as_document(self.order(
                revision, enabled=enabled, configurationDigest=hashlib.sha256(raw).hexdigest())))
            with self.assertRaises(ValueError):
                self.act("schedule-review-policy")
        self.agent.review_policy.assert_not_called()
        self.assertTrue(self.clock.view()["hold"])
        self.assertEqual(self.agent.passes, [])

    def test_policy_change_interrupted_slot_preserves_prior_unacknowledged_receipt(self):
        self.policy_fixture()
        self.commit()
        receipt = self.clock.record["dispatch"]["receipt"]
        self.assertIsNotNone(receipt)
        self.prepare_policy(3)
        with mock.patch("source_dispatch._place", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.commit()
        self.reopen_policy()
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        self.control.acknowledge.assert_called_once_with(receipt)
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.assertEqual(self.clock.view()["assignmentRevision"], 2)
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.clock.view()["policyPending"])
        self.assertEqual(self.agent.passes, [])

    def test_policy_change_interruption_before_commit_requires_fresh_review(self):
        self.policy_fixture()
        self.interrupt = "before"
        approval = self.preview()
        with self.assertRaises(RuntimeError):
            self.act("schedule-apply-policy", approval=approval)
        self.assertTrue(self.clock.view()["policyPending"])
        with self.assertRaises(ValueError):
            self.act("schedule-release")
        self.interrupt = ""
        self.reopen_policy()
        self.poll()
        self.assertEqual(self.control.pin, self.base_pin)
        self.assertFalse(self.clock.view()["policyPending"])
        self.assertTrue(self.clock.view()["hold"])
        self.agent.apply_policy.assert_called_once()
        with self.assertRaises(ValueError):
            self.act("schedule-apply-policy", approval=approval)
        self.commit()
        self.assertEqual(self.agent.apply_policy.call_count, 2)
        self.assertEqual(self.clock.view()["assignmentRevision"], 2)

    def test_policy_change_lost_reply_recovers_once_without_fetching_an_order(self):
        self.policy_fixture()
        self.interrupt = "after"
        with self.assertRaises(RuntimeError):
            self.commit()
        first = self.agent.apply_policy.call_args
        actual = self.agent.schedule_status()
        self.assertTrue(self.clock.view()["policyPending"])
        self.interrupt = ""
        self.reopen_policy()
        self.poll()
        self.assertEqual(self.clock.error, "")
        self.assertEqual(self.agent.apply_policy.call_args, first)
        self.assertEqual(self.agent.apply_policy.call_count, 2)
        self.assertEqual(self.agent.schedule_status(), actual)
        self.assertTrue(self.clock.view()["hold"])
        self.assertTrue(self.clock.view()["acknowledged"])
        self.control.assignment.assert_not_called()
        self.assertFalse(self.clock.view()["policyPending"])
        self.reopen_policy()
        self.poll()
        self.assertEqual(self.agent.apply_policy.call_count, 2)
        self.control.acknowledge.assert_called_once()
        self.assertEqual(self.agent.passes, [])

    def test_policy_change_expired_lost_reply_cannot_replay_or_arm(self):
        self.policy_fixture()
        self.commit()
        self.poll()
        self.control.acknowledge.reset_mock()
        raw = self.prepare_policy(3)
        self.interrupt = "after"
        with self.assertRaises(RuntimeError):
            self.commit()
        self.interrupt = ""
        self.reopen_policy()
        with mock.patch("source_dispatch.time.time", return_value=self.now + 3600):
            self.poll()
            self.assertEqual(self.clock.error, "")
            self.assertEqual(self.control.pin, raw)
            self.assertTrue(self.clock.view()["hold"])
            self.assertFalse(self.clock.view()["acknowledged"])
            self.assertFalse(self.clock.view()["enabled"])
            self.assertEqual(self.agent.apply_policy.call_count, 2)
            self.control.acknowledge.assert_not_called()
            self.assertIsNone(self.clock.record["dispatch"]["receipt"])
            self.assertEqual(self.agent.passes, [])
            with self.assertRaises(ValueError):
                self.clock.dispatch.admit()

    def test_policy_change_spare_and_installed_slots_fail_closed_on_drift(self):
        self.policy_fixture()
        spare = self.app.dir / "policy-0.json"
        spare.write_bytes(b"not owned")
        spare.chmod(0o600)
        with self.assertRaises(ValueError):
            self.commit()
        self.assertEqual(spare.read_bytes(), b"not owned")
        spare.unlink()
        spare.symlink_to(self.app.path)
        with self.assertRaises(ValueError):
            self.commit()
        self.agent.apply_policy.assert_not_called()
        spare.unlink()
        self.commit()
        self.prepare_policy(3)
        self.commit()
        self.prepare_policy(4)
        spare.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.commit()
        self.assertEqual(spare.read_bytes(), b"changed")
        self.agent.policy_file.write_bytes(b"other")
        self.poll()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertTrue(self.clock.view()["hold"])
        self.assertEqual(self.agent.passes, [])

    def test_policy_change_unrelated_schedule_cannot_finish_local_transaction(self):
        self.policy_fixture()
        self.interrupt = "after"
        with self.assertRaises(RuntimeError):
            self.commit()
        self.agent.schedule["config"]["assignmentDigest"] = "2" * 64
        self.interrupt = ""
        self.reopen_policy()
        self.poll()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertTrue(self.clock.view()["policyPending"])
        self.assertEqual(self.control.pin, self.base_pin)
        self.control.select_reviewed.assert_not_called()
        self.control.acknowledge.assert_not_called()
        self.assertEqual(self.agent.passes, [])

    def observe_fixture(self):
        patch = mock.patch("source_dispatch.time", wraps=time)
        self.timer = patch.start()
        self.addCleanup(patch.stop)
        self.timer.monotonic.return_value = 100
        self.agent.observe_assignment = mock.Mock(return_value="signed")
        self.control.observe_assignment = mock.Mock(return_value=("CURRENT", self.now))

    def finish_observation(self, expected):
        task = self.clock.dispatch.observation
        self.assertIsNotNone(task)
        task.join(3)
        self.assertFalse(task.is_alive())
        self.clock.dispatch.observe()
        self.assertEqual(self.clock.view()["observationState"], expected)

    def next_observation(self):
        self.timer.monotonic.return_value += 30
        self.clock.dispatch.observe()

    def test_observation_waits_for_receipt_and_does_not_change_admission(self):
        self.observe_fixture()
        self.delegate()
        self.order()
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        pending = self.clock.record["dispatch"]["receipt"]
        self.assertTrue(pending)
        self.agent.observe_assignment.assert_not_called()
        self.assertEqual(self.clock.view()["observationState"], "NONE")
        self.open()
        self.control.acknowledge.side_effect = self.ack
        self.poll()
        self.control.acknowledge.assert_called_with(pending)
        self.finish_observation("CURRENT")
        config = self.clock.record["current"]
        self.agent.observe_assignment.assert_called_once_with(config, self.service, 30, False, False)
        self.control.observe_assignment.assert_called_once_with("signed")
        self.assertEqual(self.clock.view()["observationUnix"], self.now)
        stored = self.app.path.read_bytes()
        for _ in range(3):
            self.clock.tick()
        self.assertEqual(self.agent.observe_assignment.call_count, 1)
        with mock.patch.object(self.timer, "time", return_value=self.now + 120.5):
            self.assertEqual(self.clock.view()["observationState"], "CURRENT")
        with mock.patch.object(self.timer, "time", return_value=self.now + 121):
            self.assertEqual(self.clock.view()["observationState"], "STALE")
        for result, state in ((None, "OFFLINE"), (ObservationUnsupported(), "UNSUPPORTED"),
                              (ValueError("private"), "FAILED"), (("CURRENT", True), "FAILED"),
                              (("STALE", self.now), "STALE")):
            self.control.observe_assignment.side_effect = [result]
            self.next_observation()
            self.finish_observation(state)
            self.assertEqual(self.clock.view()["observationUnix"], self.now)
            self.assertTrue(self.clock.view()["acknowledged"])
            self.assertFalse(self.clock.view()["offline"])
            self.clock.dispatch.admit()
            self.assertEqual(self.app.path.read_bytes(), stored)
        self.control.observe_assignment.side_effect = None
        self.agent.observe_assignment.side_effect = RuntimeError("private")
        self.order(enabled=False)  # Existing revision, different contents.
        self.poll()
        self.next_observation()
        self.finish_observation("FAILED")
        self.agent.observe_assignment.assert_called_with(config, self.service, 30, False, True)
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.assertTrue(self.clock.view()["blocked"])
        self.assertNotIn("private", json.dumps(self.app.view()))

    def test_hold_observation_drops_late_reply_and_never_fetches_an_order(self):
        self.observe_fixture()
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def delayed(_):
            entered.set()
            if not release.wait(5):
                raise TimeoutError
            return "CURRENT", self.now

        self.control.observe_assignment.side_effect = delayed
        self.install()
        self.assertTrue(entered.wait(3))
        task = self.clock.dispatch.observation
        self.control.assignment.reset_mock()
        self.control.acknowledge.reset_mock()
        self.act("schedule-hold")
        self.assertTrue(task.is_alive())
        self.poll()
        self.assertEqual(self.clock.view()["observationState"], "NONE")
        release.set()
        task.join(3)
        self.assertFalse(task.is_alive())
        self.assertEqual(self.clock.view()["observationUnix"], 0)
        self.control.observe_assignment.side_effect = None
        self.control.observe_assignment.return_value = ("STALE", self.now)
        self.clock.dispatch.observe()
        self.control.observe_assignment.assert_called_once_with("signed")
        self.timer.monotonic.return_value += 1
        self.clock.dispatch.observe()
        self.finish_observation("STALE")
        paused = self.clock.record["current"]
        self.agent.observe_assignment.assert_called_with(paused, self.service, 30, True, False)
        self.assertFalse(paused["enabled"])
        self.control.assignment.assert_not_called()
        self.control.acknowledge.assert_not_called()
        self.assertFalse(self.clock.view()["acknowledged"])
        self.act("schedule-release")
        self.assertEqual(self.clock.view()["observationState"], "NONE")
        self.control.observe_assignment.return_value = ("CURRENT", self.now)
        self.next_observation()
        self.finish_observation("CURRENT")
        self.agent.observe_assignment.assert_called_with(paused, self.service, 30, False, False)
        self.assertFalse(self.agent.passes)

    def test_observation_stops_before_put_after_console_close(self):
        self.observe_fixture()
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def delayed(*_):
            entered.set()
            if not release.wait(5):
                raise TimeoutError
            return "signed"

        self.agent.observe_assignment.side_effect = delayed
        self.install()
        self.assertTrue(entered.wait(3))
        task = self.clock.dispatch.observation
        self.open()
        release.set()
        task.join(3)
        self.assertFalse(task.is_alive())
        self.control.observe_assignment.assert_not_called()
        self.assertEqual(self.clock.view()["observationState"], "NONE")
        self.agent.observe_assignment.side_effect = None
        self.control.pin = b"changed policy"
        self.poll()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.assertIsNone(self.clock.dispatch.observation)
        self.control.observe_assignment.assert_not_called()

    def test_explicit_opt_in_and_pin_are_required_even_after_restart(self):
        self.assertEqual(self.clock.view()["authority"], self.service)
        original = self.form("schedule-delegate", intervalMinutes="30")
        for extra in (dict(startNow="yes"), dict(intervalMinutes="14"), dict(service=self.service)):
            with self.assertRaises(ValueError):
                self.app.act(dict(original, **extra))
        self.delegate()
        self.poll()
        self.assertFalse(self.clock.view()["enabled"])
        self.assertFalse(self.agent.passes)
        self.assertNotIn("schedulePlan", self.app.view())
        for action in ("schedule-enable", "schedule-create", "schedule-delegate"):
            with self.assertRaises(ValueError):
                self.act(action, intervalMinutes="30")
        with self.assertRaises(ValueError):
            self.act("schedule-pause")
        self.close()
        for pin in (None, "0" * 64):
            with self.assertRaises((ValueError, TypeError)):
                console.Console(self.path, scheduling=True, schedule_authority=pin)
        self.open()
        self.assertTrue(self.clock.delegated)

    def test_ordinary_local_profile_never_polls_or_accepts_dispatch(self):
        self.act("schedule-create", intervalMinutes="15")
        self.order()
        self.poll()
        self.control.assignment.assert_not_called()
        self.agent.apply_assignment.assert_not_called()
        with self.assertRaises(ValueError):
            self.act("schedule-hold")
        with self.assertRaises(ValueError):
            self.delegate()

    def refused_order(self):
        self.install()
        original = self.control.assignment.return_value
        self.agent.refuse_assignment = mock.Mock(return_value="signed-refusal")

        def refused(_):
            self.assertEqual(self.clock.record["dispatch"]["refused"]["revision"], 2)
            return None

        self.control.refuse = mock.Mock(side_effect=refused)
        self.order(2, intervalMinutes=15)
        document = self.control.assignment.return_value
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.clock.view()["acknowledged"])
        self.control.refuse.assert_called_once_with("signed-refusal")
        return original, document

    def test_refusal_fences_rollback_empty_and_changed_order_across_restart(self):
        original, refused = self.refused_order()
        self.agent.schedule["nextUnix"] = self.now - 1
        self.order(2, intervalMinutes=30)
        replacement = self.control.assignment.return_value
        self.order(2, intervalMinutes=15, enabled=False)
        for document in (original, "", replacement, self.control.assignment.return_value):
            self.open()
            self.control.assignment.return_value = document
            self.poll()
            self.assertTrue(self.clock.view()["blocked"])
            self.assertFalse(self.agent.passes)
            self.assertEqual(self.agent.schedule["config"]["assignmentRevision"], 1)
        self.control.refuse.assert_called_once()
        self.control.assignment.return_value = refused
        self.poll()
        self.assertEqual(self.control.refuse.call_count, 2)
        self.assertTrue(self.clock.view()["blocked"])
        self.order(3, enabled=False)
        self.poll()
        self.assertNotIn("refused", self.clock.record["dispatch"])
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(self.agent.schedule["config"]["assignmentRevision"], 3)
        self.assertFalse(self.agent.passes)

    def test_refusal_fence_survives_hold_until_newer_reviewed_order(self):
        original, _ = self.refused_order()
        self.act("schedule-hold")
        self.open()
        self.order(2, intervalMinutes=30)
        for document in (self.control.assignment.return_value, original, ""):
            self.control.assignment.return_value = document
            with self.assertRaises(ValueError):
                self.act("schedule-release")
            self.assertTrue(self.clock.view()["hold"])
        self.agent.review_assignment.assert_not_called()
        self.order(3)
        self.act("schedule-release")
        self.assertEqual(self.clock.record["dispatch"]["floor"], 3)
        self.assertNotIn("refused", self.clock.record["dispatch"])
        self.open()
        self.poll()
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.assertFalse(self.agent.passes)

    def test_refusal_fence_requires_consistent_local_state(self):
        from source_dispatch import validate
        self.refused_order()
        record = self.clock.record
        state = record["dispatch"]
        validate(record, self.service)
        for change in (dict(refused=None), dict(blocked=False), dict(acknowledged=True),
                       dict(refused=dict(state["refused"], orderDigest="bad")),
                       dict(refused=dict(state["refused"], revision=1)),
                       dict(refused=dict(state["refused"], revision=True))):
            with self.assertRaises(ValueError):
                validate(dict(record, dispatch=dict(state, **change)), self.service)

    def test_refusal_blocks_before_signing_and_survives_lost_reply_and_restart(self):
        self.install()
        current = self.agent.schedule["config"].copy()
        self.order(2, intervalMinutes=15)
        refused = self.control.assignment.return_value

        def sign(document, expected, service, minimum):
            self.assertEqual((document, expected, service, minimum), (refused, current, self.service, 30))
            self.assertTrue(self.clock.record["dispatch"]["blocked"])
            return "signed-refusal"

        self.agent.refuse_assignment = mock.Mock(side_effect=sign)
        self.control.refuse = mock.Mock(return_value=None)
        self.poll()
        self.agent.refuse_assignment.assert_called_once()
        self.control.refuse.assert_called_once_with("signed-refusal")
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.agent.schedule["config"], current)
        self.open()
        self.control.status = "offline"
        self.agent.schedule["nextUnix"] = self.now - 1
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.agent.passes)
        self.control.status = "match"
        self.control.refuse.return_value = {"revision": 2}
        self.poll()
        self.assertEqual(self.control.refuse.call_count, 2)
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.agent.schedule["config"], current)
        self.assertEqual(self.control.acknowledge.call_count, 1)
        self.order(3, intervalMinutes=30, enabled=False)
        self.poll()
        self.assertFalse(self.clock.view()["blocked"])
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(self.agent.schedule["config"]["assignmentRevision"], 3)
        self.assertFalse(self.agent.passes)

    def test_refusal_fails_closed_on_unsupported_signer_and_never_overrides_hold(self):
        self.install()
        self.agent.refuse_assignment = mock.Mock(side_effect=RuntimeError("unsupported command"))
        self.control.refuse = mock.Mock()
        self.order(2, intervalMinutes=15)
        self.poll()
        self.agent.refuse_assignment.assert_called_once()
        self.control.refuse.assert_not_called()
        self.assertTrue(self.clock.view()["blocked"])
        self.order(1, intervalMinutes=15)
        self.poll()
        self.agent.refuse_assignment.assert_called_once()
        self.act("schedule-hold")
        self.order(3, intervalMinutes=15)
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.agent.refuse_assignment.assert_called_once()
        self.control.refuse.assert_not_called()
        self.assertFalse(self.agent.passes)

    def test_conflict_and_local_minimum_block_cached_work_until_corrected(self):
        self.install()
        for values in (dict(intervalMinutes=15), dict(service="1" * 64),
                       dict(configurationDigest="f" * 64), dict(issuedUnix=self.now + 10),
                       dict(expiresUnix=self.now), dict(enabled=0), dict(extra=1)):
            self.order(2, **values)
            self.poll()
            self.assertTrue(self.clock.view()["blocked"])
        self.order(1, enabled=False)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.agent.apply_assignment.call_count, 1)
        self.open()
        self.control.status = "offline"
        self.agent.schedule["nextUnix"] = self.now - 1
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.agent.passes)
        self.control.status = "match"
        self.order(3, enabled=False)
        self.poll()
        self.assertFalse(self.clock.view()["blocked"])
        self.assertEqual(self.clock.view()["phase"], "PAUSED")
        self.order(2)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])

    def test_delivery_lost_after_commit_replays_identical_receipt(self):
        self.delegate()
        self.order()
        self.interrupt = "after"
        self.poll()
        self.assertIsNotNone(self.clock.record["dispatch"]["transaction"])
        self.assertEqual(self.agent.schedule["config"]["revision"], 2)
        self.open()
        self.interrupt = ""
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        self.assertEqual(len(self.agent.sets), 2)
        sent = self.control.acknowledge.call_args.args[0]
        self.assertEqual(sent, self.clock.record["dispatch"]["receipt"])
        self.assertTrue(self.clock.view()["offline"])
        self.assertNotIn(sent, json.dumps(self.app.view()))
        self.open()
        self.control.acknowledge.side_effect = self.ack
        self.poll()
        self.assertEqual(self.control.acknowledge.call_args.args[0], sent)
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertFalse(self.clock.record["dispatch"]["receipt"])
        self.assertEqual(self.agent.apply_assignment.call_count, 2)
        self.assertEqual(len(self.agent.sets), 2)

    def unacknowledged_stop(self, *, enabled=True):
        self.delegate()
        self.order(enabled=enabled)
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        receipt = self.control.acknowledge.call_args.args[0]
        self.control.acknowledge.reset_mock()
        self.control.assignment.reset_mock()
        self.control.status = "offline"
        self.act("schedule-hold")
        self.open()
        self.poll()
        self.control.acknowledge.assert_not_called()
        self.control.assignment.assert_not_called()
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.assertTrue(self.clock.view()["hold"])
        self.control.status = "match"
        return receipt

    def test_interrupted_local_stop_keeps_installation_and_rejects_wrong_revision(self):
        self.delegate()
        self.order()
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        receipt = self.control.acknowledge.call_args.args[0]
        self.control.acknowledge.reset_mock()
        self.control.assignment.reset_mock()
        with mock.patch.object(self.agent, "set_schedule", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.act("schedule-hold")
        self.assertTrue(self.clock.record["dispatch"]["hold"])
        self.assertFalse(self.clock.record["desired"]["enabled"])
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.open()
        self.control.acknowledge.side_effect = lambda raw: dict(self.ack(raw), localRevision=3)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.clock.view()["enabled"])
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.assertEqual(self.agent.schedule["config"]["revision"], 3)
        self.open()
        self.control.acknowledge.side_effect = self.ack
        self.poll()
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.clock.record["dispatch"]["receipt"])
        self.assertFalse(self.clock.view()["blocked"])
        self.assertEqual(self.control.acknowledge.call_args_list, [mock.call(receipt), mock.call(receipt)])
        self.control.assignment.assert_not_called()
        self.assertNotIn(receipt, json.dumps(self.app.view()))
        self.open()
        self.poll()
        self.assertEqual(self.control.acknowledge.call_count, 2)
        self.assertEqual(self.agent.apply_assignment.call_count, 1)
        self.assertFalse(self.agent.passes)

    def test_held_installation_for_a_paused_order_retries_without_an_extra_revision(self):
        receipt = self.unacknowledged_stop(enabled=False)
        self.control.acknowledge.side_effect = self.ack
        self.poll()
        self.control.acknowledge.assert_called_once_with(receipt)
        self.control.assignment.assert_not_called()
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(self.agent.schedule["config"]["revision"], 2)
        self.act("schedule-release")
        self.open()
        self.poll()
        self.assertNotIn("heldRevision", self.clock.record["dispatch"])
        self.assertFalse(self.clock.view()["enabled"])
        self.assertEqual(self.clock.record["dispatch"]["floor"], 1)
        self.assertFalse(self.agent.passes)

    def test_held_installation_rejects_changed_pin_and_ends_at_expiry(self):
        receipt = self.unacknowledged_stop()
        pin = self.control.pin
        self.control.pin = b"different policy"
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.control.pin = pin
        with mock.patch("source_dispatch.time.time", return_value=self.now - 1):
            self.poll()
        self.control.acknowledge.assert_not_called()
        with mock.patch("source_dispatch.time.time", return_value=self.now + 3600):
            self.poll()
        self.assertEqual(self.clock.error, "")
        self.assertIsNone(self.clock.record["dispatch"]["receipt"])
        self.assertNotIn("heldRevision", self.clock.record["dispatch"])
        self.open()
        self.poll()
        self.control.assignment.assert_not_called()
        self.control.acknowledge.assert_not_called()
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.agent.passes)

    def test_held_installation_never_acks_a_different_order_or_clears_the_floor(self):
        receipt = self.unacknowledged_stop()
        self.control.acknowledge.side_effect = lambda raw: dict(self.ack(raw), orderDigest="e" * 64)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)
        self.order(2)
        self.act("schedule-release")
        self.assertNotIn("heldRevision", self.clock.record["dispatch"])
        self.open()
        self.poll()
        self.control.acknowledge.assert_called_once_with(receipt)
        self.assertFalse(self.clock.view()["enabled"])
        self.assertEqual(self.clock.record["dispatch"]["floor"], 2)
        self.assertEqual(self.agent.apply_assignment.call_count, 1)
        self.assertFalse(self.agent.passes)

    def test_start_on_admission_replays_receipt_and_keeps_marker_on_hold(self):
        self.delegate(allowImmediate="yes")
        self.assertIs(self.clock.view()["allowImmediate"], True)
        self.order(format="outpost-source-assignment-2", startNow=True)
        self.interrupt = "after"
        self.poll()
        self.assertIsNotNone(self.clock.record["dispatch"]["transaction"])
        self.assertFalse(self.agent.passes)

        self.open()
        self.interrupt = ""
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        self.join()
        config = self.agent.schedule["config"]
        self.assertIs(config["assignmentStartNow"], True)
        self.assertEqual(config["startUnix"], config["assignmentAppliedUnix"])
        self.assertEqual(config["intervalSeconds"], 1800)
        self.assertEqual(len(self.agent.passes), 1)
        receipt = self.control.acknowledge.call_args.args[0]
        self.assertEqual(self.clock.record["dispatch"]["receipt"], receipt)

        self.open()
        self.control.acknowledge.side_effect = self.ack
        self.poll()
        self.assertEqual(self.control.acknowledge.call_args.args[0], receipt)
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(len(self.agent.sets), 2)
        self.assertEqual(len(self.agent.passes), 1)
        self.act("schedule-hold")
        paused = dict(config, revision=config["revision"] + 1, enabled=False)
        self.assertEqual(validate_schedule_config(self.agent.schedule["config"]), paused)
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.assertEqual(self.agent.schedule["config"], paused)
        self.act("schedule-release")
        self.poll()
        self.assertIs(self.clock.view()["allowImmediate"], False)
        self.assertNotIn("allowImmediate", self.clock.record["dispatch"])
        self.assertEqual(self.agent.schedule["config"], paused)
        self.assertEqual(len(self.agent.passes), 1)

    def test_older_consent_blocks_start_on_admission_and_preserves_minimum_refusal(self):
        self.install()
        current = self.agent.schedule["config"].copy()
        self.assertIs(self.clock.view()["allowImmediate"], False)
        self.assertNotIn("allowImmediate", self.clock.record["dispatch"])
        self.agent.apply_assignment.reset_mock()
        self.agent.schedule["nextUnix"] = self.now - 1
        self.order(2, format="outpost-source-assignment-2", startNow=True)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertIsNone(self.clock.record["dispatch"]["transaction"])
        self.control.status = "offline"
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertEqual(self.agent.schedule["config"], current)
        self.agent.apply_assignment.assert_not_called()
        self.assertFalse(self.agent.passes)

        self.control.status = "match"
        self.agent.refuse_assignment = mock.Mock(return_value="signed interval refusal")
        self.control.refuse = mock.Mock()
        self.order(3, format="outpost-source-assignment-2", startNow=True, intervalMinutes=15)
        self.poll()
        self.agent.refuse_assignment.assert_called_once()
        self.control.refuse.assert_called_once_with("signed interval refusal")
        self.assertEqual(self.clock.record["dispatch"]["refused"]["revision"], 3)
        self.assertTrue(self.clock.view()["blocked"])
        self.agent.apply_assignment.assert_not_called()

    def test_release_opt_in_only_allows_a_higher_start_on_admission_revision(self):
        self.delegate()
        self.act("schedule-hold")
        self.order(format="outpost-source-assignment-2", startNow=True)
        self.poll()
        self.agent.apply_assignment.assert_not_called()
        self.act("schedule-release", allowImmediate="yes")
        self.assertIs(self.clock.view()["allowImmediate"], True)
        self.assertEqual(self.clock.record["dispatch"]["floor"], 1)
        self.open()
        self.poll()
        self.agent.apply_assignment.assert_not_called()
        self.assertFalse(self.agent.passes)

        self.order(2, format="outpost-source-assignment-2", startNow=True)
        self.poll()
        self.join()
        self.agent.apply_assignment.assert_called_once()
        self.assertEqual(self.agent.apply_assignment.call_args.kwargs, {"allow_immediate": True})
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(len(self.agent.passes), 1)

    def test_start_on_admission_transaction_recovers_only_with_local_consent(self):
        self.delegate(allowImmediate="yes")
        self.order(format="outpost-source-assignment-2", startNow=True)
        self.interrupt = "after"
        self.poll()
        state = self.clock.record["dispatch"].copy()
        self.assertIsNotNone(state["transaction"])
        self.assertTrue(self.agent.schedule["config"]["assignmentStartNow"])
        state.pop("allowImmediate")
        self.clock._save(dispatch=state)

        self.open()
        self.interrupt = ""
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertIs(self.clock.view()["allowImmediate"], False)
        self.assertEqual(self.clock.record["dispatch"]["transaction"], state["transaction"])
        self.agent.apply_assignment.assert_called_once()
        self.control.acknowledge.assert_not_called()
        self.assertFalse(self.agent.passes)

    def test_interrupted_before_install_refetches_and_newer_order_supersedes(self):
        self.delegate()
        self.order()
        self.interrupt = "before"
        self.poll()
        self.open()
        self.interrupt = ""
        self.control.status = "offline"
        self.poll()
        self.assertEqual(len(self.agent.sets), 1)
        self.assertTrue(self.clock.view()["blocked"])
        self.control.status = "match"
        self.order(2, enabled=False)
        self.poll()
        self.assertEqual(self.clock.view()["assignmentRevision"], 2)
        self.assertFalse(self.clock.view()["enabled"])
        self.assertTrue(self.clock.view()["acknowledged"])

    def test_hold_survives_unknown_install_and_release_waits_past_seen_revision(self):
        self.delegate()
        self.order()
        self.interrupt = "after"
        self.poll()
        self.control.status = "offline"
        self.act("schedule-hold")
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.control.acknowledge.assert_not_called()
        with self.assertRaises(ValueError):
            self.act("schedule-release")
        self.control.status = "match"
        self.interrupt = ""
        self.order(2)
        self.poll()
        self.act("schedule-release")
        self.open()
        self.poll()
        self.assertEqual(self.clock.view()["revision"], 3)
        self.assertEqual(self.clock.view()["phase"], "PAUSED")
        self.assertFalse(self.clock.view()["acknowledged"])
        self.order(3)
        self.poll()
        self.assertEqual(self.clock.view()["revision"], 4)
        self.assertTrue(self.clock.view()["enabled"])
        self.assertFalse(self.agent.passes)

    def test_offline_execution_stops_at_exact_expiration(self):
        self.install()
        self.control.status = "offline"
        self.agent.schedule["nextUnix"] = self.now
        self.poll()
        self.join()
        self.poll()
        self.assertEqual(len(self.agent.passes), 1)
        self.assertTrue(self.clock.view()["offline"])
        self.agent.schedule["nextUnix"] = self.now
        with mock.patch("time.time", return_value=self.now + 3600):
            self.poll()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertEqual(len(self.agent.passes), 1)

    def test_missing_order_and_receipt_conflict_cannot_be_cleared_by_outage(self):
        self.install()
        self.control.assignment.return_value = ""
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.order(2)
        self.control.acknowledge.side_effect = lambda raw: dict(self.ack(raw), localRevision=91)
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.clock.view()["acknowledged"])
        self.open()
        self.control.assignment.return_value = None
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.agent.passes)
        self.order(2)
        self.control.acknowledge.side_effect = lambda _: None
        self.poll()
        self.assertTrue(self.clock.view()["blocked"])
        self.assertFalse(self.agent.passes)
        self.control.acknowledge.side_effect = self.ack
        self.order(3)
        self.poll()
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertFalse(self.clock.view()["blocked"])

    def test_remote_pause_during_active_pass_uses_only_short_control_path(self):
        self.install()
        self.agent.wait.clear()
        self.agent.schedule["nextUnix"] = self.now
        self.poll()
        self.assertTrue(self.agent.started.wait(3))
        self.order(2, enabled=False)
        with mock.patch.object(self.agent, "schedule_head", side_effect=AssertionError("capture lease was held")):
            self.poll()
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.assertEqual(self.clock.view()["revision"], 3)
        self.agent.wait.set()
        self.join()
        self.poll()
        self.assertTrue(self.clock.view()["pending"])
        self.assertEqual(len(self.agent.passes), 1)

    def test_emergency_stop_survives_local_policy_drift_but_release_is_refused(self):
        self.install()
        self.control.pin = b"a new policy"
        self.open()
        self.poll()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.act("schedule-hold")
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        with self.assertRaises(ValueError):
            self.act("schedule-release")
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.agent.passes)

    def accepted_with_lost_schedule(self):
        self.install()
        ticket = "e" * 64
        self.clock._save(inFlight=ticket)
        self.agent.schedule.update(passID=ticket, operation="a" * 64, attempts=3)
        self.agent.head.update(phase="COMPLETE", sequence=1, generation=fixture.digest(1), operation="",
                               completedUnix=int(time.time()) - 17)
        self.act("schedule-hold")
        self.control.pin = b"changed policy"
        self.control.assignment.reset_mock()
        self.control.refresh.reset_mock()
        self.control.refresh.return_value = False
        return ticket

    def test_hold_reconciles_only_accepted_checkpoint_before_policy_review(self):
        ticket = self.accepted_with_lost_schedule()
        self.agent.no_reply = True
        paused = self.agent.schedule["config"]
        self.open()
        self.poll()
        self.assertIsNotNone(self.clock.job)
        self.clock.job.join(6)
        self.assertFalse(self.clock.job.is_alive())
        self.assertEqual(self.agent.passes, [(self.agent.head, True)])
        self.assertEqual(self.clock.record["inFlight"], ticket)
        self.agent.schedule.pop("operation")
        self.open()
        self.poll()
        self.assertIsNone(self.clock.job)
        self.assertIsNone(self.clock.record["inFlight"])
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertEqual(self.app.state["generation"], fixture.digest(1))
        self.assertEqual(len(self.app.state["history"]), 1)
        self.assertTrue(self.clock.view()["hold"])
        self.assertFalse(self.clock.view()["enabled"])
        self.assertEqual(self.clock.record["current"], paused)
        self.assertEqual(self.clock.view()["attempts"], 3)
        self.assertEqual(self.clock.error, "")
        self.poll()
        self.assertEqual(len(self.agent.passes), 1)
        self.control.assignment.assert_not_called()
        self.control.refresh.assert_not_called()

    def test_hold_cannot_reconcile_foreign_ticket_missing_binding_or_active_job(self):
        ticket = self.accepted_with_lost_schedule()
        self.agent.schedule["passID"] = "2" * 64
        self.poll()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.agent.schedule["passID"] = ticket
        self.agent.schedule.pop("operation")
        self.poll()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.agent.head.update(sequence=0, generation="", phase="ACTIVE", operation="a" * 64)
        self.agent.schedule.update(operation="a" * 64)
        self.poll()
        self.assertTrue(self.clock.view()["pending"])
        self.assertTrue(self.clock.view()["hold"])
        self.assertIsNone(self.clock.job)
        self.assertEqual(self.clock.record["inFlight"], ticket)
        self.assertEqual(self.app.state["sequence"], 0)
        self.assertEqual(self.agent.passes, [])
        self.control.refresh.assert_not_called()
        self.control.assignment.assert_not_called()
    def test_lost_reply_cannot_adopt_an_increased_local_window(self):
        self.policy_fixture()
        self.interrupt = "after"
        with self.assertRaises(RuntimeError):
            self.commit()
        self.interrupt = ""
        self.agent.schedule["config"]["attemptSeconds"] = 1200
        self.reopen_policy()
        with mock.patch("source_dispatch.time.time", return_value=self.now + 3600):
            self.poll()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.assertTrue(self.clock.view()["policyPending"])
        self.assertEqual(self.clock.record["current"]["attemptSeconds"], 600)
        self.control.select_reviewed.assert_not_called()
        self.assertEqual(self.agent.passes, [])

    def test_delegated_window_is_locally_selected_before_any_order(self):
        with self.assertRaises(ValueError):
            self.act("schedule-delegate", intervalMinutes="30", attemptMinutes="120")
        self.agent.validate = mock.Mock(return_value=100 << 30)
        self.open()
        self.act("schedule-delegate", intervalMinutes="30", attemptMinutes="120")
        self.order(1)
        self.poll()
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(self.clock.view()["attemptMinutes"], 120)
        self.act("schedule-hold")
        self.open()
        self.poll()
        self.assertEqual(self.clock.view()["attemptMinutes"], 120)
        self.assertEqual(self.agent.passes, [])
        with self.assertRaises(ValueError):
            self.act("schedule-release", attemptMinutes="1440")

    def test_release_cannot_record_an_unverified_revision(self):
        self.install()
        self.act("schedule-hold")
        self.order((1 << 53) - 1, signature=encoded(bytes([17]) * 64))
        self.agent.review_assignment.side_effect = RuntimeError("signature rejected")
        with self.assertRaises(RuntimeError):
            self.act("schedule-release")
        self.open()
        self.assertTrue(self.clock.view()["hold"])
        self.assertEqual(self.clock.record["dispatch"]["floor"], 0)
        self.order(2)
        self.agent.review_assignment.side_effect = None
        self.agent.review_assignment.return_value = 2
        self.act("schedule-release")
        self.assertEqual(self.clock.record["dispatch"]["floor"], 2)

    def test_start_on_admission_config_marker_is_true_and_managed_only(self):
        self.install()
        delayed = self.agent.schedule["config"]
        early = dict(delayed, assignmentStartNow=True, startUnix=delayed["assignmentAppliedUnix"])
        self.assertEqual(validate_schedule_config(dict(early, enabled=False)), dict(early, enabled=False))
        local = {k: v for k, v in early.items() if not k.startswith("assignment")}
        missing = dict(early)
        del missing["assignmentStartNow"]
        for malformed in (missing, dict(local, assignmentStartNow=True), dict(early, assignmentStartNow=False),
                          dict(early, assignmentStartNow=1), dict(delayed, assignmentStartNow=True)):
            with self.subTest(config=malformed), self.assertRaises(ValueError):
                validate_schedule_config(malformed)

    def test_assignment_metadata_is_an_atomic_group(self):
        self.install()
        config = self.agent.schedule["config"]
        for name in config:
            if name.startswith("assignment"):
                with self.assertRaises(ValueError):
                    validate_schedule_config({k: v for k, v in config.items() if k != name})
        for change in (dict(assignmentRevision=True), dict(assignmentPolicy="A" * 64),
                       dict(assignmentDigest="wrong"), dict(assignmentUntilUnix=self.now),
                       dict(startUnix=config["startUnix"] + 1)):
            with self.assertRaises(ValueError):
                validate_schedule_config(dict(config, **change))


if __name__ == "__main__":
    unittest.main()
