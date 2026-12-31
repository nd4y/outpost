#!/usr/bin/env python3
"""Exercise durable dispatch independently of CLI signatures and the HTTP transport."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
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

    def apply(self, document, expected, service, minimum):
        order, digest = assignment_metadata(document, service, self.policy)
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

    def delegate(self):
        self.act("schedule-delegate", intervalMinutes="30")

    def poll(self):
        self.clock.check_at = 0
        self.clock.tick()

    def install(self):
        self.delegate()
        self.order()
        self.poll()
        self.assertEqual(self.clock.error, "")
        self.assertTrue(self.clock.view()["acknowledged"])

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
