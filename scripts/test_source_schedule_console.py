#!/usr/bin/env python3
"""Exercise the schedule editor, durable console boundary and concurrent pause."""
import copy
import datetime
import hashlib
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console


def digest(seq):
    return hashlib.sha256(str(seq).encode()).hexdigest() if seq else ""


class Agent:
    exclusions = ()
    schedule_owned = False

    def __init__(self):
        self.head = dict(phase="IDLE", sequence=0, generation="", operation="", completedUnix=0)
        self.schedule = None
        self.sets = []
        self.passes = []
        self.uncertain = self.no_reply = self.no_progress = self.lose_schedule = False
        self.wait = threading.Event()
        self.wait.set()
        self.started = threading.Event()

    def validate(self):
        if self.schedule and not self.schedule_owned:
            raise RuntimeError("foreign schedule")
        return 16 << 20

    def initialize(self):
        self.validate()

    def status(self):
        return dict(self.head, resumable=False)

    def schedule_head(self, seq, gen, *, allow_advance=False):
        if not allow_advance and self.head["sequence"] != seq:
            raise RuntimeError("progress without an admitted pass")
        if not self.schedule_owned or self.head["sequence"] not in (seq, seq + 1):
            raise RuntimeError("invalid cursor")
        if self.head["sequence"] == seq and self.head["generation"] != gen:
            raise RuntimeError("wrong generation")
        return self.head.copy()

    def schedule_status(self):
        if not self.schedule_owned:
            raise RuntimeError("ownership")
        return copy.deepcopy(self.schedule)

    def set_schedule(self, config):
        self.sets.append(config.copy())
        if self.schedule is None:
            self.schedule = dict(lastSequence=self.head["sequence"], lastGeneration=self.head["generation"],
                                 attempts=0)
        self.schedule.update(config=config.copy(), phase="READY" if config["enabled"] else "PAUSED",
                             nextUnix=config["startUnix"])
        if self.uncertain:
            self.uncertain = False
            raise RuntimeError("reply lost")
        return self.schedule_status()

    def schedule_pass(self, config, head, *, pass_id, reconcile_only=False, progress=None, deadline_unix=0):
        self.deadline = deadline_unix
        self.observer = progress
        self.passes.append((head.copy(), reconcile_only))
        if self.no_progress:
            raise RuntimeError("child unavailable")
        if reconcile_only or head["operation"]:
            if self.schedule.get("passID") != pass_id:
                raise RuntimeError("wrong pass")
        if not reconcile_only:
            self.schedule.update(attempts=self.schedule["attempts"] + 1, passID=pass_id)
        self.started.set()
        if not self.wait.wait(5):
            raise RuntimeError("test timed out")
        if self.schedule["config"] != config:
            self.head.update(phase="ACTIVE", operation="d" * 64)
            return
        if not reconcile_only:
            seq = head["sequence"] + 1
            self.head.update(phase="COMPLETE", sequence=seq, generation=digest(seq), operation="",
                             completedUnix=int(time.time()) - 17)
            if self.lose_schedule:
                self.lose_schedule = False
                raise RuntimeError("interruption before acknowledgement")
        self.schedule.update(lastSequence=self.head["sequence"], lastGeneration=self.head["generation"],
                             lastCompletedUnix=self.head["completedUnix"],
                             nextUnix=int(time.time()) + config["intervalSeconds"])
        if self.no_reply:
            raise RuntimeError("interruption after acknowledgement")


class ScheduleConsoleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        state = root / "console"
        state.mkdir(mode=0o700)
        profile = root / "private.json"
        profile.write_bytes(b"{}")
        profile.chmod(0o600)
        self.path = root / "config.json"
        console.persist(self.path, dict(format="outpost-source-console-1", directory=str(state), port=18765,
                                        revision="a" * 40, op=str(Path(sys.executable).resolve()),
                                        profiles=[dict(id="documents", label="Documents", target="Trusted",
                                                       bootstrap=str(profile))]))
        self.agent = Agent()
        self.control = SimpleNamespace(pin=b"signed policy", refresh=mock.Mock(return_value=True),
                                       end=int(time.time()) + 3600)
        patch = mock.patch.object(console, "Agent", return_value=self.agent)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.close)
        self.open()
        self.act("configure", profile="documents")

    def close(self):
        if hasattr(self, "app"):
            self.agent.wait.set()
            job = self.app.scheduler.job
            if job:
                job.join(6)
                self.assertFalse(job.is_alive())
            self.app.lock.close()

    def open(self):
        self.close()
        self.agent.schedule_owned = False
        self.app = console.Console(self.path, scheduling=True)
        self.app.control = self.control
        self.clock = self.app.scheduler

    def form(self, action, **kw):
        return dict(action=action, confirm="yes", token=self.app.token(), lang="en", **kw)

    def act(self, action, **kw):
        self.app.act(self.form(action, **kw))

    def enable(self):
        self.act("schedule-create", intervalMinutes="15")
        self.act("schedule-enable", intervalMinutes="15")
        self.control.refresh.reset_mock()

    def due(self):
        self.agent.schedule["nextUnix"] = int(time.time()) - 1
        self.clock.check_at = 0
        self.clock.tick()

    def join(self):
        self.assertIsNotNone(self.clock.job)
        self.clock.job.join(6)
        self.assertFalse(self.clock.job.is_alive())

    def test_only_delegation_and_hold_release_forward_explicit_immediate_permission(self):
        with mock.patch.object(self.clock, "act") as dispatch:
            for action, extra in (("schedule-delegate", dict(intervalMinutes="15")), ("schedule-release", {})):
                for value in ("YES", "no", "true", "", " yes ", True, 1, None):
                    with self.subTest(action=action, value=value):
                        with self.assertRaises((ValueError, KeyError)):
                            self.act(action, allowImmediate=value, **extra)
                for opt_in in ({}, dict(allowImmediate="yes")):
                    form = self.form(action, **extra, **opt_in)
                    self.app.act(form)
                    dispatch.assert_called_once_with(form, attempt_seconds=600)
                    dispatch.reset_mock()
            for action, extra in (
                    ("capture", {}), ("schedule-create", dict(intervalMinutes="15")),
                    ("schedule-enable", dict(intervalMinutes="15")), ("schedule-pause", {}),
                    ("schedule-adopt", {}), ("schedule-hold", {}), ("schedule-review-policy", {}),
                    ("schedule-apply-policy", dict(approval="a" * 64))):
                with self.subTest(action=action):
                    with self.assertRaises((ValueError, KeyError)):
                        self.act(action, allowImmediate="yes", **extra)
            dispatch.assert_not_called()

    def test_schedule_review_is_explicit_paused_and_replay_safe(self):
        before = self.form("schedule-create", intervalMinutes="1440")
        for extra in (dict(confirm="no"), dict(lang="other"), dict(token="wrong"),
                      dict(intervalMinutes="01440"), dict(intervalMinutes="14"), dict(intervalMinutes="525601"),
                      dict(bootstrap="/another"), dict(revision="9"), dict(profile="other")):
            with self.assertRaises((ValueError, KeyError)):
                self.app.act(dict(before, **extra))
        self.assertEqual(self.agent.sets, [])
        self.app.act(before)
        self.clock.tick()
        self.assertFalse(self.agent.sets[0]["enabled"])
        self.assertEqual(self.app.view()["schedule"]["phase"], "PAUSED")
        self.assertNotIn("schedulePlan", self.app.view())
        with self.assertRaises(ValueError):
            self.app.act(before)
        with self.assertRaises(ValueError):
            self.act("capture")
        now = int(time.time())
        self.act("schedule-enable", intervalMinutes="30")
        self.clock.tick()
        self.assertGreaterEqual(self.agent.sets[-1]["startUnix"], now + 1800)
        self.assertFalse(self.agent.passes)
        self.act("schedule-pause")
        self.assertEqual([x["revision"] for x in self.agent.sets], [1, 2, 3])
        self.assertFalse(self.agent.sets[-1]["enabled"])
        self.assertFalse(self.agent.passes)

    def test_default_pass_rechecks_cutoff_before_reserving_inflight(self):
        self.enable()
        self.assertEqual(self.agent.schedule["config"]["attemptSeconds"], 600)
        # A long refresh can consume the remaining offline window.
        for cutoff in (int(time.time()), True, 0, 1 << 41):
            self.control.end = cutoff
            self.due()
            self.assertEqual(self.clock.error, "CHECK_SOURCE")
            self.assertFalse(self.agent.passes)
            self.assertFalse(self.clock.record["inFlight"])
        self.control.end = int(time.time()) + 45
        self.due()
        self.join()
        self.clock.tick()
        self.assertEqual(self.agent.deadline, self.control.end)
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertEqual(len(self.agent.passes), 1)
        self.assertFalse(self.clock.record["inFlight"])

    def test_extended_window_keeps_receiver_deadline_on_scheduled_capture(self):
        self.agent.validate = mock.Mock(return_value=100 << 30)
        self.open()
        self.act("schedule-create", intervalMinutes="30", attemptMinutes="90")
        self.act("schedule-enable", intervalMinutes="30")
        start = self.agent.schedule_pass
        received = []

        def capture(config, head, *, pass_id, reconcile_only, deadline_unix, progress):
            self.assertTrue(callable(progress))
            received.append((config["attemptSeconds"], deadline_unix))
            start(config, head, pass_id=pass_id, reconcile_only=reconcile_only)

        self.agent.schedule_pass = capture
        self.control.end = int(time.time()) - 1
        self.due()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.assertEqual(self.agent.passes, [])
        self.control.end = int(time.time()) + 900
        self.due()
        self.join()
        self.clock.tick()
        self.assertEqual(received, [(5400, self.control.end)])
        self.assertEqual(self.app.state["sequence"], 1)

    def test_local_window_persists_across_enable_pause_and_restart(self):
        with self.assertRaises(ValueError):
            self.act("schedule-create", intervalMinutes="30", attemptMinutes="120")
        self.agent.validate = mock.Mock(return_value=(64 << 20) + 1)
        self.open()
        self.act("schedule-create", intervalMinutes="30", attemptMinutes="120")
        self.assertEqual(self.clock.view()["attemptMinutes"], 120)
        self.open()
        self.clock.tick()
        self.assertEqual(self.clock.view()["attemptMinutes"], 120)
        with self.assertRaises(ValueError):
            self.act("schedule-enable", intervalMinutes="30", attemptMinutes="1440")
        self.act("schedule-enable", intervalMinutes="30")
        self.act("schedule-pause")
        self.assertEqual([x["attemptSeconds"] for x in self.agent.sets], [7200, 7200, 7200])
        self.assertEqual(self.agent.passes, [])

    def test_first_capture_now_is_optional_and_only_valid_on_explicit_enable(self):
        with self.assertRaises(ValueError):
            self.act("schedule-create", intervalMinutes="15", startNow="yes")
        self.act("schedule-create", intervalMinutes="15")
        form = self.form("schedule-enable", intervalMinutes="15", startNow="yes")
        for value in ("", "no", "true", 1):
            with self.assertRaises(ValueError):
                self.app.act(dict(form, startNow=value))
        self.app.act(form)
        self.assertLessEqual(self.agent.sets[-1]["startUnix"], int(time.time()))
        with self.assertRaises(ValueError):
            self.app.act(form)
        self.clock.tick()
        self.join()
        self.clock.tick()
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertEqual(len(self.agent.passes), 1)
        with self.assertRaises(ValueError):
            self.act("schedule-pause", startNow="yes")

    def test_delayed_enable_after_crash_does_not_claim_foreign_progress(self):
        self.act("schedule-create", intervalMinutes="15")
        with mock.patch.object(self.agent, "set_schedule", side_effect=RuntimeError("not installed")):
            with self.assertRaises(RuntimeError):
                self.act("schedule-enable", intervalMinutes="15")
        self.agent.head.update(phase="PREPARING", operation="a" * 64)
        self.open()
        self.clock.tick()
        self.assertEqual(self.clock.error, "CHECK_SOURCE")
        self.assertEqual(len(self.agent.sets), 1)
        self.assertFalse(self.agent.passes)

    def test_unknown_configuration_reply_uses_signed_readback_on_restart(self):
        self.agent.uncertain = True
        with self.assertRaises(RuntimeError):
            self.act("schedule-create", intervalMinutes="60")
        self.open()
        self.clock.tick()
        self.assertEqual(len(self.agent.sets), 1)
        self.assertEqual(self.clock.view()["phase"], "PAUSED")
        self.assertIsNone(self.clock.record["desired"])
        self.assertFalse(self.agent.passes)
        self.close()
        with self.assertRaises(ValueError):
            console.Console(self.path)

    def test_due_pass_requires_matching_policy_and_local_ownership(self):
        self.enable()
        self.control.refresh.return_value = False
        self.due()
        self.control.refresh.assert_called_once()
        self.assertFalse(self.agent.passes)
        self.assertEqual(self.clock.view()["errorCode"], "AUTHORITY_UNAVAILABLE")
        self.act("schedule-pause")
        self.assertFalse(self.agent.schedule["config"]["enabled"])
        self.control.refresh.return_value = True
        self.act("schedule-enable", intervalMinutes="15")
        self.control.pin = b"changed policy"
        self.open()
        self.due()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertFalse(self.agent.passes)
        self.control.pin = b"signed policy"
        self.agent.schedule["config"]["revision"] += 1
        self.due()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertFalse(self.agent.passes)

    def test_durable_head_before_schedule_reconciles_without_a_new_capture(self):
        self.enable()
        self.agent.lose_schedule = True
        self.due()
        self.join()
        self.open()
        self.clock.tick()
        self.join()
        self.clock.tick()
        self.assertEqual([p[1] for p in self.agent.passes], [False, True])
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertEqual(len(self.app.state["history"]), 1)
        self.assertEqual(self.agent.head["sequence"], 1)
        self.assertFalse(self.clock.record["inFlight"])

    def test_paused_after_commit_offers_only_reconciliation_before_new_work(self):
        self.enable()
        self.agent.lose_schedule = True
        self.due()
        self.join()
        self.act("schedule-pause")
        self.clock.tick()
        self.assertTrue(self.clock.view()["reconciling"])
        self.assertEqual(self.clock.view()["phase"], "PAUSED")
        with self.assertRaises(ValueError):
            self.act("schedule-enable", intervalMinutes="15", startNow="yes")
        self.act("schedule-enable", intervalMinutes="15")
        self.clock.tick()
        self.join()
        self.clock.tick()
        self.assertEqual([p[1] for p in self.agent.passes], [False, True])
        self.assertFalse(self.clock.view()["reconciling"])
        self.assertEqual(self.app.state["sequence"], 1)

    def test_committed_schedule_survives_lost_reply_and_preserves_receipt_time(self):
        self.enable()
        self.agent.no_reply = True
        self.due()
        self.join()
        self.open()
        self.clock.tick()
        self.assertEqual(len(self.agent.passes), 1)
        expected = datetime.datetime.fromtimestamp(self.agent.head["completedUnix"], datetime.timezone.utc)
        self.assertEqual(self.app.state["history"][0]["when"], expected.isoformat(timespec="seconds"))
        self.due()
        self.join()
        self.clock.tick()
        self.assertEqual([r["generation"] for r in self.app.state["history"]], [digest(1), digest(2)])
        self.assertEqual(self.agent.passes[-1][0]["generation"], digest(1))
        self.assertTrue(all(not p[1] for p in self.agent.passes))

    def test_pause_joins_before_resuming_the_same_operation(self):
        self.enable()
        self.agent.wait.clear()
        self.due()
        self.assertTrue(self.agent.started.wait(3))
        self.act("schedule-pause")
        self.assertEqual(self.clock.view()["phase"], "RUNNING")
        self.assertFalse(self.clock.view()["enabled"])
        with self.assertRaises(ValueError):
            self.act("schedule-enable", intervalMinutes="15")
        self.agent.wait.set()
        self.join()
        self.clock.tick()
        self.assertEqual(self.clock.view()["phase"], "PAUSED")
        self.assertTrue(self.clock.view()["pending"])
        with self.assertRaises(ValueError):
            self.act("schedule-enable", intervalMinutes="15", startNow="yes")
        self.act("schedule-enable", intervalMinutes="15")
        self.clock.tick()
        self.join()
        self.clock.tick()
        self.assertEqual(self.agent.passes[-1][0]["operation"], "d" * 64)
        self.assertEqual(self.app.state["sequence"], 1)

    def test_absent_or_foreign_scheduler_and_unobserved_successors_block(self):
        self.enable()
        initial = copy.deepcopy(self.agent.schedule)
        for missing in (None, dict(initial, config=dict(initial["config"], enabled=False))):
            self.agent.schedule = missing
            self.clock.check_at = 0
            self.clock.tick()
            self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.agent.schedule = initial
        self.agent.head.update(phase="COMPLETE", sequence=1, generation=digest(1), completedUnix=int(time.time()))
        self.due()
        self.assertEqual(self.clock.view()["phase"], "BLOCKED")
        self.assertEqual(self.app.state["sequence"], 0)
        self.assertFalse(self.agent.passes)

    def test_crash_before_admission_never_adopts_another_pass_or_completed_head(self):
        self.enable()
        self.clock._save(inFlight="3" * 64)
        self.agent.schedule.update(passID="4" * 64, attempts=1)
        for head in (dict(phase="PREPARING", operation="5" * 64),
                     dict(phase="COMPLETE", sequence=1, generation=digest(1), operation="",
                          completedUnix=int(time.time()))):
            self.agent.head.update(head)
            self.open()
            self.due()
            self.assertEqual(self.clock.view()["phase"], "BLOCKED")
            self.assertEqual(self.app.state["sequence"], 0)
            self.assertFalse(self.agent.passes)
            self.assertEqual(self.clock.record["inFlight"], "3" * 64)

    def test_progress_has_no_effect_on_pause_or_durable_history(self):
        self.enable()
        self.agent.wait.clear()
        self.due()
        self.assertTrue(self.agent.started.wait(3))
        progress = self.agent.observer
        self.assertEqual(self.clock.view()["progress"]["phase"], "STARTING")
        before = self.app.path.read_bytes()
        token = self.app.token()
        now = int(time.time())
        sample = dict(phase="CAPTURING", completedFiles=0, totalFiles=2, observedUnix=now,
                      currentFileBytes=80, currentFileSize=200)
        progress(sample)
        for changes in (dict(currentFileBytes=70), dict(currentFileSize=150),
                        dict(observedUnix=now - 1), dict(totalFiles=3), dict(phase="PLANNED")):
            progress(dict(sample, **changes))
        observed = self.app.view()["schedule"]["progress"]
        self.assertGreaterEqual(observed.pop("elapsedSeconds"), 0)
        self.assertEqual(observed, sample)
        self.assertEqual(self.app.path.read_bytes(), before)
        self.assertEqual(self.app.token(), token)
        self.assertEqual(self.app.state["sequence"], 0)
        self.act("schedule-pause")
        self.agent.wait.set()
        self.join()
        self.assertEqual(self.clock.view()["progress"]["phase"], "VERIFYING")
        self.clock.tick()
        self.assertNotIn("progress", self.clock.view())
        self.assertEqual(self.app.state["sequence"], 0)
        # Reusing a pending pass ID does not reuse the previous child's channel.
        self.agent.wait.clear()
        self.agent.started.clear()
        self.act("schedule-enable", intervalMinutes="15")
        self.clock.tick()
        self.assertTrue(self.agent.started.wait(3))
        self.assertNotEqual(progress, self.agent.observer)
        progress(dict(phase="COMPLETE", completedFiles=2, totalFiles=2, observedUnix=now))
        self.assertEqual(self.clock.view()["progress"]["phase"], "STARTING")
        self.agent.wait.set()
        self.join()
        self.clock.tick()
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertNotIn("progress", self.clock.view())

    def test_progress_never_survives_restart_or_binds_to_readback(self):
        self.enable()
        self.agent.wait.clear()
        self.agent.lose_schedule = True
        self.due()
        self.assertTrue(self.agent.started.wait(3))
        old = self.agent.observer
        sample = dict(phase="COMPLETE", completedFiles=1, totalFiles=1, observedUnix=int(time.time()))
        old(sample)
        self.assertEqual(self.clock.view()["phase"], "RUNNING")
        self.assertEqual(self.app.state["history"], [])
        self.agent.wait.set()
        self.join()
        self.open()
        self.assertNotIn("progress", self.app.view()["schedule"])
        self.agent.wait.clear()
        self.agent.started.clear()
        self.clock.tick()
        self.assertTrue(self.agent.started.wait(3))
        self.assertIsNone(self.agent.observer)
        old(sample)
        status = self.clock.view()["progress"]
        self.assertEqual(status["phase"], "VERIFYING")
        self.assertNotIn("completedFiles", status)
        self.agent.wait.set()
        self.join()
        self.clock.tick()
        self.assertEqual([p[1] for p in self.agent.passes], [False, True])
        self.assertNotIn("progress", self.clock.view())
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertEqual(len(self.app.state["history"]), 1)

    def test_child_failure_without_durable_attempt_cannot_busy_loop(self):
        self.enable()
        self.agent.no_progress = True
        self.due()
        self.join()
        self.clock.tick()
        self.assertEqual(self.clock.view()["errorCode"], "IO_UNAVAILABLE")
        self.assertGreater(self.clock.check_at, time.monotonic() + 55)
        self.clock.tick()
        self.assertEqual(len(self.agent.passes), 1)


if __name__ == "__main__":
    unittest.main()
