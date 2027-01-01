#!/usr/bin/env python3
"""A local prepared schedule needs the direct, policy-bound source console."""
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control
import test_source_prepared_agent as prepared


class PreparedScheduleConsoleTests(unittest.TestCase):
    cli = prepared.SourcePreparedAgentTests.cli
    completed = prepared.SourcePreparedAgentTests.completed
    pending = prepared.SourcePreparedAgentTests.pending
    installed = prepared.SourcePreparedAgentTests._installed_export

    def setUp(self):
        prepared.SourcePreparedAgentTests.setUp(self)
        self.directory = self.checkpoints.parent
        self.entry = dict(id="selected", label="Database", target="Trusted", bootstrap=str(self.agent.profile))
        self.conf = dict(format="outpost-source-console-1", directory=str(self.directory), port=18765,
                         op=str(self.agent.op), revision=self.agent.revision, profiles=[self.entry])
        self.path = prepared.fixture.write(self.directory.parent / "console.json", self.conf)
        self.options = dict(config=self.path, directory=None, op=None, revision=None, port=None, upgrade_from=None,
                            schedule_console=True, control_endpoint="https://control.invalid")
        self.control = SimpleNamespace(refresh=mock.Mock(return_value=True), bind=mock.Mock(),
                                       pin=b"receiver policy", end=int(time.time()) + 600)
        pin = mock.patch.object(source_control, "PinnedControl", return_value=self.control)
        self.controller = pin.start()
        self.addCleanup(pin.stop)

    def open(self, **kw):
        app = console.application(SimpleNamespace(**dict(self.options, **kw)))
        self.addCleanup(app.lock.close)
        return app

    def create(self, app):
        app.act(dict(confirm="yes", token=app.token(), action="schedule-create", lang="en", intervalMinutes="15"))

    def test_explicit_control_binds_one_local_prepared_schedule(self):
        app = self.open()
        self.control.bind.assert_called_once_with(self.bootstrap)
        self.assertIsNone(app.scheduler.dispatch)
        self.assertIsNone(app.schedule_authority)
        self.assertFalse(app.scheduler.owned)
        self.assertEqual(app.profiles[0]["exportMethod"], self.trust["method"])
        app.save(selected="selected", phase="READY")
        self.create(app)
        self.assertTrue(app.scheduler.owned)
        self.assertFalse(app.scheduler.delegated)
        self.assertFalse(app.scheduler.record["current"]["enabled"])
        self.assertEqual(app.scheduler.record["current"]["intervalSeconds"], 900)
        app.lock.close()
        reopened = self.open()
        reopened.scheduler.tick()
        self.assertEqual(reopened.scheduler.status["phase"], "PAUSED")
        self.assertFalse(reopened.scheduler.error)
        self.assertNotIn("source-schedule-pass", self.commands)

    def test_manual_export_notice_clears_only_after_explicit_schedule_creation(self):
        app = self.open()
        self.installed()
        app.save(selected="selected", phase="COMPLETE", sequence=1, generation=self.generation,
                 message="EXPORT_NOT_ADVANCED")
        self.status.update(lastSequence=1, lastGeneration=self.generation, lastCompletedUnix=self.now)
        self.create(app)
        self.assertEqual(app.state["message"], "")
        self.assertEqual(app.view()["prepared"], self.sample)
        self.assertEqual(self.saved.read_bytes(), self.original)

    def test_control_mismatch_refuses_creation_before_writing_a_schedule(self):
        app = self.open()
        app.save(selected="selected", phase="READY")
        self.control.refresh.return_value = False
        with self.assertRaises((ValueError, RuntimeError)):
            self.create(app)
        self.assertFalse(app.scheduler.owned)
        self.assertFalse(app.agents["selected"].schedule_owned)
        self.assertFalse(self.schedule.exists())
        self.assertEqual(self.commands, [])

    def test_manual_only_control_only_and_delegated_flags_do_not_grant_scheduler_ownership(self):
        for options in (dict(control_endpoint=None), dict(schedule_authority="9" * 64),
                        dict(schedule_console=False)):
            with self.subTest(options=options), self.assertRaises((ValueError, RuntimeError)):
                self.open(**options)
        with self.assertRaises((ValueError, RuntimeError)):
            console.Console(self.path, scheduling=True)
        self.assertEqual(self.commands, [])
        self.assertFalse(self.schedule.exists())

    def test_alternate_policy_slots_and_multiple_profiles_are_not_local_prepared_installs(self):
        for filename in ("policy-0.json", "policy-1.json"):
            slot = self.directory / filename
            slot.symlink_to("missing.json")
            with self.subTest(slot=filename), self.assertRaises((ValueError, RuntimeError)):
                self.open()
            slot.unlink()
        prepared.fixture.write(self.path, dict(self.conf, profiles=[self.entry, dict(self.entry, id="second")]))
        with self.assertRaises((ValueError, RuntimeError)):
            self.open()
        self.controller.assert_not_called()
        self.assertFalse(self.schedule.exists())

    def test_restart_rejects_a_changed_policy_before_resume_or_history_adoption(self):
        app = self.open()
        app.save(selected="selected", phase="READY")
        self.create(app)
        record = app.scheduler.record.copy()
        app.lock.close()
        self.control.pin = b"different policy"
        reopened = self.open()
        self.commands.clear()
        reopened.scheduler.tick()
        self.assertTrue(reopened.scheduler.error)
        self.assertEqual(self.commands, [])
        self.assertEqual(reopened.scheduler.record, record)
        self.assertEqual(reopened.state["history"], [])

    def test_manual_restart_cannot_take_over_a_prepared_schedule(self):
        app = self.open()
        app.save(selected="selected", phase="READY")
        self.create(app)
        app.lock.close()
        before = self.schedule.read_bytes()
        with self.assertRaises((ValueError, RuntimeError)):
            self.open(schedule_console=False, control_endpoint=None)
        self.assertEqual(self.schedule.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
