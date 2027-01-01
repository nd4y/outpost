#!/usr/bin/env python3
"""Exercise only the transition from a paused local schedule to central control."""
import copy
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_console_schedule import owner
import test_source_dispatch as fixture


class ScheduleAdoptionTests(unittest.TestCase):
    # Reuse the real private state store and the existing fake delivery endpoints.
    service = fixture.SourceDispatchTests.service
    setUp = fixture.SourceDispatchTests.setUp
    open = fixture.SourceDispatchTests.open
    close = fixture.SourceDispatchTests.close
    form = fixture.SourceDispatchTests.form
    act = fixture.SourceDispatchTests.act
    join = fixture.SourceDispatchTests.join
    ack = fixture.SourceDispatchTests.ack
    order = fixture.SourceDispatchTests.order
    apply = fixture.SourceDispatchTests.apply
    poll = fixture.SourceDispatchTests.poll

    def completed(self):
        self.agent.validate = mock.Mock(return_value=100 << 30)
        self.open()
        self.act("schedule-create", intervalMinutes="30", attemptMinutes="45")
        self.act("schedule-enable", intervalMinutes="30", startNow="yes")
        self.poll()
        self.join()
        self.poll()
        self.assertEqual(self.app.state["sequence"], 1)
        self.assertTrue(self.app.state["history"])
        self.assertNotIn("adoptionAvailable", self.clock.view())
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")
        self.act("schedule-pause")
        self.assertTrue(self.clock.view()["adoptionAvailable"])

    def test_existing_history_survives_transfer_release_and_first_new_order(self):
        self.completed()
        old = copy.deepcopy(self.app.state)
        installed = self.agent.schedule_status()
        self.order(4)
        consent = self.form("schedule-adopt")
        self.app.act(consent)
        self.assertEqual(self.agent.schedule_status(), installed)
        self.assertEqual(self.clock.view()["adoptedRevision"], 3)
        self.assertEqual(self.clock.view()["adoptedFloor"], 4)
        self.assertEqual(self.clock.view()["minimumMinutes"], 30)
        with self.assertRaises(ValueError):
            self.app.act(consent)
        self.open()
        self.order(5)
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.agent.apply_assignment.assert_not_called()
        self.control.acknowledge.assert_not_called()
        self.act("schedule-release")
        self.open()
        self.poll()
        self.assertEqual(self.clock.record["dispatch"]["floor"], 5)
        self.assertEqual(self.agent.schedule_status(), installed)
        self.agent.apply_assignment.assert_not_called()
        self.order(6)
        self.poll()
        self.assertTrue(self.clock.view()["acknowledged"])
        self.assertEqual(self.clock.view()["assignmentRevision"], 6)
        self.assertEqual(self.clock.view()["attemptMinutes"], 45)
        for key in ("sequence", "generation", "history", "plan", "selected"):
            self.assertEqual(self.app.state[key], old[key])
        self.assertEqual(len(self.agent.passes), 1)
        self.open()
        self.poll()
        self.assertEqual(self.clock.view()["adoptedFloor"], 4)

    def test_authenticated_empty_assignment_starts_on_hold(self):
        self.act("schedule-create", intervalMinutes="15")
        self.act("schedule-adopt")
        self.assertEqual(self.clock.view()["adoptedFloor"], 0)
        self.agent.review_assignment.assert_not_called()
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.assertEqual(self.agent.passes, [])
        self.act("schedule-release")
        self.poll()
        self.agent.apply_assignment.assert_not_called()
        self.order(1)
        self.poll()
        self.assertTrue(self.clock.view()["acknowledged"])

    def test_refuses_unavailable_or_unreviewable_control(self):
        self.act("schedule-create", intervalMinutes="30")
        old = copy.deepcopy(self.app.state)
        for state, reply in (("offline", ""), ("match", None), ("changed", ""), ("match", "invalid")):
            self.control.status = state
            self.control.assignment.return_value = reply
            with self.assertRaises(ValueError):
                self.act("schedule-adopt")
            self.assertEqual(self.app.state, old)
        self.order(2, intervalMinutes=15)
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")
        self.order(2)
        self.agent.review_assignment.side_effect = RuntimeError("unverified")
        with self.assertRaises(RuntimeError):
            self.act("schedule-adopt")
        self.assertEqual(self.app.state, old)

    def test_cannot_broaden_form_or_reuse_stale_consent(self):
        self.act("schedule-create", intervalMinutes="15")
        old = self.form("schedule-adopt")
        for extra in (dict(confirm="no"), dict(attemptMinutes="60"), dict(intervalMinutes="15"),
                      dict(startNow="yes"), dict(authority=self.service), dict(approval="1"*64)):
            with self.assertRaises(ValueError):
                self.app.act(dict(old, **extra))
        self.act("schedule-enable", intervalMinutes="30")
        self.act("schedule-pause")
        with self.assertRaises(ValueError):
            self.app.act(old)
        self.control.assignment.assert_not_called()

    def test_assignment_review_detects_change_in_native_state(self):
        self.act("schedule-create", intervalMinutes="15")
        old = copy.deepcopy(self.app.state)
        self.order(2)
        def changed(*unused):
            self.agent.schedule["config"]["attemptSeconds"] = 1200
            return 2
        self.agent.review_assignment.side_effect = changed
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")
        self.assertEqual(self.app.state, old)
        self.assertEqual(len(self.agent.sets), 1)

    def test_still_local_after_crash_before_commit_and_held_after_lost_reply(self):
        self.completed()
        self.order(1)
        with mock.patch.object(console, "persist", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.act("schedule-adopt")
        self.open()
        self.poll()
        self.assertFalse(self.clock.delegated)
        persist = console.persist
        def committed(*args):
            persist(*args)
            raise OSError("lost response")
        with mock.patch.object(console, "persist", side_effect=committed):
            with self.assertRaises(OSError):
                self.act("schedule-adopt")
        self.open()
        self.poll()
        self.assertTrue(self.clock.view()["hold"])
        self.agent.apply_assignment.assert_not_called()
        self.assertEqual(len(self.agent.passes), 1)

    def test_rejects_context_drift_or_incomplete_head(self):
        self.act("schedule-create", intervalMinutes="15")
        self.agent.head.update(phase="ACTIVE", operation="3" * 64)
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")
        self.control.assignment.assert_not_called()
        self.assertFalse(self.clock.delegated)
        self.agent.head.update(phase="IDLE", operation="")
        self.open()
        self.poll()
        self.clock._save(inFlight="1" * 64)
        self.assertNotIn("adoptionAvailable", self.clock.view())
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")

    def test_floor_rollback_or_same_revision_fork_stays_held(self):
        self.act("schedule-create", intervalMinutes="15")
        self.order(4)
        self.act("schedule-adopt")
        for rev in (3, 4):
            self.order(rev, enabled=False)
            with self.assertRaises(ValueError):
                self.act("schedule-release")
            self.assertTrue(self.clock.view()["hold"])
        self.agent.apply_assignment.assert_not_called()

    def test_changed_adoption_record_is_not_a_valid_installation(self):
        self.completed()
        self.order(3)
        self.act("schedule-adopt")
        for update in (dict(floor=4), dict(floor=True), dict(sequence=2), dict(generation="a" * 64),
                       dict(orderDigest=""), dict(unexpected=True),
                       dict(local=dict(self.clock.record["current"], attemptSeconds=600))):
            state = copy.deepcopy(self.app.state)
            state["schedulePlan"]["dispatch"]["adoption"].update(update)
            with self.assertRaises(ValueError):
                owner(state, True, self.service)
        self.close()
        for pin in (None, "b" * 64):
            with self.assertRaises((ValueError, TypeError)):
                console.Console(self.path, scheduling=True, schedule_authority=pin)

    def test_no_authority_no_transfer(self):
        self.act("schedule-create", intervalMinutes="15")
        self.close()
        self.app = console.Console(self.path, scheduling=True)
        self.app.control = self.control
        self.clock = self.app.scheduler
        self.poll()
        self.assertNotIn("adoptionAvailable", self.clock.view())
        with self.assertRaises(ValueError):
            self.act("schedule-adopt")
        self.control.assignment.assert_not_called()


if __name__ == "__main__":
    unittest.main()
