#!/usr/bin/env python3
"""Local schedules must preserve the prepared export and its verified checkpoint."""
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter
import test_source_prepared_agent as prepared


class PreparedScheduleAgentTests(unittest.TestCase):
    cli = prepared.SourcePreparedAgentTests.cli
    completed = prepared.SourcePreparedAgentTests.completed
    pending = prepared.SourcePreparedAgentTests.pending
    installed = prepared.SourcePreparedAgentTests._installed_export

    def setUp(self):
        prepared.SourcePreparedAgentTests.setUp(self)
        self.agent.local_prepared_schedule = True
        self.agent.schedule_owned = True

    def test_schedule_creation_checks_idle_profile_and_confirmed_config(self):
        paused = dict(self.config, enabled=False)
        self.assertIsNone(self.agent.schedule_status())
        record = self.agent.set_schedule(paused)
        self.assertEqual((record["phase"], record["config"]), ("PAUSED", paused))
        self.assertEqual(self.commands, ["source-status", "source-schedule-set", "source-schedule-status"])
        self.assertEqual(self.agent.schedule_status(), record)

    def test_restart_authenticates_the_frozen_export_without_live_producer(self):
        self.installed()
        self.manifest.unlink()
        self.assertIsNone(self.agent.confirmed_export(1, self.generation))
        head = self.agent.schedule_head(1, self.generation)
        self.assertEqual((head["sequence"], head["generation"], head["phase"]), (1, self.generation, "COMPLETE"))
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.assertEqual(self.agent.confirmed_export(1, self.generation), self.sample)
        self.assertIsNone(self.agent.confirmed_export(2, self.generation))
        self.assertEqual(self.saved.read_bytes(), self.original)

    def test_replaced_export_between_observations_cannot_advance_history(self):
        self.installed()
        self.saved.unlink()

        def change(argv, **kwargs):
            if argv[1] == "source-checkpoint":
                self.state["prepared"]["producerSequence"] += 1
            return self.cli(argv, **kwargs)

        with mock.patch.object(adapter.subprocess, "run", side_effect=change):
            with self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "", allow_advance=True)
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.assertFalse(self.saved.exists())
        self.assertIsNone(self.agent.confirmed_export(1, self.generation))

    def test_incomplete_or_unadmitted_head_cannot_create_a_new_receipt(self):
        for phase in ("PREPARING", "ACTIVE"):
            self.pending(phase)
            head = self.agent.schedule_head(0, "")
            self.assertEqual((head["phase"], head["operation"], head["completedUnix"]), (phase, self.operation, 0))
            self.state["prepared"]["attestation"] = "unverified"
            with self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "")
        self.installed()
        self.saved.unlink()
        with self.assertRaises(RuntimeError):
            self.agent.schedule_head(0, "")
        self.assertNotIn("source-checkpoint", self.commands)
        self.assertFalse(self.saved.exists())

    def test_local_schedule_rejects_delegation_renewal_and_alternate_policy(self):
        with self.assertRaises(ValueError):
            self.agent._schedule_scope(dict(self.config, assignmentDigest="a" * 64))
        for name in ("source-schedule-assignment", "source-schedule-observe", "source-schedule-refuse",
                     "source-schedule-policy-preview", "source-schedule-policy-apply"):
            with self.subTest(command=name), self.assertRaises(ValueError):
                self.agent._schedule_command(name, {})
        for key in ("policy_file", "_renewal_policies"):
            with self.subTest(key=key), mock.patch.object(self.agent, key, self.manifest):
                with self.assertRaises(RuntimeError):
                    self.agent.validate()
        with self.assertRaises(ValueError):
            self.agent._profile_scope(candidate_path=self.manifest)
        self.assertEqual(self.commands, [])

    def test_repeat_and_restart_do_not_bypass_the_agent_scope(self):
        self.installed()
        for attr, value in (("local_prepared_schedule", False), ("local_prepared_schedule", 1)):
            with mock.patch.object(self.agent, attr, value), self.assertRaises(RuntimeError):
                self.agent.schedule_head(1, self.generation)
        self.assertEqual(self.commands, [])
        self.agent.schedule_owned = False
        prepared.fixture.write(self.schedule, self.status)
        with self.assertRaises(RuntimeError):
            self.agent.validate()


if __name__ == "__main__":
    unittest.main()
