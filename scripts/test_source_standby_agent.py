#!/usr/bin/env python3
"""Exercise a single-copy standby source at the private CLI boundary."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter
import test_source_schedule_agent as fixture


class SourceStandbyAgentTests(unittest.TestCase):
    cli = fixture.SourceScheduleAgentTests.cli
    completed = fixture.SourceScheduleAgentTests.completed

    def setUp(self):
        fixture.SourceScheduleAgentTests.setUp(self)
        self.root = self.checkpoints.parent
        self.checkpoints = self.checkpoints / "selected"
        self.checkpoints.mkdir(mode=0o700)
        self.agent.checkpoints = self.checkpoints
        self.backup = "6" * 64
        self.other = "7" * 64
        self.second = "8" * 64
        self.upcoming = "9" * 64
        self.companion = dict(self.grant, ingress=self.backup, signature=fixture.encoded(6, 64))
        self.authority = fixture.write(self.root / "companion.json", self.companion)
        self.direct = adapter.decode(self.agent.profile.read_bytes())
        self.bootstrap = deepcopy(self.direct)
        self.bootstrap.update(standby=True, companionIngress=dict(
            endpoint="https://standby.invalid", authorityFile=str(self.authority)))
        self.bootstrap["profile"]["copyTargets"].append(self.backup)
        fixture.write(self.agent.profile, self.bootstrap)

    def fresh(self, document):
        profile = fixture.write(self.agent.profile, document)
        agent = adapter.Agent(self.agent.op, profile, self.checkpoints)
        agent.revision = self.agent.revision
        return agent

    def complete_on(self, receiver):
        self.completed()
        self.state["receiver"] = receiver
        self.state["milestones"].update(snapshotUnix=self.now - 60)
        self.state["milestones"]["replicas"][0]["target"] = receiver
        self.checkpoint["receipt"]["ingress"] = receiver
        self.checkpoint["copies"][0]["target"] = receiver

    def active_on_standby(self):
        self.complete_on(self.receiver)
        self.state.update(phase="ACTIVE", operation=self.second, receiver=self.backup,
                          pending=dict(action="RESUME", intentExpiresUnix=self.now + 900),
                          milestones=dict(snapshotUnix=self.now))
        self.state["job"] = dict(generation=self.upcoming, receipt=dict(
            self.checkpoint["receipt"], operation=self.second, generation=self.upcoming, ingress=self.backup))
        self.state["primaryIngressReadback"] = dict(
            target=self.backup, generation=self.upcoming, verification="CIPHERTEXT_READBACK",
            provenance="RECEIVER_ATTESTED", verifiedUnix=self.now)

    def test_both_target_orders_keep_the_primary_grant(self):
        direct = self.fresh(self.direct)
        self.assertEqual(direct.validate(), 1 << 20)
        self.assertIs(direct.standby, False)
        for targets in ([self.receiver, self.backup], [self.backup, self.receiver]):
            with self.subTest(targets=targets):
                document = deepcopy(self.bootstrap)
                document["profile"]["copyTargets"] = targets
                agent = self.fresh(document)
                self.assertEqual(agent.validate(), 1 << 20)
                self.assertIs(agent.standby, True)
                self.assertEqual(agent._scope(), (self.grant, 1 << 20))
                self.assertIsNone(agent.confirmed_receiver(1, self.generation))
        self.assertEqual(self.commands, [])

    def test_standby_requires_exactly_two_targets_and_one_copy(self):
        for changes in (dict(minimumCopies=2), dict(minimumCopies=True), dict(copyTargets=[self.receiver]),
                        dict(copyTargets=[self.backup, self.backup]), dict(copyTargets=[self.receiver, self.other]),
                        dict(copyTargets=[self.backup, self.receiver, self.other])):
            document = deepcopy(self.bootstrap)
            document["profile"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                self.fresh(document).validate()
        for field in ("standby", "companionIngress"):
            document = deepcopy(self.bootstrap)
            del document[field]
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                self.fresh(document).validate()
        for changes in (dict(standby=False), dict(standby=1), dict(activeFailover=True),
                        dict(reserveIngress=self.bootstrap["companionIngress"])):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                self.fresh(dict(self.bootstrap, **changes)).validate()

    def test_standby_requires_distinct_https_origins_and_private_authorities(self):
        for endpoint in (self.bootstrap["endpoint"], "https://RECEIVER.invalid:443", "https://receiver.invalid.",
                         "http://standby.invalid", "https://standby.invalid/path",
                         "https://user@standby.invalid", "https://standby.invalid?query"):
            document = deepcopy(self.bootstrap)
            document["companionIngress"]["endpoint"] = endpoint
            with self.subTest(endpoint=endpoint), self.assertRaises(RuntimeError):
                self.fresh(document).validate()
        for path in (self.bootstrap["authorityFile"], str(self.root / "absent.json"), "companion.json"):
            document = deepcopy(self.bootstrap)
            document["companionIngress"]["authorityFile"] = path
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                self.fresh(document).validate()
        self.authority.chmod(0o644)
        with self.assertRaises(RuntimeError):
            self.agent.validate()

    def test_standby_matches_revision_window_and_authority_scope(self):
        trust = self.grant["trust"]
        for changes in (dict(revision=2), dict(notBefore=self.now - 100), dict(expiresUnix=self.now + 3599),
                        dict(source=self.other), dict(ingress=self.receiver), dict(tenant=self.other),
                        dict(profile=self.other), dict(maxBytes=2 << 20), dict(maxObjects=11),
                        dict(trust=dict(trust, epoch=2)), dict(trust=dict(trust, repository=self.other)),
                        dict(trust=dict(trust, domain=self.other)), dict(trust=dict(trust, writer=fixture.encoded(8))),
                        dict(trust=dict(trust, maintenance=fixture.encoded(8))), dict(signature="invalid")):
            fixture.write(self.authority, dict(self.companion, **changes))
            with self.subTest(fields=list(changes)), self.assertRaises(RuntimeError):
                self.fresh(self.bootstrap).validate()
        self.assertEqual(self.commands, [])

    def test_standby_pins_companion_bytes_and_path_after_validation(self):
        self.agent.validate()
        fixture.write(self.authority, dict(self.companion, signature=fixture.encoded(8, 64)))
        with self.assertRaises(RuntimeError):
            self.agent.status()
        fixture.write(self.authority, self.companion)
        other = fixture.write(self.root / "replacement.json", self.companion)
        document = deepcopy(self.bootstrap)
        document["companionIngress"]["authorityFile"] = str(other)
        fixture.write(self.agent.profile, document)
        with self.assertRaises(RuntimeError):
            self.agent.status()
        self.assertEqual(self.commands, [])

    def test_standby_excludes_schedule_renewal_and_prepared_exports(self):
        scheduled = self.fresh(self.bootstrap)
        scheduled.schedule_owned = True
        with self.assertRaises(RuntimeError):
            scheduled.validate()
        fixture.write(self.schedule, self.status)
        with self.assertRaises(RuntimeError):
            self.fresh(self.bootstrap).validate()
        self.schedule.unlink()
        fixture.write(self.schedule.parent / "agent.json", {})
        candidate = fixture.write(self.root / "candidate.json", dict(
            self.grant, revision=2, expiresUnix=self.now + 7200, signature=fixture.encoded(8, 64)))
        with self.assertRaises(RuntimeError):
            self.fresh(self.bootstrap).renewal_review(candidate)
        self.assertEqual(self.commands, [])
        document = deepcopy(self.bootstrap)
        document["profile"]["consistency"] = "application"
        trust = dict(profile=self.profile, origin=document["profile"]["origin"], method="native-export.v1",
                     producer=fixture.encoded(7), maxBytes=1 << 20, maxFiles=100)
        pointer = self.root / "producer" / "current.json"
        pointer.parent.mkdir(mode=0o700)
        document.update(format="outpost-source-agent-prepared-1",
                        prepared=dict(trust=trust, manifestFile=str(pointer)))
        with self.assertRaises(RuntimeError):
            self.fresh(document).validate()
        del document["standby"], document["companionIngress"]
        document["profile"]["copyTargets"] = [self.receiver]
        self.assertEqual(self.fresh(document).validate(), 1 << 20)

    def test_only_a_reopened_complete_checkpoint_confirms_the_receiver(self):
        for receiver, role in ((self.receiver, "primary"), (self.backup, "standby")):
            with self.subTest(role=role):
                document = deepcopy(self.bootstrap)
                document["profile"]["copyTargets"].reverse()
                agent = self.fresh(document)
                self.complete_on(receiver)
                saved = fixture.write(self.checkpoints / "1.json", self.checkpoint)
                original = saved.read_bytes()
                agent.validate()
                self.assertIsNone(agent.confirmed_receiver(1, self.generation))
                start = len(self.commands)
                result = agent.status()
                self.assertEqual(result, dict(phase="COMPLETE", sequence=1, generation=self.generation,
                                              resumable=False))
                self.assertEqual(self.commands[start:], ["source-status", "source-checkpoint"])
                self.assertEqual(agent.confirmed_receiver(1, self.generation),
                                 dict(role=role, generation=self.generation, sequence=1))
                self.assertIsNone(agent.confirmed_receiver(2, self.generation))
                self.assertIsNone(agent.confirmed_receiver(1, self.other))
                self.assertEqual(saved.read_bytes(), original)

    def test_recovering_standby_completion_preserves_the_primary_checkpoint(self):
        self.complete_on(self.receiver)
        previous = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        original = previous.read_bytes()
        self.complete_on(self.backup)
        self.state.update(sequence=2, operation=self.second, generation=self.upcoming)
        self.checkpoint.update(sequence=2, operation=self.second, view=self.second, generation=self.upcoming,
                               signature=fixture.encoded(8, 64))
        self.checkpoint["receipt"].update(operation=self.second, generation=self.upcoming)
        self.checkpoint["copies"][0]["generation"] = self.upcoming
        for agent in (self.agent, self.fresh(self.bootstrap)):
            start = len(self.commands)
            result = agent.recover_manual(self.second, 1, self.generation)
            self.assertEqual(result, dict(sequence=2, generation=self.upcoming, resumable=False))
            self.assertEqual(self.commands[start:], ["source-status", "source-checkpoint"])
            self.assertEqual(agent.confirmed_receiver(2, self.upcoming),
                             dict(role="standby", sequence=2, generation=self.upcoming))
            self.assertIsNone(agent.confirmed_receiver(1, self.generation))
            self.assertEqual(previous.read_bytes(), original)
            self.assertEqual(adapter.decode((self.checkpoints / "2.json").read_bytes()), self.checkpoint)

    def test_active_standby_readback_keeps_the_previous_primary_receipt(self):
        self.active_on_standby()
        saved = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        original = saved.read_bytes()
        self.assertEqual(self.agent.recover_manual(self.second, 1, self.generation),
                         dict(sequence=1, generation=self.generation, resumable=True))
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.assertIsNone(self.agent.confirmed_receiver(1, self.generation))
        self.assertIsNone(self.agent.confirmed_receiver(2, self.upcoming))
        for target, ingress in ((self.receiver, self.backup), (self.backup, self.receiver),
                                (self.receiver, self.receiver)):
            self.state["primaryIngressReadback"]["target"] = target
            self.state["job"]["receipt"]["ingress"] = ingress
            with self.subTest(target=target, ingress=ingress), self.assertRaises(RuntimeError):
                self.agent.recover_manual(self.second, 1, self.generation)
        self.assertEqual(saved.read_bytes(), original)
        self.active_on_standby()
        # Matching local and exported bytes still need a consistent, admitted prior holder.
        for ingress, target in ((self.receiver, self.backup), (self.other, self.other)):
            self.checkpoint["receipt"]["ingress"] = ingress
            self.checkpoint["copies"][0]["target"] = target
            fixture.write(saved, self.checkpoint)
            with self.subTest(prior=ingress), self.assertRaises(RuntimeError):
                self.agent.recover_manual(self.second, 1, self.generation)
            self.assertEqual(adapter.decode(saved.read_bytes()), self.checkpoint)
        self.assertEqual(list(self.checkpoints.iterdir()), [saved])

    def test_unknown_receiver_is_never_an_admitted_operation(self):
        for phase in ("PREPARING", "ACTIVE", "COMPLETE"):
            self.complete_on(self.other)
            if phase != "COMPLETE":
                self.state.update(phase=phase, sequence=0,
                                  pending=dict(action="RESUME", intentExpiresUnix=self.now + 900))
                del self.state["generation"], self.state["milestones"]
                if phase == "ACTIVE":
                    self.state["milestones"] = dict(snapshotUnix=self.now)
            else:
                fixture.write(self.checkpoints / "1.json", self.checkpoint)
            with self.subTest(phase=phase), self.assertRaises(RuntimeError):
                self.agent.status()
        self.assertEqual(self.commands, ["source-status"] * 3)
        self.assertIsNone(self.agent.confirmed_receiver(1, self.generation))

    def test_standby_receipt_copies_and_milestones_must_agree(self):
        for field in ("receiver", "receipt", "copies", "replicas", "duplicate"):
            self.complete_on(self.backup)
            if field == "receiver":
                self.state["receiver"] = self.receiver
            elif field == "receipt":
                self.checkpoint["receipt"]["ingress"] = self.receiver
            elif field == "copies":
                self.checkpoint["copies"][0]["target"] = self.receiver
            elif field == "replicas":
                self.state["milestones"]["replicas"][0]["target"] = self.receiver
            else:
                self.checkpoint["copies"].append(dict(self.checkpoint["copies"][0], target=self.receiver))
            with self.subTest(field=field):
                start = len(self.commands)
                with self.assertRaises(RuntimeError):
                    self.agent.recover_manual(self.operation, 0, "")
                if field in ("receiver", "replicas"):
                    self.assertIn(self.commands[start:], (["source-status"], ["source-status", "source-checkpoint"]))
                else:
                    self.assertEqual(self.commands[start:], ["source-status", "source-checkpoint"])
                self.assertIsNone(self.agent.confirmed_receiver(1, self.generation))
                self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_receiver_cannot_change_during_checkpoint_export(self):
        self.complete_on(self.receiver)
        saved = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        original = saved.read_bytes()

        def switch(argv, **kwargs):
            if argv[1] == "source-checkpoint":
                self.state["receiver"] = self.backup
                self.state["milestones"]["replicas"][0]["target"] = self.backup
            return self.cli(argv, **kwargs)

        with mock.patch.object(adapter.subprocess, "run", side_effect=switch), self.assertRaises(RuntimeError):
            self.agent.status()
        self.assertEqual(self.commands, ["source-status", "source-checkpoint"])
        self.assertIsNone(self.agent.confirmed_receiver(1, self.generation))
        self.assertEqual(saved.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
