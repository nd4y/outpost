#!/usr/bin/env python3
"""Check prepared source bindings and frozen CLI attestations without a producer."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter
import test_source_schedule_agent as fixture


BTRFS = "btrfs-readonly-snapshot-v1"


class SourcePreparedAgentTests(unittest.TestCase):
    cli = fixture.SourceScheduleAgentTests.cli
    completed = fixture.SourceScheduleAgentTests.completed

    def setUp(self):
        fixture.SourceScheduleAgentTests.setUp(self)
        root = self.checkpoints.parent
        self.checkpoints = root / "console" / "selected"
        self.checkpoints.parent.mkdir(mode=0o700)
        self.checkpoints.mkdir(mode=0o700)
        self.agent.checkpoints = self.checkpoints
        self.manifest = root / "producer" / "current.json"
        self.manifest.parent.mkdir(mode=0o700)
        self.manifest.write_bytes(b"opaque producer data")
        self.manifest.chmod(0o600)
        self.bootstrap = adapter.decode(self.agent.profile.read_bytes())
        # Give each key and certificate a distinct path so an omitted
        # collision check cannot be masked by a shared stub.
        for key in ("dataKeyFile", "writerKeyFile"):
            self.bootstrap[key] = str(fixture.write(root / key, {}))
        for key in ("privateKeyFile", "certificateFile", "caFile"):
            self.bootstrap["local"][key] = str(fixture.write(root / key, {}))
        profile = self.bootstrap["profile"]
        profile["consistency"] = "application"
        profile["selection"]["entryLimit"] = 4096
        self.trust = dict(profile=self.profile, origin=profile["origin"], method="native-export.v1",
                          producer=fixture.encoded(6), maxBytes=profile["maxSourceBytes"], maxFiles=4096)
        self.bootstrap.update(format="outpost-source-agent-prepared-1",
                              prepared=dict(trust=self.trust, manifestFile=str(self.manifest)))
        fixture.write(self.agent.profile, self.bootstrap)
        self.sample = dict(method=self.trust["method"], producerSequence=17, snapshotUnix=self.now - 60,
                           completedUnix=self.now - 10, attestation="producer-signed")

    def fresh(self, document):
        # A changed profile must fail its own validation, independently of
        # the previous agent's pin.
        agent = adapter.Agent(self.agent.op, fixture.write(self.agent.profile, document), self.checkpoints)
        agent.revision = self.agent.revision
        return agent

    def reject(self, document):
        with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
            self.fresh(document).validate()

    def pending(self, phase):
        self.state = dict(format="outpost-source-agent-1", profile=self.profile, phase=phase, sequence=0,
                          operation=self.operation, receiver=self.receiver, prepared=self.sample.copy(),
                          pending=dict(action="RESUME", intentExpiresUnix=self.now + 900))
        if phase == "ACTIVE":
            self.state["milestones"] = dict(snapshotUnix=self.sample["snapshotUnix"])

    def test_application_and_filesystem_profiles_keep_their_consistency(self):
        for method, level in (("native-export.v1", "application"), ("a_0." * 16, "application"),
                              (BTRFS, "filesystem")):
            with self.subTest(method=method):
                doc = deepcopy(self.bootstrap)
                doc["profile"]["consistency"] = level
                trust = doc["prepared"]["trust"]
                trust["method"] = method
                if method == BTRFS:
                    trust["snapshotOrigin"] = "a1" * 16
                agent = self.fresh(doc)
                self.assertEqual(agent.validate(), 1 << 20)
                self.assertEqual((agent.export_method, agent.consistency), (method, level))
        self.assertEqual(self.commands, [])

    def test_required_metadata_is_ordered_bounded_and_local(self):
        acl = "system.posix_acl_access"
        for policy in (None, {}, "", "user.f", [], [False], ["user."], ["user.é"], ["user.a/b"], ["security.a"],
                       ["user.z", acl], [acl, acl], [acl, "user." + "a" * 251], [f"user.{i:02}" for i in range(65)]):
            with self.subTest(policy=policy):
                doc = deepcopy(self.bootstrap)
                doc["prepared"]["trust"]["requiredFileXattrs"] = policy
                self.reject(doc)
        for policy in ([acl], [acl, "user.-a", "user." + "z" * 250], [f"user.{i:02}" for i in range(64)]):
            doc = deepcopy(self.bootstrap)
            doc["prepared"]["trust"]["requiredFileXattrs"] = policy
            agent = self.fresh(doc)
            with mock.patch.object(agent, "_call", return_value={"preparedMetadataExport": "outpost-prepared-export-2"}) as call:
                self.assertEqual(agent.validate(), self.trust["maxBytes"])
                call.assert_called_once_with("version")
                self.assertIs(agent.required_metadata, True)
                doc["prepared"]["trust"].pop("requiredFileXattrs")
                fixture.write(agent.profile, doc)
                with self.assertRaises(RuntimeError):
                    agent.validate()
                call.assert_called_once_with("version")

    def test_metadata_policy_requires_capable_cli_before_initialization(self):
        self.trust["requiredFileXattrs"] = ["user.data"]
        for version in ({}, {"preparedMetadataExport": "outpost-prepared-export-1"}, {"preparedMetadataExport": False}):
            agent = self.fresh(self.bootstrap)
            with mock.patch.object(agent, "_call", return_value=version) as call, self.assertRaises(RuntimeError):
                agent.validate()
            call.assert_called_once_with("version")

    def test_trust_rejects_wrong_scope_method_producer_and_unbounded_limits(self):
        for key, values in (
                ("profile", ("1" * 64,)), ("origin", ("5" * 64,)),
                ("method", ("", "A", "two words", "a/b", "a\n", "a" * 65, BTRFS)),
                ("snapshotOrigin", ("a" * 32,)),
                ("producer", ("", "!", fixture.encoded(6, 31), fixture.encoded(6, 33), True)),
                ("maxBytes", (0, True, 1.0, (1 << 20) + 1, (1 << 60) + 1)),
                ("maxFiles", (0, True, 1.0, 4097)), ("command", ("unrecognized",))):
            for value in values:
                with self.subTest(key=key, value=value):
                    doc = deepcopy(self.bootstrap)
                    doc["prepared"]["trust"][key] = value
                    self.reject(doc)
        for origin in (None, "", "0" * 32, "A" * 32, "a" * 31, "a" * 33, "x" * 32, "a-b"):
            with self.subTest(snapshotOrigin=origin):
                doc = deepcopy(self.bootstrap)
                doc["profile"]["consistency"] = "filesystem"
                doc["prepared"]["trust"]["method"] = BTRFS
                if origin is not None:
                    doc["prepared"]["trust"]["snapshotOrigin"] = origin
                self.reject(doc)

    def test_prepared_profile_excludes_native_release_selection_schedule_and_renewal(self):
        for flag in (True, False):
            doc = deepcopy(self.bootstrap)
            doc["prepared"]["nativeReleaseTickets"] = flag
            self.reject(doc)
        doc = deepcopy(self.bootstrap)
        doc["profile"]["selection"]["rules"].append(dict(prefix="excluded", deny=True))
        self.reject(doc)
        self.reject(dict(self.bootstrap, format="outpost-source-agent-1"))
        self.reject(dict(self.bootstrap, prepared=None))
        self.reject(dict(self.bootstrap, profile=dict(self.bootstrap["profile"], consistency="best-effort")))
        agent = self.fresh(self.bootstrap)
        agent.schedule_owned = True
        with self.assertRaises(RuntimeError):
            agent.validate()
        agent.schedule_owned = False
        candidate = fixture.write(self.manifest.parent / "candidate.json", self.grant)
        with self.assertRaises(ValueError):
            agent._profile_scope(candidate_path=candidate)
        self.assertEqual(self.commands, [])

    def test_manifest_location_and_permissions_are_private_and_disjoint(self):
        local = self.bootstrap["local"]
        link = self.manifest.with_name("link")
        link.symlink_to(self.manifest)
        for path in ("relative.json", link, self.agent.profile, self.bootstrap["authorityFile"],
                     self.bootstrap["dataKeyFile"], self.bootstrap["writerKeyFile"],
                     local["privateKeyFile"], local["certificateFile"], local["caFile"],
                     Path(self.bootstrap["tree"]["path"]) / "inside",
                     Path(local["directory"]) / "inside", self.checkpoints / "inside",
                     self.checkpoints.parent / "inside"):
            with self.subTest(path=path):
                doc = deepcopy(self.bootstrap)
                doc["prepared"]["manifestFile"] = str(path)
                self.reject(doc)
        self.manifest.chmod(0o644)
        self.reject(self.bootstrap)
        self.manifest.chmod(0o600)
        os.link(self.manifest, self.manifest.with_name("alias"))
        self.reject(self.bootstrap)

    def test_manifest_may_rotate_or_disappear_but_prepared_configuration_is_pinned(self):
        self.pending("ACTIVE")
        with mock.patch.object(adapter.os, "open", wraps=os.open) as opened:
            self.assertEqual(self.agent.validate(), 1 << 20)
            fixture.write(self.manifest.with_name("replacement"), {"opaque": 2}).replace(self.manifest)
            self.assertTrue(self.agent.status()["resumable"])
            self.manifest.unlink()
            self.assertTrue(self.agent.status()["resumable"])
            self.assertNotIn(str(self.manifest), [str(call.args[0]) for call in opened.call_args_list])
        for key, value in (("producer", fixture.encoded(7)), ("method", "other-export"),
                           ("maxBytes", 1 << 19), ("maxFiles", 32), ("manifestFile", str(self.manifest) + ".next")):
            with self.subTest(key=key):
                doc = deepcopy(self.bootstrap)
                target = doc["prepared"] if key == "manifestFile" else doc["prepared"]["trust"]
                target[key] = value
                fixture.write(self.agent.profile, doc)
                with self.assertRaises(RuntimeError):
                    self.agent.status()
        self.assertEqual(self.commands, ["source-status", "source-status"])

    def test_prepared_status_uses_frozen_attestation_through_completion(self):
        self.assertEqual(self.agent.status()["phase"], "IDLE")
        for phase in ("PREPARING", "ACTIVE"):
            self.pending(phase)
            result = self.agent.status()
            self.assertEqual(result["phase"], phase)
            self.assertTrue(result["resumable"])
        self.completed()
        self.state["milestones"]["snapshotUnix"] = self.sample["snapshotUnix"]
        fixture.write(self.checkpoints / "1.json", self.checkpoint)
        self.manifest.unlink()
        self.assertEqual(self.agent.status()["phase"], "COMPLETE")
        self.state["milestones"]["snapshotUnix"] += 1
        with self.assertRaises(RuntimeError):
            self.agent.status()

    def test_missing_or_unexpected_attestation_fails_for_each_phase(self):
        self.state["prepared"] = self.sample
        with self.assertRaises(RuntimeError):
            self.agent.status()
        self.pending("PREPARING")
        self.state["milestones"] = dict(snapshotUnix=self.sample["snapshotUnix"])
        with self.assertRaises(RuntimeError):
            self.agent.status()
        for phase in ("PREPARING", "ACTIVE", "COMPLETE"):
            with self.subTest(phase=phase):
                self.pending("PREPARING" if phase == "PREPARING" else "ACTIVE")
                if phase == "COMPLETE":
                    self.completed()
                    self.state["milestones"]["snapshotUnix"] = self.sample["snapshotUnix"]
                    fixture.write(self.checkpoints / "1.json", self.checkpoint)
                del self.state["prepared"]
                with self.assertRaises(RuntimeError):
                    self.agent.status()

    def test_active_status_rejects_unbound_or_ambiguous_producer_evidence(self):
        self.pending("ACTIVE")
        for change in (dict(method="different"), dict(producerSequence=0), dict(producerSequence=True),
                       dict(producerSequence=1 << 64), dict(snapshotUnix=0), dict(snapshotUnix=self.now - 59),
                       dict(completedUnix=self.now - 61), dict(completedUnix=True),
                       dict(completedUnix=self.now + 86400), dict(attestation="unverified"),
                       dict(nativeRelease={}), dict(root="private")):
            self.state["prepared"] = dict(self.sample, **change)
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                self.agent.status()
        self.state["prepared"] = self.sample
        del self.state["milestones"]
        with self.assertRaises(RuntimeError):
            self.agent.status()

    def _installed_export(self):
        self.pending("ACTIVE")
        self.completed()
        self.state["milestones"]["snapshotUnix"] = self.sample["snapshotUnix"]
        self.saved = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        self.original = self.saved.read_bytes()

    def _reply(self, *, status=5, standard=b"", diagnostic=None, change=None, recheck=None):
        def run(argv, **kwargs):
            if argv[1] != "source-next":
                if recheck and argv[1] == "source-checkpoint" and "source-next" in self.commands:
                    recheck()
                return self.cli(argv, **kwargs)
            self.assertEqual(kwargs["stderr"], adapter.subprocess.PIPE)
            if change:
                change()
            self.commands.append(argv[1])
            error = b'{"error":{"code":"EXPORT_NOT_ADVANCED","exitCode":5},"format":"outpost-cli-1"}\n'
            return adapter.subprocess.CompletedProcess(argv, status, standard,
                                                        error if diagnostic is None else diagnostic)
        return mock.patch.object(adapter.subprocess, "run", side_effect=run)

    def test_no_advance_reopens_the_same_frozen_head_without_a_second_operation(self):
        self._installed_export()
        with self._reply():
            result = self.agent.capture(1)
        self.assertEqual(result, dict(sequence=1, generation=self.generation, unchanged=True))
        self.assertEqual(self.commands, ["source-status", "source-checkpoint", "source-next",
                                         "source-status", "source-checkpoint"])
        self.assertEqual(self.agent.confirmed_export(1, self.generation), self.sample)
        self.assertIsNone(self.agent.confirmed_export(2, self.generation))
        self.assertIsNone(self.agent.confirmed_export(1, ""))
        self.assertEqual(list(self.checkpoints.iterdir()), [self.saved])
        self.assertEqual(self.saved.read_bytes(), self.original)

    def test_ambiguous_cli_failure_is_never_an_unchanged_export(self):
        self._installed_export()
        for bad in (dict(status=0), dict(status=3), dict(standard=b"data"),
                    dict(diagnostic=b'{}'), dict(diagnostic=b"unexpected"),
                    dict(diagnostic=b'{"format":"outpost-cli-1","error":{"code":"DENIED","exitCode":5}}'),
                    dict(diagnostic=b'{"format":"outpost-cli-1","error":{"code":"EXPORT_NOT_ADVANCED","exitCode":5.0}}'),
                    dict(diagnostic=b'{"format":"outpost-cli-1","error":{"code":"EXPORT_NOT_ADVANCED","exitCode":5,"extra":1}}'),
                    dict(diagnostic=b'{"format":"outpost-cli-1","error":{"code":"EXPORT_NOT_ADVANCED","exitCode":5,"exitCode":5}}')):
            with self.subTest(bad=bad), self._reply(**bad):
                start = len(self.commands)
                with self.assertRaises(RuntimeError):
                    self.agent.capture(1)
                self.assertEqual(self.commands[start:], ["source-status", "source-checkpoint", "source-next"])
                self.assertEqual(self.saved.read_bytes(), self.original)

    def test_no_advance_does_not_confirm_a_replaced_or_unverified_head(self):
        prefix = ["source-status", "source-checkpoint", "source-next", "source-status"]
        for name, action, expected in (
                ("operation", lambda: self.state.update(operation="8" * 64), prefix),
                ("producer", lambda: self.state["prepared"].update(producerSequence=18), prefix),
                ("signature", lambda: self.checkpoint.update(signature=fixture.encoded(10, 64)),
                 prefix + ["source-checkpoint"]),
                ("saved", lambda: self.saved.write_bytes(b"{}"), prefix + ["source-checkpoint"])):
            with self.subTest(change=name), self._reply(change=action):
                self._installed_export()
                start = len(self.commands)
                with self.assertRaises(RuntimeError):
                    self.agent.capture(1)
                self.assertEqual(self.commands[start:], expected)
                self.assertEqual(self.saved.read_bytes(), b"{}" if name == "saved" else self.original)
                self.assertEqual(list(self.checkpoints.iterdir()), [self.saved])

    def test_no_advance_rejects_replaced_checkpoint_attestation(self):
        self._installed_export()

        def replace_attestation():
            # Both status reads agree. Only the second checkpoint export differs.
            self.state["prepared"]["producerSequence"] += 1

        with self._reply(recheck=replace_attestation), self.assertRaises(RuntimeError):
            self.agent.capture(1)
        self.assertEqual(self.commands, ["source-status", "source-checkpoint", "source-next",
                                         "source-status", "source-checkpoint"])
        self.assertEqual(self.state["prepared"]["producerSequence"], self.sample["producerSequence"] + 1)
        self.assertEqual(self.saved.read_bytes(), self.original)
        self.assertEqual(list(self.checkpoints.iterdir()), [self.saved])

    def test_no_advance_rejects_completion_after_verification(self):
        self._installed_export()
        verified = self.sample["completedUnix"] - 1
        expected = deepcopy(self.checkpoint)
        expected["receipt"]["verifiedAt"] = verified
        expected["copies"][0]["observedUnix"] = verified

        def earlier_receipt():
            # Keep the readback, both exports and milestones consistent. Only
            # the ordering of producer completion and verification is invalid.
            self.state["milestones"]["firstReplicaVerifiedUnix"] = verified
            self.state["milestones"]["replicas"][0]["verifiedUnix"] = verified
            self.checkpoint = expected
            fixture.write(self.saved, expected)

        with self._reply(change=earlier_receipt), self.assertRaises(RuntimeError):
            self.agent.capture(1)
        self.assertEqual(self.commands, ["source-status", "source-checkpoint", "source-next",
                                         "source-status", "source-checkpoint"])
        self.assertEqual(self.agent._checkpoint(self.grant, self.state), verified)
        self.assertEqual(adapter.decode(self.saved.read_bytes()), expected)
        self.assertEqual(list(self.checkpoints.iterdir()), [self.saved])


if __name__ == "__main__":
    unittest.main()
