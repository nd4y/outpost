#!/usr/bin/env python3
"""Exercise the schedule adapter at its CLI boundary using private fixtures."""
import base64
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter


def encoded(value, length=32):
    return base64.b64encode(bytes([value]) * length).decode()


def signed(fields):
    return base64.b64encode(json.dumps(fields, separators=(",", ":")).encode()).decode()


def write(path, document):
    path.write_bytes(json.dumps(document, separators=(",", ":")).encode())
    path.chmod(0o600)
    return path


def prepare_limit(agent, limit):
    bootstrap = adapter.decode(agent.profile.read_bytes())
    bootstrap["profile"]["maxSourceBytes"] = limit
    write(agent.profile, bootstrap)


class SourceScheduleAgentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        source, runtime, checkpoints = root / "tree", root / "volume" / "runtime", root / "checkpoints"
        for directory in (source, runtime / "state", checkpoints):
            directory.mkdir(mode=0o700, parents=True)
        self.schedule = runtime / "state" / "schedule.json"
        self.checkpoints = checkpoints
        self.now = int(time.time()) - 10
        self.domain, self.profile, self.receiver = "a" * 64, "b" * 64, "c" * 64
        self.operation, self.generation = "d" * 64, "e" * 64
        self.pass_id = "f" * 64
        self.grant = dict(format="outpost-ingress-authority-1", profile=self.profile, tenant="1" * 64,
                          source="2" * 64, ingress=self.receiver, revision=1, maxBytes=1 << 20, maxObjects=10,
                          notBefore=self.now - 200, expiresUnix=self.now + 3600, signature=encoded(1, 64),
                          trust=dict(epoch=1, domain=self.domain, repository="3" * 64,
                                     writer=encoded(2), maintenance=encoded(3)))
        auth = write(root / "authority.json", self.grant)
        stub = str(write(root / "private", {}))
        local = dict(format="outpost-bootstrap-2", credentialFiles={}, directory=str(runtime),
                     node=self.grant["source"], ownerPublicKey=encoded(4), privateKeyFile=stub,
                     certificateFile=stub, caFile=stub, volume=dict(format="outpost-volume-1",
                                                                  scope=self.grant["source"], root=str(runtime.parent)))
        profile = dict(id=self.profile, origin="4" * 64, consistency="best-effort", minimumCopies=1,
                       copyTargets=[self.receiver], maxSourceBytes=1 << 20,
                       selection=dict(entryLimit=100, domains={self.domain: True},
                                      rules=[dict(prefix=".", domain=self.domain)]))
        bootstrap = dict(format="outpost-source-agent-1", endpoint="https://receiver.invalid", profile=profile,
                         tree=dict(format="outpost-best-effort-tree-1", origin=profile["origin"], path=str(source)),
                         limits=dict(capacity=16 << 20, reserve=1 << 20, spool=4 << 20, telemetry=65536),
                         authorityFile=str(auth), dataKeyFile=stub, writerKeyFile=stub, local=local)
        self.agent = adapter.Agent(Path(sys.executable).resolve(), write(root / "source.json", bootstrap), checkpoints)
        self.agent.revision = "a" * 40
        self.config = dict(format="outpost-source-schedule-1", revision=1, enabled=True,
                           intervalSeconds=900, retrySeconds=60, attemptSeconds=600, startUnix=self.now)
        self.status = dict(format="outpost-source-schedule-state-1", profile=self.profile, config=self.config,
                           nextUnix=self.now, attempts=0, lastSequence=0, phase="READY", updatedUnix=self.now)
        self.state = dict(format="outpost-source-agent-1", profile=self.profile, sequence=0, phase="IDLE")
        self.changes = []
        self.after_pass = None
        self.commands = []
        self.failure = None
        patch = mock.patch.object(adapter.subprocess, "run", side_effect=self.cli)
        patch.start()
        self.addCleanup(patch.stop)

    def cli(self, argv, **kwargs):
        if argv == [self.agent.op, "help"]:
            result = getattr(self, "help_result", dict(format="outpost-cli-1",
                                                       scheduleProgress="outpost-source-progress-1"))
            return SimpleNamespace(stdout=json.dumps(dict(format="outpost-cli-1", revision=self.agent.revision,
                                                          result=result)).encode())
        op, command, bootstrap, path, *args = argv
        self.assertEqual((op, bootstrap, path), (self.agent.op, "--bootstrap", self.agent.profile))
        self.commands.append(command)
        if command == self.failure:
            raise OSError("private path")
        if command == "source-status":
            self.assertEqual(args, ["--primary-ingress-readback"])
            result = self.state
        elif command == "source-checkpoint":
            self.assertEqual(args[0], "--output")
            self.assertFalse(args[1].exists())
            write(args[1], self.checkpoint)
            result = self.state
        elif command == "source-schedule-status":
            self.assertTrue(self.schedule.is_file())
            result = self.status
        elif command in ("source-schedule-policy-preview", "source-schedule-policy-apply",
                         "source-schedule-assignment", "source-schedule-review", "source-schedule-refuse"):
            flag, file = args
            self.assertEqual((flag, file.parent, kwargs["env"]), ("--input", self.checkpoints, {}))
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.changes.append((command, adapter.decode(file.read_bytes())))
            result = self.policy_reply()
        elif command in ("source-schedule-set", "source-schedule-pass"):
            flag, file = args
            self.assertEqual((flag, file.parent), ("--input", self.checkpoints))
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            document = adapter.decode(file.read_bytes())
            self.changes.append((command, document, kwargs["timeout"]))
            if command == "source-schedule-set":
                self.status = dict(self.status, config=document, phase="READY" if document["enabled"] else "PAUSED")
            elif self.after_pass:
                self.after_pass()
            result = self.status
            write(self.schedule, self.status)
        else:
            self.fail(command)
        return SimpleNamespace(stdout=json.dumps(dict(format="outpost-cli-1", revision=self.agent.revision,
                                                      result=result)).encode())

    def completed(self):
        self.state.update(sequence=1, generation=self.generation, operation=self.operation, phase="COMPLETE",
                          receiver=self.receiver, milestones=dict(firstReplicaVerifiedUnix=self.now,
                                                                  replicas=[dict(target=self.receiver, verifiedUnix=self.now)]))
        self.state.pop("pending", None)
        self.checkpoint = dict(format="outpost-source-job-1", profile=self.profile, domain=self.domain,
                               repository=self.grant["trust"]["repository"], epoch=1, sequence=1,
                               generation=self.generation, operation=self.operation, view=self.operation,
                               receipt=dict(operation=self.operation, generation=self.generation, ingress=self.receiver,
                                            domain=self.domain, tenant=self.grant["tenant"], verifiedAt=self.now),
                               copies=[dict(target=self.receiver, generation=self.generation,
                                            verification="ciphertext-readback", observedUnix=self.now)],
                               signature=encoded(5, 64))

    def test_observe_assignment_is_private_and_bound_to_the_paused_schedule(self):
        policy = write(self.checkpoints.parent / "policy.json", dict(node=self.receiver))
        service = "9" * 64
        self.agent.schedule_owned = True
        config = dict(self.config, revision=3, enabled=False, startUnix=self.now + 900,
                      assignmentService=service, assignmentPolicy=hashlib.sha256(policy.read_bytes()).hexdigest(),
                      assignmentDigest="7" * 64, assignmentRevision=1, assignmentAppliedUnix=self.now,
                      assignmentUntilUnix=self.now + 3600)
        now = self.now + 10
        value = dict(format="outpost-source-observation-1", tenant=self.grant["tenant"], node=self.receiver,
                     domain=self.domain, source=self.grant["source"], profile=self.profile, operationId=self.operation,
                     revision=1, orderDigest=config["assignmentDigest"], localRevision=3, observedUnix=now,
                     updatedUnix=self.now, enabled=False, hold=True, blocked=False, phase="PAUSED",
                     nextUnix=config["startUnix"], lastSequence=0, attempts=0, signature=encoded(3, 64))

        # A local hold may preserve an existing retry deadline.
        with mock.patch("time.time", return_value=now):
            for enable, phase in ((False, "PAUSED"), (True, "READY")):
                pending = dict(self.status, config=dict(config, enabled=enable), phase=phase, attempts=1,
                               retryUnix=now + 50, nextUnix=now + 50)
                self.assertEqual(adapter.schedule_result(pending, self.profile), pending)
                for change in (dict(attempts=0), dict(nextUnix=now + 49),
                               dict(config=dict(self.config, enabled=enable))):
                    with self.assertRaises(ValueError):
                        adapter.schedule_result(dict(pending, **change), self.profile)
            sample = dict(value, attempts=1, retryUnix=now + 50)
            keys = list(value)
            keys.insert(keys.index("nextUnix") + 1, "retryUnix")
            sample = {k: sample[k] for k in keys}
            self.assertEqual(adapter.observation_data(signed(sample), self.grant), sample)

        result = dict(format="outpost-source-observation-result-1", document=signed(value))

        def sign(argv, **kwargs):
            file = argv[-1]
            self.assertEqual(argv[:-1], [self.agent.op, "source-schedule-observe", "--bootstrap",
                                         self.agent.profile, "--input"])
            self.assertEqual((kwargs["env"], kwargs["timeout"]), ({}, 10))
            self.assertEqual((file.parent, stat.S_IMODE(file.stat().st_mode)), (self.checkpoints, 0o600))
            self.assertEqual(adapter.decode(file.read_bytes()),
                             dict(format="outpost-source-observation-input-1", service=service,
                                  configurationFile=str(policy), minimumMinutes=15, expected=config,
                                  hold=True, blocked=False))
            return SimpleNamespace(stdout=json.dumps(dict(format="outpost-cli-1", revision=self.agent.revision,
                                                          result=result)).encode())

        with mock.patch("source_control.POLICY", policy), mock.patch("time.time", return_value=now), \
                mock.patch.object(adapter.subprocess, "run", side_effect=sign) as cli:
            observe = self.agent.observe_assignment
            self.assertEqual(observe(config, service, 15, True, False), result["document"])
            self.assertFalse(cli.call_args.args[0][-1].exists())
            self.agent.policy_file = policy
            with mock.patch("source_control.POLICY", policy.with_name("unused.json")):
                self.assertEqual(observe(config, service, 15, True, False), result["document"])
            for change in (dict(orderDigest="0" * 64), dict(source=self.profile), dict(revision=True),
                           dict(localRevision=2), dict(hold=False), dict(blocked=True), dict(phase="RUNNING"),
                           dict(observedUnix=now - 1), dict(observedUnix=now + 1), dict(updatedUnix=self.now - 1),
                           dict(errorCode="private"), dict(path="private")):
                result["document"] = signed(dict(value, **change))
                with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                    observe(config, service, 15, True, False)
            before = cli.call_count
            for invalid in (dict(enabled=True), dict(assignmentUntilUnix=now), dict(assignmentService="e" * 64)):
                with self.assertRaises(RuntimeError):
                    observe(dict(config, **invalid), service, 15, True, False)
            write(policy, dict(node="8" * 64))
            with self.assertRaises(RuntimeError):
                observe(config, service, 15, True, False)
            self.assertEqual(cli.call_count, before)
            self.assertFalse(list(self.checkpoints.iterdir()))

    def policy_fixture(self):
        self.agent.schedule_owned = True
        root = self.checkpoints.parent
        policy = dict(node=self.receiver, ingress=[self.grant], revision=1, notBefore=self.now - 100,
                      expiresUnix=self.now + 3600, domains=[dict(trust=self.grant["trust"])])
        self.previous = write(root / "previous.json", policy)
        self.candidate = write(root / "candidate.json", dict(policy, revision=3))
        self.agent.policy_file = self.previous
        previous = hashlib.sha256(self.previous.read_bytes()).hexdigest()
        digest = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        service = "9" * 64
        expected = dict(self.config, revision=4, enabled=False, startUnix=self.now + 900,
                        assignmentService=service, assignmentPolicy=previous, assignmentDigest="7" * 64,
                        assignmentRevision=2, assignmentAppliedUnix=self.now, assignmentUntilUnix=self.now + 3600)
        self.status.update(config=expected, phase="PAUSED", nextUnix=expected["startUnix"],
                           attempts=2, passID=self.pass_id, lastSequence=1, lastGeneration=self.generation,
                           lastCompletedUnix=self.now - 1)
        write(self.schedule, self.status)
        scope = dict(tenant=self.grant["tenant"], node=self.receiver, domain=self.domain, source=self.grant["source"],
                     profile=self.profile, operationId=self.operation, revision=5)
        self.order = dict(scope, format="outpost-source-assignment-1", service=service, publicKey=encoded(4),
                          configurationDigest=digest, actor="8" * 64, enabled=False, intervalMinutes=30,
                          issuedUnix=self.now + 1, expiresUnix=self.now + 1800, signature=encoded(4, 64))
        document = signed(self.order)
        order_digest = hashlib.sha256(base64.b64decode(document)).hexdigest()
        self.args = (self.candidate, document, expected, service, 15)
        self.request = dict(format="outpost-source-policy-review-input-1", service=service,
                            previousFile=str(self.previous), configurationFile=str(self.candidate),
                            minimumMinutes=15, document=document, expected=expected)
        self.preview = dict(format="outpost-source-policy-review-1", previousDigest=previous,
                            configurationDigest=digest, previousRevision=1, configurationRevision=3,
                            orderDigest=order_digest, operationId=self.operation, revision=5,
                            expiresUnix=self.order["expiresUnix"], approval="6" * 64)
        applied = self.now + 2
        config = dict(expected, revision=5, intervalSeconds=1800, startUnix=applied + 1800,
                      assignmentPolicy=digest, assignmentDigest=order_digest, assignmentRevision=5,
                      assignmentAppliedUnix=applied, assignmentUntilUnix=self.order["expiresUnix"])
        self.installed = dict(self.status, config=config, nextUnix=config["startUnix"], updatedUnix=applied)
        self.receipt = dict(scope, format="outpost-source-assignment-receipt-1", orderDigest=order_digest,
                            localRevision=5, appliedUnix=applied, signature=encoded(5, 64))
        self.result = dict(format="outpost-source-assignment-result-1", status=self.installed,
                           receipt=signed(self.receipt))
        self.policy_reply = lambda: self.preview

    def test_policy_review_private_input_and_paused_apply_replay(self):
        self.policy_fixture()
        before = self.schedule.read_bytes()
        self.agent.policy_file = None
        with mock.patch("source_control.POLICY", self.previous):
            self.assertEqual(self.agent.review_policy(*self.args), self.preview)
        self.assertIsNone(self.agent.policy_file)
        self.assertEqual(before, self.schedule.read_bytes())
        self.agent.policy_file = self.previous
        approval = self.preview["approval"]

        def commit():
            self.status = self.installed
            write(self.schedule, self.status)
            return self.result

        self.policy_reply = commit
        for _ in range(2):
            self.assertEqual(self.agent.apply_policy(*self.args, approval), (self.installed, self.result["receipt"]))
            self.assertEqual(self.agent.policy_file, self.previous)
        self.assertEqual(self.changes, [("source-schedule-policy-preview", self.request)] +
                         [("source-schedule-policy-apply", dict(self.request, approval=approval))] * 2)
        self.assertEqual(list(self.checkpoints.iterdir()), [])
        self.agent.policy_file = self.candidate
        request, *_ = self.agent._assignment_input(self.args[1], self.installed["config"], self.args[3], 15)
        self.assertEqual(request["configurationFile"], str(self.candidate))

    def test_policy_review_refuses_wrong_binding_or_unpaused_order_before_preview(self):
        self.policy_fixture()
        path, document, expected, service, minimum = self.args
        review = self.agent.review_policy
        for patch in (dict(enabled=True), dict(revision=2), dict(tenant=self.domain), dict(profile=self.domain),
                      dict(node=self.domain), dict(source=self.domain), dict(domain=self.profile),
                      dict(service=self.profile), dict(configurationDigest=self.domain),
                      dict(expiresUnix=self.now + 3601), dict(issuedUnix=self.now + 100)):
            with self.subTest(patch=patch), self.assertRaises(RuntimeError):
                review(path, signed(dict(self.order, **patch)), expected, service, minimum)
        for patch in (dict(enabled=True), dict(assignmentPolicy=self.domain), dict(assignmentService=self.domain)):
            with self.assertRaises(RuntimeError):
                review(path, document, dict(expected, **patch), service, minimum)
        for invalid in ("", "A" * 64, None, "a" * 63):
            with self.assertRaises(RuntimeError):
                self.agent.apply_policy(*self.args, invalid)
        with self.assertRaises(RuntimeError):
            review(path, document, expected, service, 31)
        with self.assertRaises(RuntimeError):
            review(path, "", expected, service, minimum)
        with self.assertRaises(RuntimeError):
            review(self.previous, document, expected, service, minimum)
        candidate = adapter.decode(path.read_bytes())
        for patch in (dict(revision=1), dict(revision=1 << 53), dict(notBefore=self.now - 101),
                      dict(node=self.profile), dict(ingress=[]), dict(domains=[])):
            write(path, dict(candidate, **patch))
            new_order = dict(self.order, configurationDigest=hashlib.sha256(path.read_bytes()).hexdigest())
            with self.subTest(patch=patch), self.assertRaises(RuntimeError):
                review(path, signed(new_order), expected, service, minimum)
        path.unlink()
        with self.assertRaises(RuntimeError):
            review(*self.args)
        self.assertFalse(self.commands)

    def test_policy_review_rechecks_preview_fields_files_and_status(self):
        self.policy_fixture()
        for patch in (dict(previousDigest=self.domain), dict(configurationDigest=self.domain),
                      dict(previousRevision=True), dict(configurationRevision=2), dict(orderDigest=self.domain),
                      dict(operationId=self.profile), dict(revision=3), dict(expiresUnix=self.now + 300),
                      dict(approval="bad"), dict(path="private")):
            self.policy_reply = lambda: dict(self.preview, **patch)
            with self.subTest(patch=patch), self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                self.agent.review_policy(*self.args)
        for path in (self.previous, self.candidate):
            original = path.read_bytes()

            def change_file():
                path.write_bytes(original + b" ")
                return self.preview

            self.policy_reply = change_file
            with self.assertRaises(RuntimeError):
                self.agent.review_policy(*self.args)
            path.write_bytes(original)

        def change_status():
            self.status.update(attempts=3)
            return self.preview

        self.policy_reply = change_status
        with self.assertRaises(RuntimeError):
            self.agent.review_policy(*self.args)
        self.assertEqual(self.agent.policy_file, self.previous)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_policy_apply_checks_receipt_and_durable_readback(self):
        self.policy_fixture()
        approval = self.preview["approval"]
        self.policy_reply = lambda: self.result
        with self.assertRaises(RuntimeError):
            self.agent.apply_policy(*self.args, approval)
        self.status = self.installed
        self.policy_reply = lambda: dict(self.result, status=dict(self.installed, attempts=3))
        with self.assertRaises(RuntimeError):
            self.agent.apply_policy(*self.args, approval)
        for patch in (dict(localRevision=4), dict(orderDigest=self.domain), dict(operationId=self.profile),
                      dict(domain=self.profile), dict(source=self.domain), dict(revision=2)):
            self.policy_reply = lambda: dict(self.result, receipt=signed(dict(self.receipt, **patch)))
            with self.subTest(patch=patch), self.assertRaises(RuntimeError):
                self.agent.apply_policy(*self.args, approval)
        self.failure = "source-schedule-policy-apply"
        with self.assertRaises(RuntimeError):
            self.agent.apply_policy(*self.args, approval)
        self.assertEqual(self.agent.policy_file, self.previous)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_schedule_owned_is_explicit_and_never_part_of_manual_capture(self):
        self.assertEqual(self.agent.validate(), 1 << 20)
        write(self.schedule, dict(self.status, phase="PAUSED", config=dict(self.config, enabled=False)))
        for action in (self.agent.validate, self.agent.schedule_status, lambda: self.agent.capture(0),
                       lambda: self.agent.set_schedule(self.config), lambda: self.agent.schedule_head(0, "")):
            with self.assertRaises(RuntimeError):
                action()
        self.agent.schedule_owned = True
        with self.assertRaises(RuntimeError):
            self.agent.capture(0)
        self.assertEqual(self.commands, [])

    def test_schedule_absence_is_distinct_from_an_invalid_or_unreadable_schedule(self):
        self.agent.schedule_owned = True
        self.assertIsNone(self.agent.schedule_status())
        self.schedule.symlink_to(self.schedule.parent / "missing")
        with self.assertRaises(RuntimeError):
            self.agent.schedule_status()
        self.schedule.unlink()
        self.schedule.parent.rmdir()
        with self.assertRaises(RuntimeError):
            self.agent.schedule_status()
        self.schedule.parent.mkdir(mode=0o700)
        write(self.schedule, self.status)
        self.failure = "source-schedule-status"
        with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
            self.agent.schedule_status()

    def test_validate_config_and_reject_relay_or_foreign_state(self):
        self.agent.schedule_owned = True
        for change in (dict(revision=0), dict(revision=True), dict(revision=1 << 53), dict(enabled=1),
                       dict(intervalSeconds=899), dict(intervalSeconds=901), dict(intervalSeconds=31536060),
                       dict(retrySeconds=61), dict(attemptSeconds=601), dict(startUnix=0), dict(startUnix=1.5),
                       dict(relayAuthorityFile="/other"), dict(relayAuthoritySHA256="a" * 64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                adapter.validate_schedule_config(dict(self.config, **change))
        adapter.validate_schedule_config(dict(self.config, revision=(1 << 53) - 1, intervalSeconds=31536000))
        write(self.schedule, self.status)
        valid = self.status
        for change in (dict(profile="0" * 64), dict(lastSequence=1), dict(phase="PAUSED"), dict(attempts=True),
                       dict(operation="bad"), dict(passID=""), dict(passID="A" * 64), dict(passID=None),
                       dict(phase="RETRY_WAIT", retryUnix=self.now, errorCode="UNKNOWN"),
                       dict(config=dict(self.config, relayAuthorityFile="/other"))):
            self.status = dict(valid, **change)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.agent.schedule_status()
        self.assertEqual(self.changes, [])

    def test_extended_attempt_requires_large_profile_and_whole_minutes(self):
        self.agent.schedule_owned = True
        prepare_limit(self.agent, 64 << 20)
        for seconds in (True, 540, 600.0, 601, 86399, 86460, "1200"):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                adapter.validate_schedule_config(dict(self.config, attemptSeconds=seconds))
        large = dict(self.config, attemptSeconds=660)
        with self.assertRaises(RuntimeError):
            self.agent.set_schedule(large)
        self.status["config"] = large
        write(self.schedule, self.status)
        with self.assertRaises(RuntimeError):
            self.agent.schedule_status()
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(large, self.agent.schedule_head(0, ""), pass_id=self.pass_id)
        self.assertEqual(self.changes, [])
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_default_pass_carries_absolute_policy_cutoff_only_in_the_pass(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        now = self.now + 12
        with mock.patch.object(adapter.time, "time", return_value=now):
            for cutoff in (now + 45, now + 800, self.grant["expiresUnix"] + 20):
                self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, deadline_unix=cutoff)
                command, doc, timeout = self.changes[-1]
                end = min(cutoff, self.grant["expiresUnix"])
                self.assertEqual(command, "source-schedule-pass")
                self.assertEqual(timeout, min(660, end - now + 60))
                self.assertEqual(doc["deadlineUnix"], end)
                self.assertEqual(doc["config"], self.config)
                self.assertNotIn("deadlineUnix", self.config)
                self.assertEqual(doc["passID"], self.pass_id)
            before = len(self.changes)
            for bad in (now, now - 1, True, 1.0, -1, 1 << 41):
                with self.assertRaises(RuntimeError):
                    self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, deadline_unix=bad)
            self.assertEqual(len(self.changes), before)
        self.assertFalse(list(self.checkpoints.iterdir()))

    def test_expiry_during_progress_handshake_never_starts_either_child(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        now = self.now + 11
        call = self.agent._call
        end = now + 4
        with mock.patch.object(adapter.time, "time", return_value=now) as clock, \
                mock.patch.object(adapter.subprocess, "Popen") as popen:
            def slow_help(command, *args, **kwargs):
                reply = call(command, *args, **kwargs)
                if command == "help":
                    clock.return_value = end
                return reply

            for mode in ({}, dict(scheduleProgress="outpost-source-progress-1")):
                self.help_result = dict(format="outpost-cli-1", **mode)
                clock.return_value = now
                with mock.patch.object(self.agent, "_call", side_effect=slow_help), self.assertRaises(RuntimeError):
                    self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, deadline_unix=end,
                                             progress=mock.Mock())
                popen.assert_not_called()
                self.assertNotIn("source-schedule-pass", self.commands)
                self.assertFalse(list(self.checkpoints.iterdir()))

    def test_extended_pass_uses_verified_attempt_and_earliest_deadline(self):
        self.agent.schedule_owned = True
        prepare_limit(self.agent, (64 << 20) + 1)
        now = self.now + 10
        with mock.patch.object(adapter.time, "time", return_value=now):
            head = self.agent.schedule_head(0, "")
            config = dict(self.config, attemptSeconds=1200)
            self.agent.set_schedule(config)
            self.assertEqual(self.changes[-1], ("source-schedule-set", config, 60))
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(dict(config, attemptSeconds=1800), head, pass_id=self.pass_id)
            self.assertEqual(len(self.changes), 1)
            full = dict(config, revision=2, attemptSeconds=86400)
            managed = dict(full, revision=3, assignmentService="5" * 64, assignmentPolicy="6" * 64,
                           assignmentDigest="7" * 64, assignmentRevision=1, assignmentAppliedUnix=self.now,
                           assignmentUntilUnix=now + 720, startUnix=self.now + 900)
            for plan, cutoff, timeout in ((config, 0, 1260), (full, 0, self.grant["expiresUnix"] - now + 60),
                                          (managed, 0, 780), (managed, now + 500, 560),
                                          (full, now + 300, 360), (self.config, 0, 660)):
                self.status["config"] = plan
                write(self.schedule, self.status)
                self.agent.schedule_pass(plan, head, pass_id=self.pass_id, deadline_unix=cutoff)
                command, request, actual = self.changes[-1]
                self.assertEqual((command, request["config"], actual), ("source-schedule-pass", plan, timeout))
                self.assertEqual(request.get("deadlineUnix", 0), cutoff)
                self.assertNotIn("deadlineUnix", request["config"])
            count = len(self.changes)
            for bad, cutoff in ((full, now), (managed, True), (dict(managed, assignmentUntilUnix=now), 0)):
                self.status["config"] = bad
                write(self.schedule, self.status)
                with self.assertRaises(RuntimeError):
                    self.agent.schedule_pass(bad, head, pass_id=self.pass_id, deadline_unix=cutoff)
            self.assertEqual(len(self.changes), count)
            paused = dict(managed, enabled=False, assignmentUntilUnix=now)
            self.assertEqual(adapter.schedule_timeout(paused, self.grant, 0), 60)

    def refusal_fixture(self):
        self.policy_fixture()
        expected, service = self.args[2:4]
        self.order.update(configurationDigest=expected["assignmentPolicy"], intervalMinutes=15)
        document = signed(self.order)
        self.refusal = {k: self.order[k] for k in ("tenant", "node", "domain", "source", "profile",
                                                 "operationId", "revision")}
        self.refusal.update(format="outpost-source-assignment-refusal-1", minimumMinutes=30,
                            orderDigest=hashlib.sha256(base64.b64decode(document)).hexdigest(),
                            signature=encoded(7, 64), reason="INTERVAL_BELOW_LOCAL_MINIMUM")
        self.policy_reply = lambda: dict(format="outpost-source-assignment-refusal-result-1",
                                         document=signed(self.refusal))
        return document, expected, service, 30

    def test_refusal_uses_private_signer_for_only_a_new_interval_violation(self):
        args = self.refusal_fixture()
        before = self.schedule.read_bytes()
        self.assertEqual(self.agent.refuse_assignment(*args), signed(self.refusal))
        self.assertEqual(self.changes, [("source-schedule-refuse", dict(
            format="outpost-source-assignment-input-1", service=args[2], minimumMinutes=30,
            configurationFile=str(self.previous), document=args[0], expected=args[1]))])
        self.assertEqual(self.schedule.read_bytes(), before)
        for changes in (dict(intervalMinutes=30), dict(intervalMinutes=31), dict(revision=2),
                        dict(tenant="0" * 64), dict(node="5" * 64), dict(configurationDigest="1" * 64),
                        dict(expiresUnix=self.now + 3), dict(source="4" * 64)):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                self.agent.refuse_assignment(signed(dict(self.order, **changes)), *args[1:])
        for call in (self.agent.review_assignment, self.agent.apply_assignment):
            with self.assertRaises(RuntimeError):
                call(*args)
        self.assertEqual(len(self.changes), 1)
        self.assertEqual(self.schedule.read_bytes(), before)

    def test_refusal_rejects_mismatched_signer_scope_and_drift_before_delivery(self):
        args = self.refusal_fixture()
        for change in (dict(orderDigest="0" * 64), dict(operationId="0" * 64), dict(revision=4),
                       dict(minimumMinutes=31), dict(profile="2" * 64), dict(signature=encoded(3)),
                       dict(reason="OTHER"), dict(extra="untrusted")):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.policy_reply = lambda: dict(format="outpost-source-assignment-refusal-result-1",
                                                 document=signed(dict(self.refusal, **change)))
                self.agent.refuse_assignment(*args)

        def drift():
            self.previous.write_bytes(self.candidate.read_bytes())
            return dict(format="outpost-source-assignment-refusal-result-1", document=signed(self.refusal))

        self.policy_reply = drift
        with self.assertRaises(RuntimeError):
            self.agent.refuse_assignment(*args)

    def test_start_on_admission_requires_explicit_v2_and_matching_config(self):
        self.policy_fixture()
        self.agent.policy_file = self.candidate
        expected, service = self.args[2:4]
        ordinary = dict(self.order, enabled=True)
        immediate = dict(ordinary, format="outpost-source-assignment-2", startNow=True)
        for malformed in (dict(ordinary, startNow=True), dict(ordinary, startNow=False),
                          dict(ordinary, format="outpost-source-assignment-2"),
                          dict(immediate, startNow=False), dict(immediate, startNow=1),
                          dict(immediate, enabled=False)):
            for call in (self.agent.review_assignment, self.agent.apply_assignment):
                with self.subTest(order=malformed, call=call.__name__), self.assertRaises(RuntimeError):
                    call(signed(malformed), expected, service, 15)
        self.assertEqual(self.changes, [])

        document = signed(immediate)
        digest = hashlib.sha256(base64.b64decode(document)).hexdigest()
        self.policy_reply = lambda: dict(format="outpost-source-assignment-review-1", orderDigest=digest,
                                         configurationDigest=immediate["configurationDigest"],
                                         revision=immediate["revision"])
        self.assertEqual(self.agent.review_assignment(document, expected, service, 15), immediate["revision"])
        # Review is allowed while held, installation requires explicit local permission.
        with self.assertRaises(RuntimeError):
            self.agent.apply_assignment(document, expected, service, 15)
        with self.assertRaises(RuntimeError):
            self.agent.apply_assignment(document, expected, service, 15, allow_immediate=1)
        self.assertEqual(self.status["config"], expected)
        self.assertEqual(self.changes[-1][1]["document"], document)
        with self.assertRaises(RuntimeError):
            self.agent.review_assignment(signed(dict(immediate, expiresUnix=self.now + 3)), expected, service, 15)
        self.assertEqual(len(self.changes), 1)

        applied = self.installed["config"]["assignmentAppliedUnix"]
        delayed = dict(self.installed["config"], enabled=True)
        early = dict(delayed, assignmentStartNow=True, startUnix=applied)
        for order, candidate, accepted in (
                (immediate, early, True),
                (ordinary, delayed, True),
                (immediate, delayed, False),
                (ordinary, early, False),
                (immediate, dict(early, assignmentStartNow=False), False),
                (immediate, dict(early, startUnix=delayed["startUnix"]), False)):
            with self.subTest(order=order["format"], config=candidate):
                document = signed(order)
                digest = hashlib.sha256(base64.b64decode(document)).hexdigest()
                config = dict(candidate, assignmentDigest=digest)
                self.status = dict(self.installed, config=config, phase="READY", nextUnix=config["startUnix"])
                receipt = signed(dict(self.receipt, orderDigest=digest))
                self.policy_reply = lambda: dict(self.result, status=self.status, receipt=receipt)
                kwargs = {"allow_immediate": True} if order is immediate else {}
                if accepted:
                    self.assertEqual(self.agent.apply_assignment(document, expected, service, 15, **kwargs),
                                     (self.status, receipt))
                else:
                    with self.assertRaises(RuntimeError):
                        self.agent.apply_assignment(document, expected, service, 15, **kwargs)
                self.assertEqual(self.changes[-1][1]["document"], document)
                self.assertEqual("allowImmediate" in self.changes[-1][1], order is immediate)

    def test_assignment_and_policy_replay_preserve_local_attempt(self):
        prepare_limit(self.agent, 65 << 20)
        self.policy_fixture()
        self.args[2]["attemptSeconds"] = 1200
        self.status = self.installed
        self.policy_reply = lambda: self.result
        approval = self.preview["approval"]
        with self.assertRaises(RuntimeError):
            self.agent.apply_policy(*self.args, approval)
        self.assertNotIn("source-schedule-policy-apply", self.commands)
        self.agent.policy_file = self.candidate
        local = dict(self.config, revision=4, enabled=False, attemptSeconds=1200)
        args = (self.args[1], local, self.args[3], 15)
        with self.assertRaises(RuntimeError):
            self.agent.apply_assignment(*args)
        self.installed["config"]["attemptSeconds"] = 1200
        self.assertEqual(self.agent.apply_assignment(*args), (self.installed, self.result["receipt"]))
        self.agent.policy_file = self.previous
        self.assertEqual(self.agent.apply_policy(*self.args, approval), (self.installed, self.result["receipt"]))

    def test_initial_pass_and_set_use_private_inputs_and_explicit_zero(self):
        self.agent.schedule_owned = True
        head = self.agent.schedule_head(0, "")
        self.assertEqual(head, dict(sequence=0, generation="", phase="IDLE", operation="", completedUnix=0))
        self.assertEqual(self.agent.set_schedule(self.config), self.status)
        self.assertEqual(self.agent.schedule_pass(self.config, head, pass_id=self.pass_id), self.status)
        self.assertEqual(self.changes, [
            ("source-schedule-set", self.config, 60),
            ("source-schedule-pass", dict(format="outpost-source-schedule-pass-1", profile=self.profile,
                                          config=self.config, sequence=0, generation="", passID=self.pass_id), 660)])
        disabled = dict(self.config, revision=2, enabled=False)
        self.assertEqual(self.agent.set_schedule(disabled)["phase"], "PAUSED")
        for config in (disabled, self.config):
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(config, head, pass_id=self.pass_id)
        self.assertEqual(len(self.changes), 3)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_pass_requires_an_explicit_identifier_before_cli_access(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        self.commands.clear()
        for options in ({}, dict(pass_id=""), dict(pass_id=None), dict(pass_id="0" * 63),
                        dict(pass_id="F" * 64), dict(pass_id=True)):
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                self.agent.schedule_pass(self.config, head, **options)
        self.assertEqual(self.commands, [])

    def test_legacy_cli_falls_back_before_capture_but_unknown_schemas_refuse(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        self.help_result = dict(format="outpost-cli-1", sourceProgress="outpost-source-progress-1")
        observer = mock.Mock()
        with mock.patch.object(adapter, "observed_pass") as spawn:
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=observer)
            self.assertEqual(self.commands.count("source-schedule-pass"), 1)
            self.help_result["scheduleProgress"] = "unknown"
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=observer)
            self.assertEqual(self.commands.count("source-schedule-pass"), 1)
        spawn.assert_not_called()
        observer.assert_not_called()

    def test_schedule_pass_progress_is_filtered_and_private_to_each_child(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        channels = []
        pair = socket.socketpair

        def channel(*args):
            sockets = pair(*args)
            channels.append(sockets)
            return sockets

        for count in (1, 2):
            expected = dict(phase="CAPTURING", completedFiles=0, totalFiles=1, observedUnix=self.now,
                            currentFileBytes=count, currentFileSize=8)
            sample = dict(expected, format="outpost-source-progress-1")
            seen = []
            read, write_fd = os.pipe()
            with os.fdopen(read, "rb") as stdout, os.fdopen(write_fd, "wb") as sink:
                child = mock.MagicMock(stdout=stdout, returncode=None)
                child.__enter__.return_value = child
                child.poll.side_effect = lambda: child.returncode

                def launch(argv, **kwargs):
                    fd, = kwargs["pass_fds"]
                    self.assertEqual(argv[-2:], ["--capture-progress-fd", str(fd)])
                    self.assertEqual(argv[1], "source-schedule-pass")
                    self.assertEqual((kwargs["env"], kwargs["stderr"]), ({}, adapter.subprocess.DEVNULL))
                    child.reply = self.cli(argv[:-2], timeout=660).stdout
                    with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                        sender.setblocking(False)
                        sender.send(json.dumps(dict(sample, path="private")).encode())
                        sender.send(json.dumps(dict(sample, operation=self.operation)).encode())
                        sender.send(json.dumps(sample).encode().ljust(257))
                        sender.send(json.dumps(sample).encode())
                    return child

                def observe(value):
                    seen.append(value)
                    sink.write(child.reply)
                    sink.close()
                    child.returncode = 0
                    if count == 1:
                        raise RuntimeError("private display diagnostic")

                with mock.patch.object(adapter.socket, "socketpair", side_effect=channel), \
                        mock.patch.object(adapter.subprocess, "Popen", side_effect=launch) as popen, \
                        mock.patch.object(adapter.time, "monotonic", side_effect=[0] * 16 + [661]):
                    result = self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=observe)
                self.assertEqual(result, self.status)
                self.assertEqual(seen, [expected])
                self.assertEqual(len(channels), count)
                self.assertTrue(all(sock.fileno() == -1 for sock in channels[-1]))
                popen.assert_called_once()
                child.terminate.assert_not_called()
                child.kill.assert_not_called()
                child.wait.assert_called_once_with()
        self.assertEqual(len(self.changes), 2)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_schedule_pass_progress_preserves_timeout_without_manual_stop(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=True)
        child = mock.MagicMock()
        child.__enter__.return_value = child
        child.poll.return_value = None
        observe = mock.Mock()
        with mock.patch.object(adapter.subprocess, "Popen", return_value=child) as popen, \
                mock.patch.object(adapter.selectors, "DefaultSelector") as selector, \
                mock.patch.object(adapter.time, "monotonic", side_effect=[0, 600, 659, 660]):
            events = selector.return_value.__enter__.return_value
            events.select.return_value = []
            with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=observe)
            self.assertEqual(events.select.call_args_list, [mock.call(0.1)] * 2)
        popen.assert_called_once()
        observe.assert_not_called()
        child.terminate.assert_not_called()
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with()
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_schedule_pass_complete_sample_cannot_replace_durable_status(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        complete = dict(phase="COMPLETE", completedFiles=1, totalFiles=1, observedUnix=self.now)
        observe = mock.Mock()

        def inconsistent(argv, callback, timeout, *, end):
            self.assertEqual((timeout, end), (660, 0))
            callback(complete)
            reply = self.cli(argv, timeout=timeout)
            self.status.update(attempts=1, passID=self.pass_id)
            return reply.stdout

        with mock.patch.object(adapter, "observed_pass", side_effect=inconsistent), self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, progress=observe)
        observe.assert_called_once_with(complete)
        self.assertEqual(self.commands[-1], "source-schedule-status")
        self.assertEqual(len(self.changes), 1)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_no_progress_preserves_previous_pass_but_new_progress_must_match(self):
        self.agent.schedule_owned = True
        original = dict(self.status, passID="0" * 64, attempts=1)
        self.status = original.copy()
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        initial = self.state.copy()
        self.assertEqual(self.agent.schedule_pass(self.config, head, pass_id=self.pass_id), original)

        for progress in ("attempt", "completion", "head_only"):
            for marker in (None, "0" * 64, self.pass_id):
                with self.subTest(progress=progress, marker=marker):
                    self.status, self.state = original.copy(), initial.copy()
                    write(self.schedule, self.status)

                    def advance():
                        if progress == "attempt":
                            self.status["attempts"] += 1
                        else:
                            self.completed()
                            if progress == "completion":
                                self.status.update(lastSequence=1, lastGeneration=self.generation,
                                                   lastCompletedUnix=self.now)
                        if marker is None:
                            self.status.pop("passID")
                        else:
                            self.status["passID"] = marker

                    self.after_pass = advance
                    if marker == self.pass_id:
                        result = self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
                        self.assertEqual(result["passID"], self.pass_id)
                    else:
                        with self.assertRaises(RuntimeError):
                            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
                    self.assertEqual(self.changes[-1][1]["passID"], self.pass_id)
        self.assertEqual(len(self.changes), 10)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_pause_uses_only_schedule_control_and_accepts_a_late_commit(self):
        self.agent.schedule_owned = True
        self.status.update(phase="RUNNING", attempts=1, operation=self.operation)
        write(self.schedule, self.status)
        disabled = dict(self.config, revision=2, enabled=False)
        self.failure = "source-status"

        def commit_after_set(argv, **kwargs):
            result = self.cli(argv, **kwargs)
            if argv[1] == "source-schedule-set":
                self.status.update(lastSequence=1, lastGeneration=self.generation, lastCompletedUnix=self.now)
                self.status.pop("operation")
            return result

        with mock.patch.object(adapter.subprocess, "run", side_effect=commit_after_set):
            status = self.agent.set_schedule(disabled)
        self.assertEqual((status["config"], status["phase"], status["lastSequence"]), (disabled, "PAUSED", 1))
        self.assertEqual(self.commands, ["source-schedule-status", "source-schedule-set", "source-schedule-status"])

    def test_pause_rejects_another_profile_or_a_different_committed_plan(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        disabled = dict(self.config, revision=2, enabled=False)
        for change in (dict(profile="0" * 64), dict(config=dict(disabled, intervalSeconds=1200))):
            self.status.update(profile=self.profile, phase="READY", config=self.config)

            def race(argv, **kwargs):
                reply = self.cli(argv, **kwargs)
                if argv[1] == "source-schedule-set":
                    self.status.update(change)
                return reply

            with mock.patch.object(adapter.subprocess, "run", side_effect=race), self.assertRaises(RuntimeError):
                self.agent.set_schedule(disabled)
        self.assertNotIn("source-status", self.commands)
        self.assertEqual(len(self.changes), 2)

    def test_pending_requires_resumable_direct_operation_and_matches_the_pass(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        self.state.update(phase="PREPARING", operation=self.operation, receiver=self.receiver,
                          pending=dict(action="RESUME", intentExpiresUnix=self.now + 900))
        head = self.agent.schedule_head(0, "")
        for marker in ({}, {"passID": "0" * 64}):
            self.status.update(marker)
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        self.assertEqual(self.changes, [])
        self.status["passID"] = self.pass_id
        self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        self.assertEqual(self.changes[0][1]["passID"], self.pass_id)
        self.assertEqual(self.changes[0][1]["operation"], self.operation)
        self.state["phase"] = "ACTIVE"
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        head = self.agent.schedule_head(0, "")
        self.assertEqual(head["operation"], self.operation)
        valid = self.state
        for change in (dict(receiver="0" * 64), dict(receivers=[self.receiver]), dict(writerFence={}),
                       dict(pending=dict(action="RECONCILE_RECEIVER", intentExpiresUnix=self.now + 900)),
                       dict(pending=dict(action="RESUME", intentExpiresUnix=self.now)),
                       dict(phase="ABANDONED"), dict(primaryIngressReadback={})):
            self.state = dict(valid, **change)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "")
        self.assertEqual(len(self.changes), 1)

    def test_successor_requires_explicit_approval_even_for_pass_preflight(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")
        self.completed()
        for options in ({}, dict(allow_advance=False), dict(allow_advance=1), dict(allow_advance="yes")):
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "", **options)
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        self.assertNotIn("source-checkpoint", self.commands)
        self.assertEqual(self.changes, [])
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_checkpoint_publish_sync_failure_leaves_one_link_and_retry_syncs_again(self):
        self.agent.schedule_owned = True
        self.completed()
        path = self.checkpoints / "1.json"
        observed = []

        def interrupted(fd):
            observed.append((adapter.os.path.samestat(adapter.os.fstat(fd), self.checkpoints.stat()),
                             path.stat().st_nlink, list(self.checkpoints.glob("*/checkpoint.json"))))
            raise OSError("sync failed")

        with mock.patch.object(adapter.os, "link") as link, \
                mock.patch.object(adapter.os, "fsync", side_effect=interrupted):
            with self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "", allow_advance=True)
            link.assert_not_called()
        self.assertEqual(observed, [(True, 1, [])])
        original = path.stat().st_ino, path.read_bytes()
        with mock.patch.object(adapter.os, "fsync", wraps=adapter.os.fsync) as sync:
            self.agent.schedule_head(0, "", allow_advance=True)
            sync.assert_called_once()
        self.assertEqual((path.stat().st_ino, path.read_bytes()), original)
        alias = self.checkpoints / "second-link"
        alias.hardlink_to(path)
        with self.assertRaises(RuntimeError):
            self.agent.schedule_head(0, "", allow_advance=True)
        self.assertEqual(path.stat().st_nlink, 2)

    def test_checkpoint_requires_atomic_noreplace_support(self):
        self.agent.schedule_owned = True
        self.completed()
        libc = mock.Mock()
        libc.renameat2.return_value = -1
        for library in (object(), libc):
            with mock.patch.object(adapter.ctypes, "CDLL", return_value=library), \
                    mock.patch.object(adapter.ctypes, "get_errno", return_value=errno.ENOSYS), \
                    self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "", allow_advance=True)
            self.assertEqual(list(self.checkpoints.iterdir()), [])
        self.assertEqual(libc.renameat2.call_args.args[-1], 1)

    def test_checkpoint_recovery_preserves_original_readback_and_refuses_replacement(self):
        self.agent.schedule_owned = True
        self.completed()
        path = self.checkpoints / "1.json"
        with self.assertRaises(RuntimeError):
            self.agent.schedule_head(1, self.generation)
        self.assertFalse(path.exists())
        head = self.agent.schedule_head(0, "", allow_advance=True)
        self.assertEqual(head, dict(phase="COMPLETE", sequence=1, generation=self.generation,
                                    operation="", completedUnix=self.now))
        original = path.stat().st_ino, path.read_bytes()
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(self.agent.schedule_head(0, "", allow_advance=True), head)
        self.assertEqual(self.agent.schedule_head(1, self.generation), head)
        self.assertEqual((path.stat().st_ino, path.read_bytes()), original)
        self.checkpoint["signature"] = encoded(6, 64)
        for sequence, generation in ((0, ""), (1, self.generation)):
            with self.assertRaises(RuntimeError):
                self.agent.schedule_head(sequence, generation, allow_advance=True)
        self.assertEqual((path.stat().st_ino, path.read_bytes()), original)
        self.assertEqual(list(self.checkpoints.iterdir()), [path])

    def test_bad_checkpoint_scope_copy_or_gap_cannot_create_history(self):
        self.agent.schedule_owned = True
        self.completed()
        checkpoint = deepcopy(self.checkpoint)
        for change in (dict(profile="0" * 64), dict(domain="1" * 64), dict(copies=[]),
                       dict(copies=checkpoint["copies"] * 2),
                       dict(receipt=dict(checkpoint["receipt"], ingress="2" * 64)),
                       dict(receipt=dict(checkpoint["receipt"], verifiedAt=self.now - 1))):
            self.checkpoint = dict(checkpoint, **change)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.agent.schedule_head(0, "", allow_advance=True)
        self.state["sequence"] = 2
        for previous, generation in ((0, ""), (1, self.generation), (2, "f" * 64), (3, "f" * 64)):
            with self.assertRaises(RuntimeError):
                self.agent.schedule_head(previous, generation, allow_advance=True)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_lagging_schedule_requires_a_reconciliation_only_pass(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        self.completed()
        head = self.agent.schedule_head(0, "", allow_advance=True)
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        for marker in ({}, {"passID": "0" * 64}):
            self.status.update(marker)
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, reconcile_only=True)
        self.assertEqual(self.changes, [])
        self.status["passID"] = self.pass_id

        def finish():
            self.status.update(lastSequence=1, lastGeneration=self.generation, lastCompletedUnix=self.now)

        self.after_pass = finish
        observe = mock.Mock()
        with mock.patch.object(adapter.socket, "socketpair") as channel:
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, reconcile_only=True, progress=observe)
        channel.assert_not_called()
        observe.assert_not_called()
        self.assertEqual(self.changes[0][1], dict(format="outpost-source-schedule-pass-1", profile=self.profile,
                                                 sequence=1, generation=self.generation,
                                                 config=self.config, passID=self.pass_id, reconcileOnly=True))
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id, reconcile_only=True)
        self.assertEqual(len(self.changes), 1)

    def test_paused_pass_only_reconciles_matching_signed_operation(self):
        self.agent.schedule_owned = True
        config = dict(self.config, revision=3, enabled=False, startUnix=self.now + 900,
                      assignmentService="9" * 64, assignmentPolicy="8" * 64,
                      assignmentDigest="7" * 64, assignmentRevision=1, assignmentAppliedUnix=self.now,
                      assignmentUntilUnix=self.now + 1)
        self.status.update(config=config, phase="PAUSED", passID=self.pass_id, attempts=4, operation=self.operation)
        write(self.schedule, self.status)
        self.completed()
        head = self.agent.schedule_head(0, "", allow_advance=True)
        for actual, ticket, cfg, op, only in (
                (head, self.pass_id, config, self.operation, False),
                (dict(head, operation=self.operation), self.pass_id, config, self.operation, True),
                (head, "8" * 64, config, self.operation, True),
                (head, self.pass_id, dict(self.config, enabled=False), self.operation, True),
                (head, self.pass_id, config, "0" * 64, True)):
            self.status["operation"] = op
            with self.assertRaises(RuntimeError):
                self.agent.schedule_pass(cfg, actual, pass_id=ticket, reconcile_only=only)
        self.assertEqual(self.changes, [])
        self.status["operation"] = self.operation

        def finish():
            self.status.pop("operation")
            self.status.update(lastSequence=1, lastGeneration=self.generation, lastCompletedUnix=self.now)

        self.after_pass = finish
        result = self.agent.schedule_pass(config, head, pass_id=self.pass_id, reconcile_only=True)
        self.assertEqual(result["phase"], "PAUSED")
        self.assertEqual(result["attempts"], 4)
        self.assertEqual(self.changes[0][1], dict(format="outpost-source-schedule-pass-1", profile=self.profile,
                                                 sequence=1, generation=self.generation, config=config,
                                                 passID=self.pass_id, reconcileOnly=True))
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(config, head, pass_id=self.pass_id, reconcile_only=True)
        self.assertEqual(len(self.changes), 1)

    def test_pass_rechecks_result_and_cleans_up_temporary_input_on_failure(self):
        self.agent.schedule_owned = True
        write(self.schedule, self.status)
        head = self.agent.schedule_head(0, "")

        def wrong_generation():
            self.completed()
            self.status.update(lastSequence=1, lastGeneration="0" * 64, lastCompletedUnix=self.now, passID=self.pass_id)

        self.after_pass = wrong_generation
        with self.assertRaises(RuntimeError):
            self.agent.schedule_pass(self.config, head, pass_id=self.pass_id)
        self.failure = "source-schedule-set"
        with self.assertRaises(RuntimeError):
            self.agent.set_schedule(dict(self.config, enabled=False, revision=2))
        self.assertEqual(list(self.checkpoints.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
