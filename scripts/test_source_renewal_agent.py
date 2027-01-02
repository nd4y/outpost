#!/usr/bin/env python3
"""A renewed manual source remains bound to its unchanged bootstrap."""
import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_agent as adapter
import test_source_schedule_agent as fixture


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SourceRenewalAgentTests(unittest.TestCase):
    completed = fixture.SourceScheduleAgentTests.completed

    def setUp(self):
        fixture.SourceScheduleAgentTests.setUp(self)
        self.anchor = self.checkpoints.parent / "authority.json"
        self.journal = fixture.write(self.schedule.parent / "agent.json", self.state)
        self.candidate = dict(self.grant, revision=3, notBefore=self.now + 3601, expiresUnix=self.now + 3900,
                              signature=fixture.encoded(6, 64))
        self.path = fixture.write(self.checkpoints.parent / "candidate.json", self.candidate)
        self.approval = "7" * 64
        self.review = dict(format="outpost-source-renewal-review-1", profile=self.profile,
                           anchorDigest=digest(self.anchor), currentDigest=digest(self.anchor),
                           currentRevision=1, currentExpiresUnix=self.grant["expiresUnix"],
                           candidateDigest=digest(self.path), candidateRevision=3,
                           candidateNotBefore=self.candidate["notBefore"], candidateExpiresUnix=self.candidate["expiresUnix"],
                           phase="IDLE", sequence=0, applied=False, approval=self.approval)
        self.preview = self.review
        self.after_write = None
        self.envelope = dict(format="outpost-cli-1", revision=self.agent.revision)
        clock = mock.patch.object(adapter.time, "time", return_value=self.now + 3700)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def cli(self, argv, **kwargs):
        command = argv[1]
        if command in ("source-schedule-renewal-preview", "source-schedule-renewal-apply"):
            self.assertEqual(argv[4], "--input")
            path = Path(argv[5])
            self.assertEqual((path.parent, path.stat().st_mode & 0o777), (self.checkpoints, 0o600))
            self.assertEqual(json.loads(path.read_bytes()),
                             dict(format="outpost-source-schedule-renewal-input-1", authorityFile=str(self.path),
                                  previousPolicyFile=str(self.previous), policyFile=str(self.policy)))
            self.assertIn(b"\\u0026", path.read_bytes())
            self.commands.append(command)
            self.changes.append(argv)
            if command.endswith("apply"):
                self.assertEqual(list(argv[6:]), ["--sha256", self.approval])
                self.install()
            return SimpleNamespace(stdout=json.dumps(dict(self.envelope, result=self.preview)).encode())
        if command not in ("source-renewal-preview", "source-renewal-apply"):
            return fixture.SourceScheduleAgentTests.cli(self, argv, **kwargs)
        self.commands.append(command)
        self.changes.append(argv)
        self.assertEqual(kwargs["env"], {})
        self.assertEqual(kwargs["stderr"], adapter.subprocess.DEVNULL)
        if command == "source-renewal-apply":
            self.install()
        reply = json.dumps(dict(self.envelope, result=self.preview)).encode()
        if command == "source-renewal-apply" and self.after_write:
            self.after_write()
        return SimpleNamespace(stdout=reply)

    def install(self):
        self.preview = dict(self.review, applied=True, currentDigest=digest(self.path), currentRevision=3,
                            currentExpiresUnix=self.candidate["expiresUnix"])
        del self.preview["approval"]
        self.state.update(format="outpost-source-agent-2", authorityRevision=3)

    def reopened(self):
        fresh = adapter.Agent(self.agent.op, self.agent.profile, self.checkpoints)
        fresh.revision = self.agent.revision
        return fresh

    def schedule_pair(self):
        self.previous = fixture.write(self.checkpoints.parent / "old-policy.json", dict(revision=1))
        self.policy = fixture.write(self.checkpoints.parent / "next-политика & 2.json", dict(revision=2))
        self.review.update(format="outpost-source-schedule-renewal-review-1",
                           schedule=dict(self.config, revision=3, enabled=False),
                           previousPolicy=digest(self.previous), policy=digest(self.policy),
                           policyRevision=4, policyExpiresUnix=self.candidate["expiresUnix"])
        self.agent.schedule_owned = True
        self.agent.bind_renewal(self.previous, self.policy)

    def test_schedule_review_pins_both_policies_and_uses_private_request(self):
        self.schedule_pair()
        _, pending = self.agent.renewal_review(self.path)
        self.assertEqual(pending, self.review)
        with self.assertRaises(RuntimeError):
            self.agent.schedule_head(0, "")
        result = self.agent.renewal_apply(self.approval)
        self.assertTrue(result["applied"])
        self.assertEqual(self.commands, ["source-schedule-renewal-preview"] * 2
                         + ["source-schedule-renewal-apply", "source-schedule-renewal-preview"])
        self.assertEqual(self.agent.schedule_head(0, "")["phase"], "IDLE")
        self.assertTrue(all(not Path(args[5]).exists() for args in self.changes))
        with self.assertRaises(RuntimeError):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.capture(0)

    def test_schedule_review_rejects_replaced_policies_and_invalid_schedule_fields(self):
        self.schedule_pair()
        original = self.review.copy()
        for change in (dict(policyRevision=True), dict(policyExpiresUnix=self.now + 3700),
                       dict(previousPolicy="c"*64), dict(policy="0"*64),
                       dict(format="outpost-source-renewal-review-1"), dict(extra=True),
                       dict(schedule=dict(original["schedule"], enabled=True)),
                       dict(schedule=dict(original["schedule"], assignmentDigest="f"*64))):
            self.preview = dict(original, **change)
            with self.assertRaises(RuntimeError):
                self.agent.renewal_review(self.path)
        self.preview = original
        self.agent.renewal_review(self.path)
        for path in (self.previous, self.policy):
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            with self.assertRaises(RuntimeError):
                self.agent.renewal_apply(self.approval)
            path.write_bytes(raw)
        self.assertNotIn("source-schedule-renewal-apply", self.commands)

    def test_schedule_reopened_pin_refuses_policy_drift_and_mixed_modes(self):
        self.schedule_pair()
        self.install()
        self.agent.renewal_review(self.path)
        self.assertEqual(self.agent.validate(), 1 << 20)
        self.agent.schedule_owned = False
        with self.assertRaises(RuntimeError):
            self.agent.validate()
        self.agent.schedule_owned = True
        self.policy.write_bytes(b"{}")
        with self.assertRaises(RuntimeError):
            self.agent.validate()
        with self.assertRaises(ValueError):
            self.agent.bind_renewal(self.previous, self.policy)

    def test_exact_consent_rechecks_preview_and_readback_without_capture(self):
        files = [self.anchor, self.agent.profile, self.path, self.journal]
        before = list(map(digest, files))
        with self.assertRaises(adapter.ExpiredGrant):
            self.agent.validate()
        limit, view = self.agent.renewal_review(self.path)
        self.assertEqual((limit, view), (1 << 20, self.review))
        with self.assertRaises(RuntimeError):
            self.agent.capture(0)
        view["approval"] = "0" * 64
        applied = self.agent.renewal_apply(self.approval)
        self.assertEqual(applied, self.preview)
        self.assertTrue(applied["applied"])
        self.assertNotIn("approval", applied)
        self.assertNotIn("signature", applied)
        args = ["--bootstrap", self.agent.profile, "--input", str(self.path)]
        preview = [self.agent.op, "source-renewal-preview", *args]
        apply = [self.agent.op, "source-renewal-apply", *args, "--sha256", self.approval]
        self.assertEqual(self.changes, [preview, preview, apply, preview])
        with self.assertRaises(RuntimeError):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.initialize()
        self.assertEqual(self.agent.validate(), limit)
        self.assertEqual(self.agent.status()["phase"], "IDLE")
        self.assertEqual(self.commands, [item[1] for item in self.changes] + ["source-status"])
        self.assertEqual(list(map(digest, files)), before)
        self.assertEqual(list(self.checkpoints.iterdir()), [])

    def test_rejects_wrong_authority_scope_files_or_nonmanual_profile_before_preview(self):
        for change in (dict(tenant=self.domain), dict(ingress=self.profile), dict(maxBytes=1), dict(extra=True),
                       dict(trust=dict(self.candidate["trust"], epoch=True)), dict(revision=True), dict(revision=1),
                       dict(notBefore=self.now + 3800), dict(expiresUnix=self.now + 3700), dict(signature="bad")):
            fixture.write(self.path, dict(self.candidate, **change))
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.agent.renewal_review(self.path)
        fixture.write(self.path, self.candidate)
        inside = fixture.write(self.checkpoints.parent / "tree" / "inside", self.candidate)
        alias = self.path.with_name("link")
        alias.symlink_to(self.path)
        for bad in (inside, alias, self.anchor, self.agent.profile):
            with self.assertRaises(RuntimeError):
                self.agent.renewal_review(bad)
        self.path.chmod(0o644)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_review(self.path)
        self.path.chmod(0o600)
        for key, value in (("schedule_owned", True), ("policy_file", self.path), ("revision", None)):
            agent = self.reopened()
            setattr(agent, key, value)
            with self.assertRaises(RuntimeError):
                agent.renewal_review(self.path)
        fixture.write(self.schedule, self.status)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_review(self.path)
        self.assertEqual(self.commands, [])

    def test_renewal_rejects_unbound_or_malformed_reviews(self):
        for change in (dict(format="unknown"), dict(profile=self.receiver), dict(phase="PREPARING"),
                       dict(phase="ACTIVE"), dict(phase="COMPLETE"), dict(phase="ABANDONED"), dict(sequence=True),
                       dict(generation=""), dict(sequence=1, generation=self.generation),
                       dict(currentDigest="0" * 64), dict(anchorDigest="1" * 64), dict(currentRevision=True),
                       dict(currentRevision=2), dict(currentExpiresUnix=self.now), dict(candidateRevision=2),
                       dict(candidateDigest="2" * 64), dict(candidateExpiresUnix=self.now),
                       dict(candidateNotBefore=self.now), dict(approval="bad"), dict(applied=1), dict(applied=True),
                       dict(currentRevision=2, currentDigest="2" * 64, currentExpiresUnix=self.candidate["expiresUnix"]),
                       dict(signature=self.grant["signature"])):
            self.preview = dict(self.review, **change)
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                self.reopened().renewal_review(self.path)
        self.preview = self.review
        for change in (dict(revision="9" * 40), dict(diagnostic="private")):
            with mock.patch.dict(self.envelope, change), self.assertRaises(RuntimeError):
                self.reopened().renewal_review(self.path)
        self.assertEqual(set(self.commands), {"source-renewal-preview"})

    def test_consent_rejects_candidate_or_current_revision_change_and_expiry(self):
        for approval in ("", "b" * 64, True):
            self.agent.renewal_review(self.path)
            with self.assertRaises(RuntimeError):
                self.agent.renewal_apply(approval)
        self.agent.renewal_review(self.path)
        other = fixture.write(self.path.with_name("other"), self.candidate)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_review(other)
        self.preview = dict(self.review, currentRevision=2, currentDigest="3" * 64)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_review(self.path)
        fresh = self.reopened()
        self.assertEqual(fresh.renewal_review(self.path)[1]["currentRevision"], 2)
        for path in (self.path, self.anchor, self.agent.profile):
            fresh.renewal_review(self.path)
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n")
            with self.assertRaises(RuntimeError):
                fresh.renewal_apply(self.approval)
            path.write_bytes(raw)
        fresh.renewal_review(self.path)
        self.clock.return_value = self.candidate["expiresUnix"]
        with self.assertRaises(RuntimeError):
            fresh.renewal_apply(self.approval)
        self.assertEqual(set(self.commands), {"source-renewal-preview"})

    def test_lost_apply_reply_reopens_exact_v2_without_second_write(self):
        self.agent.renewal_review(self.path)

        def lost():
            raise TimeoutError("private diagnostic")

        self.after_write = lost
        with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.status()
        fresh = self.reopened()
        self.assertTrue(fresh.renewal_review(self.path)[1]["applied"])
        self.assertEqual(fresh.status()["phase"], "IDLE")
        self.assertEqual(self.commands.count("source-renewal-apply"), 1)
        self.assertNotIn("source-next", self.commands)

    def test_readback_and_active_profile_reject_substitution(self):
        self.agent.renewal_review(self.path)
        self.after_write = lambda: self.preview.update(phase="ACTIVE")
        with self.assertRaises(RuntimeError):
            self.agent.renewal_apply(self.approval)
        with self.assertRaises(RuntimeError):
            self.agent.renewal_review(self.path)
        with self.assertRaises(RuntimeError):
            self.agent.validate()
        self.install()
        fresh = self.reopened()
        fresh.renewal_review(self.path)
        for change in (dict(format="outpost-source-agent-1"), dict(authorityRevision=True),
                       dict(authorityRevision=2), dict(receivers=[self.receiver])):
            with mock.patch.dict(self.state, change), self.assertRaises(RuntimeError):
                fresh.status()
        self.path.write_bytes(self.path.read_bytes() + b"\n")
        count = len(self.commands)
        with self.assertRaises(RuntimeError):
            fresh.status()
        self.assertEqual(len(self.commands), count)
        self.clock.return_value = self.now
        with self.assertRaises(RuntimeError):
            self.reopened().status()

    def test_retained_checkpoint_predates_renewal_but_new_generation_cannot(self):
        self.completed()
        original = fixture.write(self.checkpoints / "1.json", self.checkpoint)
        saved = digest(original)
        self.review.update(phase="COMPLETE", sequence=1, generation=self.generation)
        self.install()
        self.agent.renewal_review(self.path)
        self.assertEqual(self.agent.status()["sequence"], 1)
        self.assertEqual(self.commands[-1], "source-checkpoint")
        with mock.patch.dict(self.checkpoint, signature=fixture.encoded(8, 64)), self.assertRaises(RuntimeError):
            self.agent.status()
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(self.operation, 0, "")
        generation, operation = "8" * 64, "9" * 64
        self.state.update(sequence=2, generation=generation, operation=operation)
        self.checkpoint.update(sequence=2, generation=generation, operation=operation, view=operation)
        self.checkpoint["receipt"].update(generation=generation, operation=operation)
        self.checkpoint["copies"][0].update(generation=generation)
        with self.assertRaises(RuntimeError):
            self.agent.recover_manual(operation, 1, self.generation)
        self.assertFalse((self.checkpoints / "2.json").exists())
        stamp = self.now + 3650
        self.checkpoint["receipt"]["verifiedAt"] = stamp
        self.checkpoint["copies"][0]["observedUnix"] = stamp
        self.state["milestones"].update(firstReplicaVerifiedUnix=stamp,
                                        replicas=[dict(target=self.receiver, verifiedUnix=stamp)])
        result = self.agent.recover_manual(operation, 1, self.generation)
        self.assertEqual(result, dict(sequence=2, generation=generation, resumable=False))
        self.assertEqual(digest(original), saved)

    def test_applied_pending_resume_uses_renewed_deadline_and_checks_revision(self):
        for phase in ("PREPARING", "ACTIVE"):
            self.review["phase"] = phase
            self.install()
            self.state.update(phase=phase, operation=self.operation, receiver=self.receiver,
                              pending=dict(action="RESUME", intentExpiresUnix=self.candidate["expiresUnix"]))
            agent = self.reopened()
            agent.renewal_review(self.path)
            self.assertTrue(agent.recover_manual(self.operation, 0, "")["resumable"])
            progress = mock.Mock(generation="", deadline_unix=0, attempt_seconds=600)
            with mock.patch.object(adapter, "observed_run", side_effect=TimeoutError) as run, self.assertRaises(RuntimeError):
                agent.capture(0, resume=True, progress=progress)
            run.assert_called_once()
            self.assertEqual(progress.deadline_unix, self.candidate["expiresUnix"])
            self.state["pending"]["intentExpiresUnix"] += 1
            with self.assertRaises(RuntimeError):
                agent.capture(0, resume=True, progress=progress)
        self.assertNotIn("source-next", self.commands)


if __name__ == "__main__":
    unittest.main()
