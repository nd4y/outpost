#!/usr/bin/env python3
"""Read-only expiry diagnostics at the direct source CLI boundary."""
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


class SourceExpiredAgentTests(unittest.TestCase):
    def setUp(self):
        fixture.SourceScheduleAgentTests.setUp(self)
        self.clock = mock.patch.object(adapter.time, "time", return_value=self.grant["expiresUnix"])
        self.now_time = self.clock.start()
        self.addCleanup(self.clock.stop)
        self.authority = self.checkpoints.parent / "authority.json"
        self.journal = fixture.write(self.schedule.parent / "agent.json", self.state)
        self.result = dict(format="outpost-source-expired-status-1", profile=self.profile,
                           authorityDigest=hashlib.sha256(self.authority.read_bytes()).hexdigest(),
                           expiresUnix=self.grant["expiresUnix"], phase="IDLE", sequence=0,
                           action="RENEW_AUTHORITY")
        self.reply = dict(format="outpost-cli-1", revision=self.agent.revision, result=self.result)
        self.during_read = None

    def cli(self, argv, **kwargs):
        self.commands.append((argv, kwargs))
        if self.during_read:
            self.during_read()
        raw = self.reply if isinstance(self.reply, bytes) else json.dumps(self.reply).encode()
        return SimpleNamespace(stdout=raw)

    def rejected(self, method=None):
        with self.assertRaisesRegex(RuntimeError, "^source operation failed$") as caught:
            (method or self.agent.expired_status)()
        self.assertIs(type(caught.exception), RuntimeError)

    def test_expired_status_reads_only_installed_direct_source_at_exclusive_expiry(self):
        # The digest covers the exact grant bytes, including any final newline.
        self.authority.write_bytes(self.authority.read_bytes() + b"\n")
        self.result["authorityDigest"] = hashlib.sha256(self.authority.read_bytes()).hexdigest()
        paths = (self.authority, self.agent.profile, self.journal)
        before = [path.read_bytes() for path in paths]
        with self.assertRaises(adapter.ExpiredGrant):
            self.agent.validate()
        for phase, action, seq in (("IDLE", "RENEW_AUTHORITY", 0), ("COMPLETE", "RENEW_AUTHORITY", 5),
                                   ("PREPARING", "RETIRE_UNSTARTED", 0), ("ACTIVE", "RECONCILE_RECEIVER", 0),
                                   ("PREPARING", "RETIRE_UNSTARTED", 2), ("ACTIVE", "RECONCILE_RECEIVER", 2)):
            result = dict(self.result, phase=phase, action=action, sequence=seq)
            if seq:
                result["generation"] = self.generation
            self.reply["result"] = result
            with self.subTest(phase=phase, sequence=seq):
                self.assertEqual(self.agent.expired_status(), (1 << 20, result))
        self.assertEqual(len(self.commands), 6)
        for argv, options in self.commands:
            self.assertEqual(argv, [self.agent.op, "source-expired-status", "--bootstrap", self.agent.profile])
            self.assertEqual(options, dict(stdin=adapter.subprocess.DEVNULL, stdout=adapter.subprocess.PIPE,
                                           stderr=adapter.subprocess.DEVNULL, env={}, check=True, timeout=60))
        self.assertEqual([path.read_bytes() for path in paths], before)
        self.assertEqual(list(self.checkpoints.iterdir()), [])
        for method in (self.agent.validate, self.agent.initialize, lambda: self.agent.capture(0)):
            with self.assertRaises(adapter.ExpiredGrant):
                method()
        self.assertEqual(len(self.commands), 6)

    def test_expired_status_keeps_schedule_ownership_and_requires_existing_state(self):
        self.journal.unlink()
        self.rejected()
        fixture.write(self.journal, self.state)
        fixture.write(self.schedule, self.status)
        self.rejected()
        self.agent.schedule_owned = True
        with self.assertRaises(adapter.ExpiredGrant):
            self.agent.schedule_status()
        self.assertEqual(self.commands, [])
        self.assertEqual(self.agent.expired_status(), (1 << 20, self.result))
        self.assertEqual(len(self.commands), 1)
        self.assertEqual(adapter.decode(self.schedule.read_bytes()), self.status)

    def test_expired_status_rejects_live_future_and_malformed_grants_before_cli(self):
        self.now_time.return_value = self.grant["notBefore"] - 1
        self.rejected(self.agent.validate)
        self.rejected()
        self.now_time.return_value = self.grant["expiresUnix"] - 1
        self.assertEqual(self.agent.validate(), 1 << 20)
        self.rejected()
        self.now_time.return_value = self.grant["expiresUnix"]
        self.assertEqual(self.agent.expired_status(), (1 << 20, self.result))
        for change in (dict(notBefore=self.grant["expiresUnix"]), dict(expiresUnix=True),
                       dict(signature="private"), dict(ingress=self.profile)):
            fixture.write(self.authority, dict(self.grant, **change))
            with self.subTest(change=change):
                self.rejected(self.agent.validate)
                self.rejected()
        self.assertEqual(len(self.commands), 1)

    def test_expired_status_rejects_mismatched_or_excess_cli_fields(self):
        for change in (dict(format="unknown"), dict(profile=self.domain), dict(authorityDigest="0" * 64),
                       dict(expiresUnix=self.now), dict(expiresUnix=float(self.grant["expiresUnix"])),
                       dict(phase="ABANDONED"), dict(phase="COMPLETE"), dict(sequence=1),
                       dict(sequence=1, generation=self.generation), dict(sequence=True), dict(sequence=-1),
                       dict(generation=""), dict(phase="COMPLETE", sequence=1, generation="bad"),
                       dict(phase="COMPLETE", sequence=1 << 64, generation=self.generation),
                       dict(phase="PREPARING", action="RECONCILE_RECEIVER"), dict(phase="ACTIVE"),
                       dict(phase="ACTIVE", action="RECONCILE_RECEIVER", sequence=(1 << 64) - 1,
                            generation=self.generation), dict(operation=self.operation), dict(path="private")):
            self.reply["result"] = dict(self.result, **change)
            with self.subTest(change=change):
                self.rejected()
        envelope = dict(self.reply, result=self.result)
        for reply in (dict(envelope, revision="b" * 40), dict(envelope, diagnostic="private"),
                      dict(envelope, result={}), b"not-json",
                      json.dumps(envelope).encode().replace(b'"sequence": 0', b'"sequence": 0,"sequence": 0')):
            self.reply = reply
            self.rejected()
        self.agent.revision = None
        count = len(self.commands)
        self.rejected()
        self.assertEqual(len(self.commands), count)

    def test_expired_status_rechecks_profile_grant_journal_and_time_after_cli(self):
        for path in (self.agent.profile, self.authority, self.journal):
            original = path.read_bytes()
            self.during_read = lambda: path.write_bytes(original + b" ")
            with self.subTest(file=path.name):
                self.rejected()
            path.write_bytes(original)
        self.during_read = lambda: setattr(self.now_time, "return_value", self.grant["expiresUnix"] - 1)
        self.rejected()
        self.assertEqual(len(self.commands), 4)


if __name__ == "__main__":
    unittest.main()
