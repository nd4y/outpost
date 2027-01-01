"""Local renewal consent is separate from configuration, enrollment and capture."""
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_schedule_flow import request, submit
import test_source_console as fixture


class ManualSource(fixture.FakeAgent):
    def __init__(self):
        super().__init__()
        now = int(time.time())
        self.application_count = 0
        self.drop_response = False
        self.offer = dict(format="outpost-source-renewal-review-1", profile="a"*64, anchorDigest="b"*64,
                          currentDigest="b"*64, currentRevision=1, currentExpiresUnix=now-20,
                          candidateDigest="c"*64, candidateRevision=3, candidateNotBefore=now-10,
                          candidateExpiresUnix=now+3600, approval="d"*64, applied=False, phase="IDLE", sequence=0)

    def renewal_review(self, path):
        return 16777216, self.offer.copy()

    def renewal_apply(self, approval):
        if self.offer["applied"] or self.offer["approval"] != approval:
            raise RuntimeError("stale")
        self.application_count += 1
        self.offer.pop("approval")
        self.offer.update(applied=True, currentDigest="c"*64, currentRevision=3,
                          currentExpiresUnix=self.offer["candidateExpiresUnix"])
        if self.drop_response:
            raise OSError("reply unavailable")
        return self.offer.copy()


class SourceRenewalConsoleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.config = root / "console.json"
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        profile = root / "source.json"
        self.candidate = root / "successor.json"
        console.persist(profile, {})
        console.persist(self.candidate, {})
        console.persist(self.config, dict(format="outpost-source-console-1",
                                          op=str(Path(sys.executable).resolve()), directory=str(self.state),
                                          revision="a"*40, port=18765, profiles=[
                                              dict(id="docs", label="Documents", target="Trusted", bootstrap=str(profile))]))
        self.agent = ManualSource()
        patch = mock.patch.object(console, "Agent", return_value=self.agent)
        patch.start()
        self.addCleanup(patch.stop)
        self.args = SimpleNamespace(config=self.config, op=None, directory=None, revision=None, port=None,
                                    upgrade_from=None, renewal_input=None)
        self.app = console.application(self.args)
        self.addCleanup(self.app.lock.close)
        submit(self, "configure", profile="docs")
        self.app.lock.close()
        self.args.renewal_input = self.candidate
        self.agent.calls.clear()
        self.initial = self.app.path.read_bytes()

    def reopen(self):
        self.app.lock.close()
        self.app = console.application(self.args)
        self.addCleanup(self.app.lock.close)

    def agreement(self):
        return dict(token=self.app.token(), approval="d"*64, receiverReady="yes", action="renewal-apply", lang="en")

    def test_explicit_renewal_rotates_session_without_starting_capture(self):
        self.reopen()
        for lang in ("ru", "en"):
            page = request(self, lang=lang)
            self.assertIn('id="renewal-form"', page)
            self.assertNotIn('value="capture"', page)
        fields = self.agreement()
        console.Server.service_actions(self)
        request(self, fields)
        self.assertIn('id="renewed-source"', request(self))
        self.assertNotEqual(fields["token"], self.app.token())
        request(self, fields, post_status=409)
        self.assertEqual(self.app.path.read_bytes(), self.initial)
        self.assertEqual(self.agent.application_count, 1)
        self.assertEqual(self.agent.calls, [])

    def test_missing_stale_or_extra_confirmations_never_apply(self):
        self.reopen()
        fields = self.agreement()
        for key in fields:
            request(self, {k:v for k,v in fields.items() if k != key}, post_status=409)
        for change in (dict(receiverReady="no"), dict(lang="de"), dict(token="0"*64),
                       dict(approval="0"*64), dict(confirm="yes"), dict(action="capture")):
            request(self, dict(fields, **change), post_status=409)
        request(self, dict(action="capture", confirm="yes", token=fields["token"], lang="ru"), post_status=409)
        self.agent.offer["candidateDigest"] = "e"*64
        request(self, fields, post_status=409)
        self.assertEqual(self.app.path.read_bytes(), self.initial)
        self.assertEqual(self.agent.application_count, 0)
        self.assertEqual(self.agent.calls, [])

    def test_lost_confirmation_reply_reopens_without_applying_twice(self):
        self.reopen()
        fields = self.agreement()
        self.agent.drop_response = True
        request(self, fields, post_status=409)
        self.reopen()
        self.assertIsNone(self.app.renewal)
        self.assertEqual(self.app.renewed["revision"], 3)
        request(self, fields, post_status=409)
        self.assertEqual(self.app.path.read_bytes(), self.initial)
        self.assertEqual(self.agent.application_count, 1)
        self.assertEqual(self.agent.calls, [])

    def test_renewal_requires_unchanged_saved_profile_and_settled_head(self):
        self.reopen()
        original = self.app.state
        agreement = self.agreement()
        self.app.lock.close()
        for change in (dict(plan="bad"), dict(phase="RUNNING"), dict(phase="FAILED"),
                       dict(manualOperation="b"*64), dict(schedulePlan={}), dict(selected="other"),
                       dict(sequence=1, phase="COMPLETE", generation="f"*64)):
            console.persist(self.app.path, dict(original, **change))
            with self.assertRaises((ValueError, KeyError)):
                self.reopen()
        console.persist(self.app.path, original)
        self.reopen()
        request(self, agreement, post_status=409)
        self.app.path.unlink()
        with self.assertRaises(ValueError):
            self.reopen()
        self.assertEqual(self.agent.application_count, 0)
        self.assertEqual(self.agent.calls, [])

    def test_review_excludes_controlled_installations_even_without_endpoint(self):
        self.args.control_endpoint = "https://control.invalid"
        with self.assertRaises(ValueError):
            self.reopen()
        self.args.control_endpoint = None
        self.args.schedule_console = True
        with self.assertRaises(ValueError):
            self.reopen()
        self.args.schedule_console = False
        self.reopen()
        marker = self.state / "control-status.json"
        console.persist(marker, dict(blocked=False))
        request(self, self.agreement(), post_status=409)
        with self.assertRaises(ValueError):
            self.reopen()
        self.assertEqual(self.agent.application_count, 0)
        self.assertEqual(self.agent.calls, [])


if __name__ == "__main__":
    unittest.main()
