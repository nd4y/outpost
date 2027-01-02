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
        self.offer.update(applied=True, currentDigest=self.offer["candidateDigest"],
                          currentRevision=self.offer["candidateRevision"],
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

    def bind_local(self):
        import source_control
        from source_console_schedule import FORMAT
        self.original = self.state.parent / "original.json"
        self.policy = self.state.parent / "replacement.json"
        console.persist(self.original, dict(revision=1))
        console.persist(self.policy, dict(revision=2))
        old = console.hashlib.sha256(self.original.read_bytes()).hexdigest()
        new = console.hashlib.sha256(self.policy.read_bytes()).hexdigest()
        self.args.schedule_console = True
        self.args.renewal_policy = self.policy
        self.args.control_endpoint = "https://control.invalid"
        cfg = dict(format="outpost-source-schedule-1", revision=3, enabled=False, intervalSeconds=900,
                   retrySeconds=60, attemptSeconds=600, startUnix=int(time.time()))
        plan = dict(format=FORMAT, plan=self.app.state["plan"], selected="docs", policy=old, current=cfg,
                    desired=None, inFlight=None)
        console.persist(self.app.path, dict(self.app.state, schedulePlan=plan))
        self.agent.offer.update(format="outpost-source-schedule-renewal-review-1", previousPolicy=old,
                                policy=new, policyRevision=4, policyExpiresUnix=self.agent.offer["candidateExpiresUnix"],
                                schedule=cfg.copy())
        self.agent.bind_renewal = mock.Mock()
        self.agent.schedule_head = mock.Mock(return_value=dict(phase="IDLE", operation=""))
        self.agent.schedule_status = mock.Mock(return_value=dict(phase="PAUSED", config=cfg))
        self.controls = []

        def control(*args):
            instance = mock.Mock(pin=self.original.read_bytes())
            self.controls.append(instance)
            return instance

        for target, value in (("POLICY", self.original), ("PinnedControl", control)):
            patch = mock.patch.object(source_control, target, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.reopen()

    def test_schedule_consent_checks_online_before_any_local_change(self):
        self.bind_local()
        original = self.app.path.read_bytes()
        fields = self.agreement()
        control = self.controls[-1]
        control.check_renewal.side_effect = ValueError()
        request(self, fields, post_status=409)
        self.assertEqual(self.app.path.read_bytes(), original)
        self.assertEqual(self.agent.application_count, 0)
        control.select_renewal.assert_not_called()
        control.check_renewal.side_effect = None
        request(self, fields)
        self.assertEqual(self.agent.application_count, 1)
        self.assertFalse(self.app.scheduler.record["current"]["enabled"])
        self.assertNotIn("renewalPending", self.app.scheduler.record)
        self.assertEqual(self.app.scheduler.record["policy"], self.agent.offer["policy"])
        self.assertEqual(self.app.renewed["revision"], 3)
        self.assertFalse(control.select_renewal.call_args.kwargs["restore"])
        request(self, fields, post_status=409)
        self.reopen()
        self.assertTrue(self.controls[-1].select_renewal.call_args.kwargs["restore"])
        self.assertEqual(self.agent.calls, [])

    def test_schedule_lost_reply_needs_the_exact_persisted_successor(self):
        self.bind_local()
        self.agent.drop_response = True
        request(self, self.agreement(), post_status=409)
        pending = console.read(self.app.path)["schedulePlan"]
        self.assertIn("renewalPending", pending)
        self.assertEqual(pending["policy"], self.agent.offer["previousPolicy"])
        self.assertEqual(self.agent.application_count, 1)
        original = self.agent.offer.copy()
        for change in (dict(policy="e"*64), dict(candidateRevision=4, currentRevision=4),
                       dict(schedule=dict(original["schedule"], revision=4))):
            self.agent.offer = dict(original, **change)
            with self.assertRaises(ValueError):
                self.reopen()
        self.agent.offer = original
        self.reopen()
        self.assertFalse(self.controls[-1].select_renewal.call_args.kwargs["restore"])
        self.assertEqual(self.app.scheduler.record["policy"], original["policy"])
        self.assertEqual(self.agent.application_count, 1)
        self.assertEqual(self.agent.calls, [])

    def test_schedule_rejects_unsolicited_install_and_missing_or_changed_anchor(self):
        self.bind_local()
        pristine = console.read(self.app.path)
        offer = self.agent.offer.copy()
        self.agent.renewal_apply(offer["approval"])
        with self.assertRaises(ValueError):
            self.reopen()
        self.agent.offer = offer
        self.reopen()
        request(self, self.agreement())
        committed = self.app.path.read_bytes()
        self.args.renewal_policy = self.args.renewal_input = None
        with self.assertRaises(ValueError):
            self.reopen()
        self.args.renewal_policy, self.args.renewal_input = self.policy, self.candidate
        console.persist(self.original, dict(revision=9))
        with self.assertRaises(ValueError):
            self.reopen()
        self.assertEqual(self.app.path.read_bytes(), committed)
        self.assertNotIn("renewal", pristine["schedulePlan"])

    def test_schedule_pending_before_cli_requires_another_confirmation(self):
        self.bind_local()
        fields = self.agreement()
        with mock.patch.object(self.agent, "renewal_apply", side_effect=OSError()):
            request(self, fields, post_status=409)
        self.assertIn("renewalPending", console.read(self.app.path)["schedulePlan"])
        self.reopen()
        self.assertIsNone(self.app.scheduler)
        self.assertEqual(self.agent.application_count, 0)
        request(self, fields, post_status=409)
        request(self, self.agreement())
        self.assertEqual(self.agent.application_count, 1)
        self.assertFalse(self.app.scheduler.record["current"]["enabled"])

    def check_replacement_after_outage(self, installed):
        self.bind_local()
        old = self.agreement()
        if installed:
            self.agent.drop_response = True
            request(self, old, post_status=409)
        else:
            with mock.patch.object(self.agent, "renewal_apply", side_effect=OSError()):
                request(self, old, post_status=409)
        writes = int(installed)
        self.assertEqual(self.agent.application_count, writes)
        self.agent.drop_response = False
        partial = self.app.path.read_bytes()
        previous = self.agent.offer.copy()
        expires = previous["policyExpiresUnix"]
        self.args.renewal_previous_policy = self.policy if installed else self.original
        self.args.renewal_policy = self.state.parent / "later.json"
        console.persist(self.args.renewal_policy, dict(revision=5))
        current = dict(previous, approval="9"*64, applied=False, candidateRevision=4, candidateDigest="e"*64,
                       candidateExpiresUnix=expires + 3600, policyRevision=5, policyExpiresUnix=expires + 3500,
                       previousPolicy=previous["policy" if installed else "previousPolicy"],
                       policy=console.hashlib.sha256(self.args.renewal_policy.read_bytes()).hexdigest())
        self.agent.offer = current
        with self.assertRaises(ValueError):
            self.reopen()  # A still-current approval cannot be replaced.
        with mock.patch.object(console.time, "time", return_value=expires + 60):
            for change in (dict(previousPolicy="5"*64), dict(currentDigest="6"*64),
                           dict(candidateRevision=3), dict(policyRevision=4)):
                self.agent.offer = dict(current, **change)
                with self.assertRaises(ValueError):
                    self.reopen()
            self.agent.offer = current
            self.reopen()
            self.assertEqual(self.app.view()["previousTransition"], "installed" if installed else "unchanged")
            self.assertIn("separate confirmation", request(self, lang="en"))
            self.assertIn("отдельное подтверждение", request(self, lang="ru"))
            self.assertEqual(self.app.path.read_bytes(), partial)
            self.assertEqual(self.agent.application_count, writes)
            self.assertIsNone(self.app.scheduler)
            request(self, old, post_status=409)
            request(self, dict(self.agreement(), approval=current["approval"]))
            self.assertEqual(self.agent.application_count, writes + 1)
            self.assertFalse(self.app.scheduler.record["current"]["enabled"])
            self.assertNotIn("renewalPending", self.app.scheduler.record)
            self.assertEqual(self.app.scheduler.record["policy"], current["policy"])
            self.reopen()
            self.assertEqual(self.app.renewed["revision"], 4)
            self.assertEqual(self.agent.application_count, writes + 1)
            self.assertEqual(self.agent.calls, [])

    def test_expired_unapplied_consent_needs_fresh_signed_predecessor_and_consent(self):
        self.check_replacement_after_outage(False)

    def test_expired_applied_consent_can_renew_only_from_exact_approved_successor(self):
        self.check_replacement_after_outage(True)

    def test_schedule_renewal_cannot_take_a_delegation_or_pass(self):
        self.bind_local()
        baseline = console.read(self.app.path)
        record = baseline["schedulePlan"]
        for change in (dict(inFlight="b"*64), dict(current=dict(record["current"], enabled=True)),
                       dict(desired=dict(record["current"], revision=4, enabled=True)), dict(dispatch={})):
            console.persist(self.app.path, dict(baseline, schedulePlan=dict(record, **change)))
            with self.assertRaises(ValueError):
                self.reopen()
        console.persist(self.app.path, baseline)
        for key, value in (("schedule_authority", "0"*64), ("schedule_console", False),
                           ("control_endpoint", None), ("renewal_input", None)):
            with mock.patch.object(self.args, key, value, create=True):
                with self.assertRaises(ValueError):
                    self.reopen()
        self.assertEqual(self.agent.application_count, 0)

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
