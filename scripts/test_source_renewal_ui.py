#!/usr/bin/env python3
"""Verify the separate local authorization review with synthetic data only."""
from datetime import datetime
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui
from test_source_schedule_ui import Forms


TOKEN = "1" * 64
APPROVAL = "2" * 64
GENERATION = "3" * 64
CANDIDATE = "4" * 64
PRIVATE = "/private/never-render"
NOW = 1704153600


class Clock(datetime):
    @classmethod
    def now(cls, tz=None):
        return cls.fromtimestamp(NOW, tz)


def snapshot(**changes):
    review = dict(format="outpost-source-renewal-review-1", profile="a" * 64, anchorDigest="b" * 64,
                  currentDigest="b" * 64, currentRevision=12, currentExpiresUnix=NOW - 86400,
                  candidateDigest=CANDIDATE, candidateRevision=19, candidateNotBefore=NOW,
                  candidateExpiresUnix=NOW + 86400, phase="IDLE", sequence=0, applied=False, approval=APPROVAL)
    review.update(changes)
    return dict(selected="home", profiles=[dict(id="other", label="Hidden source", target="Hidden receiver"),
                                          dict(id="home", label="Архив <one>", target="A & B",
                                               limitBytes=16 << 20, exclusions=[PRIVATE])],
                revision="d" * 40, renewal=review)


def scheduled(**changes):
    config = dict(format="outpost-source-schedule-1", revision=8, enabled=False, intervalSeconds=5400,
                  retrySeconds=60, attemptSeconds=600, startUnix=NOW - 1800)
    extra = dict(format="outpost-source-schedule-renewal-review-1", previousPolicy="5" * 64, policy="6" * 64,
                 policyRevision=23, policyExpiresUnix=NOW + 3600, schedule=config)
    return snapshot(**{**extra, **changes})


class SourceRenewalUITests(unittest.TestCase):
    def setUp(self):
        clock = patch.object(ui, "datetime", Clock)
        clock.start()
        self.addCleanup(clock.stop)

    def test_review_requires_explicit_receiver_confirmation(self):
        for lang, title, check, scope, submit in (
            ("ru", "Продление разрешения источника", "владелец уже установил",
             "Копирование автоматически не начнётся", "Сохранить на источнике"),
            ("en", "Renew source authorization", "owner has already installed",
             "No backup will start automatically", "Save on source"),
        ):
            html = ui.render(snapshot(), TOKEN, lang)
            self.assertIn(f'<h1 id="renewal-title">{title}</h1>', html)
            self.assertIn('id="renewal-review" aria-labelledby="renewal-title" data-phase="IDLE"', html)
            self.assertIn(f'<code id="renewal-digest">{CANDIDATE}</code>', html)
            for text in (check, scope, "Архив &lt;one&gt;", "A &amp; B", "<dd>12</dd>", "<dd>19</dd>",
                         "<dd>0</dd>", "2024-01-01 00:00:00 UTC", "2024-01-02 00:00:00 UTC",
                         "2024-01-03 00:00:00 UTC"):
                self.assertIn(text, html)
            for text in (GENERATION, PRIVATE, "Hidden source", "Hidden receiver", "<script", "http-equiv",
                         "a" * 64, "b" * 64, 'id="renewed-source"', 'id="schedule"'):
                self.assertNotIn(text, html)
            self.assertEqual(html.count("href="), 2)
            form, = Forms(html).forms
            attrs = form["attrs"]
            self.assertEqual((attrs["id"], attrs["method"], attrs["action"]), ("renewal-form", "post", "/action"))
            self.assertEqual(attrs["aria-labelledby"], "renewal-title")
            fields = {item["name"]: item for item in form["inputs"]}
            self.assertEqual(len(form["inputs"]), 5)
            self.assertEqual(set(fields), {"token", "action", "approval", "lang", "receiverReady"})
            for name, value in (("token", TOKEN), ("action", "renewal-apply"), ("approval", APPROVAL), ("lang", lang)):
                self.assertEqual(fields[name], dict(type="hidden", name=name, value=value))
            self.assertEqual(html.count(TOKEN), 1)
            self.assertEqual(html.count(APPROVAL), 1)
            consent = fields["receiverReady"]
            self.assertEqual((consent["id"], consent["type"], consent["value"]), ("receiver-ready", "checkbox", "yes"))
            self.assertIn("required", consent)
            self.assertNotIn("checked", consent)
            self.assertIn('for="receiver-ready"', html)
            for key in consent["aria-describedby"].split():
                self.assertIn(f'id="{key}"', html)
            self.assertEqual(form["buttons"], [dict(id="renewal-apply", type="submit")])
            self.assertIn(f">{submit}</button>", html)

    def test_renewal_preserves_full_grant_time_range(self):
        for lang in ("ru", "en"):
            html = ui.render(snapshot(candidateExpiresUnix=1 << 40), TOKEN, lang)
            self.assertIn(f"(UTC) {1 << 40}", html)
            self.assertEqual(Forms(html).actions(), ["renewal-apply"])
            invalid = ui.render(snapshot(candidateExpiresUnix=(1 << 40) + 1), TOKEN, lang)
            self.assertNotIn("<form", invalid)

    def test_completed_source_uses_current_grant_and_ignores_stale_controls(self):
        view = snapshot(currentDigest="e" * 64, currentExpiresUnix=NOW + 60,
                        phase="COMPLETE", sequence=17, generation=GENERATION)
        for lang in ("ru", "en"):
            html = ui.render(view, TOKEN, lang)
            self.assertIn('data-phase="COMPLETE"', html)
            self.assertIn("<dd>17</dd>", html)
            self.assertIn(f"<code>{GENERATION}</code>", html)
            self.assertIn("2024-01-02 00:01:00 UTC", html)
            self.assertNotIn("e" * 64, html)
            self.assertEqual(Forms(html).actions(), ["renewal-apply"])
            stale = dict(view, phase="RUNNING", manual=dict(canPause=True), history=[PRIVATE],
                         schedule=dict(phase="RUNNING", enabled=True), renewed=dict(revision=12, expiresUnix=NOW + 60),
                         renewal=dict(view["renewal"], path=PRIVATE, key=PRIVATE, endpoint=PRIVATE))
            self.assertEqual(ui.render(stale, TOKEN, lang), html)

    def test_unverified_or_conflicting_proposal_has_no_actions(self):
        invalid = [dict(snapshot(), expiredStatus={}), dict(snapshot(), selected="other-missing"),
                   dict(snapshot(), renewal=None), dict(snapshot(), profiles=[])]
        for changes in (dict(phase="PREPARING"), dict(phase="ACTIVE"), dict(phase="COMPLETE"),
                        dict(sequence=1, generation=GENERATION), dict(generation=GENERATION),
                        dict(phase="COMPLETE", sequence=1), dict(sequence=True), dict(applied=True),
                        dict(format="old"), dict(approval='"><script>'), dict(currentRevision=True),
                        dict(candidateRevision=12), dict(candidateDigest="b" * 64), dict(candidateDigest=PRIVATE),
                        dict(candidateNotBefore=NOW + 1), dict(candidateExpiresUnix=NOW),
                        dict(currentExpiresUnix=NOW + 86400), dict(currentExpiresUnix=0)):
            invalid.append(snapshot(**changes))
        for lang in ("ru", "en"):
            for view, token in [(item, TOKEN) for item in invalid] + [(snapshot(), "")]:
                html = ui.render(view, token, lang)
                self.assertIn('id="renewal-unavailable" role="alert"', html)
                for marker in ("<form", "<button", "<script", TOKEN, APPROVAL, CANDIDATE, PRIVATE):
                    self.assertNotIn(marker, html)

    def test_scheduled_review_shows_both_policies_and_preserves_receiver_consent(self):
        for lang, paused, resume, confirm, manual in (
            ("ru", "Расписание останется на паузе", "включите расписание отдельно",
             "Подтверждаю замену разрешения и политики на источнике", "ручное копирование"),
            ("en", "The schedule will remain paused", "enable the schedule separately",
             "I agree to replace the authorization and policy on the source", "manual backups"),
        ):
            baseline = Forms(ui.render(snapshot(), TOKEN, lang))
            for head in ({}, dict(phase="COMPLETE", sequence=17, generation=GENERATION)):
                view = scheduled(**head)
                html = ui.render(view, TOKEN, lang)
                self.assertIn('id="renewal-schedule" data-phase="PAUSED"', html)
                self.assertIn('<span id="renewal-policy-revision">23</span>', html)
                self.assertIn('<span id="renewal-policy-expires"><time datetime="2024-01-02T01:00:00Z">', html)
                for marker, key in (("previous-policy", "previousPolicy"), ("policy", "policy"),
                                    ("digest", "candidateDigest")):
                    fingerprint = view["renewal"][key]
                    self.assertIn(f'<code id="renewal-{marker}">{fingerprint}</code>', html)
                for text in (paused, resume, confirm, "2024-01-02 01:00:00 UTC", "<dd>90</dd>",
                             "Архив &lt;one&gt;", "A &amp; B"):
                    self.assertIn(text, html)
                self.assertEqual(GENERATION in html, bool(head))
                for text in (manual, PRIVATE, "Hidden receiver", "http-equiv", "<script", 'id="schedule"'):
                    self.assertNotIn(text, html)
                self.assertEqual(Forms(html).forms, baseline.forms)
                self.assertEqual(html.count(APPROVAL), 1)
                self.assertEqual(html.count(TOKEN), 1)

    def test_scheduled_review_rejects_mixed_modes_and_unbound_policy(self):
        review = scheduled()["renewal"]
        invalid = [scheduled(**change) for change in (
            dict(format="outpost-source-renewal-review-1"), dict(policyRevision=True), dict(policyRevision=18),
            dict(policyRevision=1 << 53), dict(policyExpiresUnix=NOW), dict(policyExpiresUnix=NOW + 86401),
            dict(policyExpiresUnix=float(NOW + 3600)), dict(policy=review["previousPolicy"]),
            dict(previousPolicy=PRIVATE), dict(policy="C" * 64), dict(policy='"><script>'), dict(path=PRIVATE),
            dict(applied=True), dict(phase="ACTIVE"), dict(phase="COMPLETE", sequence=17))]
        for key in ("previousPolicy", "policy", "policyRevision", "policyExpiresUnix", "schedule"):
            missing = scheduled()
            del missing["renewal"][key]
            invalid.extend((missing, snapshot(**{key: review[key]})))
        self.assert_no_schedule_consent(invalid)

    def test_scheduled_review_requires_a_disabled_local_configuration(self):
        config = scheduled()["renewal"]["schedule"]
        assignment = dict(assignmentService="7" * 64, assignmentDigest="8" * 64, assignmentPolicy="9" * 64,
                          assignmentRevision=7, assignmentAppliedUnix=NOW - 7200, assignmentUntilUnix=NOW + 1200)
        invalid = [scheduled(schedule=None), scheduled(schedule={})]
        for patch in (dict(enabled=True), dict(enabled=0), dict(format="other"), dict(revision=True),
                      dict(revision=0), dict(intervalSeconds=899), dict(intervalSeconds=901), dict(retrySeconds=5),
                      dict(attemptSeconds=599), dict(attemptSeconds=660), dict(startUnix=0), dict(operation=PRIVATE),
                      dict(relayAuthorityFile=PRIVATE, relayAuthoritySHA256="7" * 64), assignment):
            invalid.append(scheduled(schedule={**config, **patch}))
        self.assert_no_schedule_consent(invalid)
        large = scheduled(schedule=dict(config, attemptSeconds=86400))
        large["profiles"][1]["limitBytes"] = (64 << 20) + 1
        self.assertEqual(Forms(ui.render(large, TOKEN, "en")).actions(), ["renewal-apply"])

    def assert_no_schedule_consent(self, views):
        for lang in ("ru", "en"):
            for index, view in enumerate(views):
                with self.subTest(lang=lang, index=index):
                    html = ui.render(view, TOKEN, lang)
                    self.assertIn('id="renewal-unavailable" role="alert"', html)
                    for text in ("<form", "<script", PRIVATE, TOKEN, APPROVAL, CANDIDATE, "5" * 64, "6" * 64):
                        self.assertNotIn(text, html)

    def test_scheduled_installation_notice_leaves_resume_explicit(self):
        view = scheduled()
        del view["renewal"]
        view.update(phase="READY", message="", sequence=0, generation="", history=[],
                    schedule=dict(phase="PAUSED", enabled=False, revision=8, intervalMinutes=90, nextUnix=0,
                                  retryUnix=0, lastCompletedUnix=0, attempts=0, errorCode="", pending=False))
        for lang in ("ru", "en"):
            baseline = Forms(ui.render(view, TOKEN, lang))
            html = ui.render(dict(view, renewed=dict(revision=19, expiresUnix=NOW + 86400)), TOKEN, lang)
            self.assertIn('id="renewed-source" role="status"', html)
            self.assertNotIn('id="renewal-review"', html)
            self.assertEqual(Forms(html).forms, baseline.forms)
            self.assertEqual(Forms(html).actions(), ["schedule-enable"])

    def test_installed_notice_keeps_ordinary_manual_controls(self):
        view = snapshot()
        del view["renewal"]
        view.update(phase="READY", message="", sequence=0, generation="", history=[])
        for lang, notice in (("ru", "На источнике установлено разрешение редакции 19"),
                             ("en", "Authorization revision 19 is installed on the source")):
            baseline = ui.render(view, TOKEN, lang)
            self.assertNotIn('id="renewed-source"', baseline)
            html = ui.render(dict(view, renewed=dict(revision=19, expiresUnix=NOW + 86400)), TOKEN, lang)
            self.assertIn('id="renewed-source" role="status"', html)
            self.assertIn(notice, html)
            self.assertIn("2024-01-03 00:00:00 UTC", html)
            self.assertEqual(Forms(html).actions(), ["capture"])
            self.assertEqual(Forms(html).forms, Forms(baseline).forms)
            self.assertNotIn(APPROVAL, html)
            invalid = dict(view, renewed=dict(revision=True, expiresUnix=PRIVATE))
            self.assertEqual(ui.render(invalid, TOKEN, lang), baseline)


if __name__ == "__main__":
    unittest.main()
