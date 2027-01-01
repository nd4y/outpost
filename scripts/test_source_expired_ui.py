#!/usr/bin/env python3
"""Read-only local source pages after a direct grant expires."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui


TOKEN = "never-render-token"
PRIVATE = "/private/never-render"
GENERATION = "b" * 64


def snapshot(phase, action, sequence):
    status = dict(format="outpost-source-expired-status-1", profile="a" * 64,
                  authorityDigest="c" * 64, expiresUnix=1704067200,
                  phase=phase, sequence=sequence, action=action)
    if sequence:
        status["generation"] = GENERATION
    return dict(selected="home", profiles=[dict(id="other", label="Hidden source", target="Hidden receiver"),
                                          dict(id="home", label="Архив <one>", target="A & B",
                                               exclusions=[PRIVATE])],
                revision="d" * 40, expiredStatus=status)


class SourceExpiredUITests(unittest.TestCase):
    def assert_read_only(self, html, lang):
        self.assertIn(f'<html lang="{lang}">', html)
        self.assertIn('href="/?lang=ru"', html)
        self.assertIn('href="/?lang=en"', html)
        self.assertEqual(html.count("href="), 2)
        for marker in ("<form", "<input", "<button", "<select", "<textarea", "<script", "http-equiv",
                       TOKEN, PRIVATE, "Hidden source", "Hidden receiver", "a" * 64, "c" * 64,
                       "The receiver confirmed receipt", "Приём резервной копии подтверждён"):
            self.assertNotIn(marker, html)

    def test_expired_status_explains_each_local_phase_and_next_step(self):
        for phase, action, sequence, ru, en in (
            ("IDLE", "RENEW_AUTHORITY", 0, "обновить разрешение на приёмнике", "renew authorization on the receiver"),
            ("COMPLETE", "RENEW_AUTHORITY", 17, "затем на источнике", "then on the source"),
            ("PREPARING", "RETIRE_UNSTARTED", 0, "снятие этого незапущенного задания", "retirement of this unstarted job"),
            ("PREPARING", "RETIRE_UNSTARTED", 17, "снятие этого незапущенного задания", "retirement of this unstarted job"),
            ("ACTIVE", "RECONCILE_RECEIVER", 0, "Не повторяйте задание", "Do not retry the job"),
            ("ACTIVE", "RECONCILE_RECEIVER", 17, "сверку этой операции с приёмником", "reconciliation of this operation"),
        ):
            for lang, step, title, mode, evidence, kit, empty in (
                ("ru", ru, "Срок разрешения источника истёк", "Только чтение",
                 "Текущее состояние приёмника не проверялось", "комплекта восстановления",
                 "В локальном журнале нет завершённых поколений"),
                ("en", en, "Source authorization expired", "Read only",
                 "The receiver's current state has not been checked", "recovery kit",
                 "No completed generation in the local journal"),
            ):
                with self.subTest(lang=lang, phase=phase, sequence=sequence):
                    html = ui.render(snapshot(phase, action, sequence), TOKEN, lang)
                    self.assert_read_only(html, lang)
                    self.assertIn(f'<section id="expired-source" aria-labelledby="expired-title" '
                                  f'data-phase="{phase}" data-action="{action}">', html)
                    self.assertIn(f'<h1 id="expired-title">{title}</h1>', html)
                    for text in (mode, step, evidence, kit, "Архив &lt;one&gt;", "A &amp; B",
                                 "2024-01-01 00:00:00 UTC", f"<code>{phase}</code>"):
                        self.assertIn(text, html)
                    self.assertEqual(GENERATION in html, sequence > 0)
                    self.assertEqual("#17" in html, sequence > 0)
                    self.assertEqual(empty in html, sequence == 0)
                    self.assertNotIn("#0", html.split("<main>", 1)[1])

    def test_expired_status_ignores_stale_controls_and_private_fields(self):
        view = snapshot("ACTIVE", "RECONCILE_RECEIVER", 17)
        for lang in ("ru", "en"):
            expected = ui.render(view, TOKEN, lang)
            stale = dict(view, phase="COMPLETE", message="RESUME", canRecheck=True, history=[PRIVATE],
                         sequence=18, generation="e" * 64, manual=dict(canPause=True),
                         schedule=dict(phase="RUNNING", enabled=True, policyReviewAvailable=True),
                         expiredStatus=dict(view["expiredStatus"], operation=PRIVATE, path=PRIVATE, token=TOKEN))
            self.assertEqual(ui.render(stale, TOKEN, lang), expected)

    def test_invalid_expired_status_never_reopens_capture(self):
        view = snapshot("COMPLETE", "RENEW_AUTHORITY", 17)
        view.update(phase="READY", message="", history=[], sequence=0, generation="")
        for lang, unknown in (("ru", "Состояние источника неизвестно"), ("en", "Source status unknown")):
            for change in (None, dict(format="other"), dict(phase="IDLE"), dict(phase="ACTIVE"),
                           dict(phase="ACTIVE", action="RECONCILE_RECEIVER", sequence=(1 << 64) - 1),
                           dict(action="RETIRE_UNSTARTED"), dict(generation="<script>"),
                           dict(sequence=True), dict(sequence=0), dict(sequence=1 << 64),
                           dict(expiresUnix=0), dict(expiresUnix=1 << 40), dict(authorityDigest=PRIVATE)):
                status = None if change is None else dict(view["expiredStatus"], **change)
                html = ui.render(dict(view, expiredStatus=status), TOKEN, lang)
                self.assert_read_only(html, lang)
                self.assertIn(unknown, html)
                self.assertNotIn(GENERATION, html)
            for selected in ("", "missing"):
                html = ui.render(dict(view, selected=selected), TOKEN, lang)
                self.assert_read_only(html, lang)
                self.assertIn(unknown, html)


if __name__ == "__main__":
    unittest.main()
