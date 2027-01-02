#!/usr/bin/env python3
"""Local source console views for a preinstalled, producer-signed export."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui


PRIVATE = "/private/never-render"
METHODS = (
    ("application", "sqlite-online-backup-v1", "Готовый экспорт приложения", "Prepared application export"),
    ("filesystem", "btrfs-readonly-snapshot-v1", "Готовый экспорт файловой системы", "Prepared filesystem export"),
)
DIRECT = dict(id="tree", label="Files", target="B")


def snapshot(consistency="application", method="sqlite-online-backup-v1"):
    profile = dict(id="archive", label="Archive", target="A", limitBytes=64 << 20,
                   exportMethod=method, consistency=consistency, exclusions=[PRIVATE])
    export = dict(method=method, producerSequence=17, snapshotUnix=1704067200,
                  completedUnix=1704067265, attestation="producer-signed")
    return dict(phase="COMPLETE", message="", selected="archive", profiles=[profile, DIRECT],
                prepared=export, revision="a" * 40, sequence=3, generation="b" * 64, history=[])


class SourcePreparedUITests(unittest.TestCase):
    def test_profile_choice_and_capture_explain_existing_export(self):
        for consistency, method, ru, en in METHODS:
            for lang, title, hint in (("ru", ru, "Панель не создаёт снимок"),
                                      ("en", en, "The console does not create a snapshot")):
                view = snapshot(consistency, method)
                del view["prepared"]
                for phase, selected, action in (("UNCONFIGURED", "", "configure"), ("READY", "archive", "capture")):
                    with self.subTest(lang=lang, phase=phase, method=method):
                        html = ui.render(dict(view, phase=phase, selected=selected, sequence=0, generation=""), "token", lang)
                        for text in (title, method, hint, f'name="action" value="{action}"', 'name="confirm" value="yes" required'):
                            self.assertIn(text, html)
                        self.assertEqual(html.count('<form '), 1)
                        self.assertNotIn('id="prepared-export"', html)
                        self.assertNotIn(PRIVATE, html)
                direct = ui.render(dict(view, selected="tree", phase="READY", sequence=0, generation=""), "token", lang)
                self.assertEqual(direct, ui.render(dict(view, selected="tree", profiles=[DIRECT], phase="READY",
                                                        sequence=0, generation=""), "token", lang))
                self.assertNotIn(method, direct)
                self.assertNotIn(hint, direct)

    def test_signed_export_dates_and_producer_number_are_separate_from_generation(self):
        for consistency, method, _, _ in METHODS:
            for lang in ("ru", "en"):
                with self.subTest(lang=lang, method=method):
                    html = ui.render(snapshot(consistency, method), "token", lang)
                    self.assertIn("Последнее завершённое поколение #3" if lang == "ru" else "Last completed generation #3", html)
                    self.assertEqual(html.count('id="prepared-export"'), 1)
                    card = html.split('<section id="prepared-export"', 1)[1].split("</section>", 1)[0]
                    for text in (method, 'data-export-sequence="17"', 'data-snapshot-unix="1704067200"',
                                 "Номер экспорта" if lang == "ru" else "Export number", "<dd>17</dd>",
                                 'datetime="2024-01-01T00:00:00Z">2024-01-01 00:00:00 UTC',
                                 'datetime="2024-01-01T00:01:05Z">2024-01-01 00:01:05 UTC'):
                        self.assertIn(text, card)
                    self.assertNotIn("<form", card)
                    self.assertNotIn(PRIVATE, html)
                    view = snapshot(consistency, method)
                    view["prepared"].update(producerSequence=(1 << 64) - 1, completedUnix=1704067200)
                    same = ui.render(view, "token", lang)
                    self.assertIn(f'data-export-sequence="{(1 << 64) - 1}"', same)
                    self.assertEqual(same.count("2024-01-01 00:00:00 UTC"), 2)

    def test_required_metadata_notice_stays_private_and_profile_bound(self):
        for lang, notice in (("ru", "Метаданные файлов"), ("en", "File metadata")):
            view = snapshot()
            self.assertNotIn(notice, ui.render(view, "token", lang))
            for phase in ("COMPLETE", "FAILED"):
                view.update(phase=phase, message="RESUME" if phase == "FAILED" else "")
                view["profiles"][0].update(requiredMetadata=True, requiredFileXattrs=[PRIVATE])
                page = ui.render(view, "token", lang)
                self.assertIn(notice, page)
                self.assertNotIn(PRIVATE, page)
                self.assertNotIn("requiredFileXattrs", page)
                self.assertEqual('id="prepared-export"' in page, phase == "COMPLETE")

    def test_metadata_retry_identifies_incomplete_backup_and_retains_previous_export(self):
        for lang, notice in (("ru", "Копия не завершена"), ("en", "Backup incomplete")):
            view = snapshot()
            view["profiles"] = [dict(view["profiles"][0], requiredMetadata=True)]
            view["schedule"] = dict(phase="RETRY_WAIT", enabled=True, revision=3, intervalMinutes=90,
                                    attemptMinutes=15, nextUnix=1704072600, retryUnix=1704067380, attempts=2,
                                    errorCode="REQUIRED_FILE_METADATA", lastCompletedUnix=1704067320, pending=False)
            page = ui.render(view, "token", lang)
            self.assertIn("REQUIRED_FILE_METADATA", page)
            self.assertIn(notice, page)
            self.assertIn('data-export-sequence="17"', page)
            self.assertNotIn(PRIVATE, page)
            view["schedule"]["errorCode"] = "IO_UNAVAILABLE"
            self.assertNotIn(notice, ui.render(view, "token", lang))

    def test_incomplete_or_unbound_export_does_not_claim_confirmation(self):
        view = snapshot()
        export, profile = view["prepared"], view["profiles"][0]
        invalid = [None, [], {}, dict(export, root=PRIVATE), dict(export, method="other"),
                   dict(export, attestation="unsigned"), dict(export, completedUnix=1704067199),
                   dict(export, completedUnix=1 << 40), dict(export, producerSequence=1 << 64)]
        invalid.extend({k: v for k, v in export.items() if k != key} for key in export)
        for key in ("producerSequence", "snapshotUnix", "completedUnix"):
            invalid.extend(dict(export, **{key: v}) for v in (True, 0, -1, str(export[key]), float(export[key])))
        cases = [dict(view, prepared=item) for item in invalid]
        cases.extend(dict(view, phase=phase) for phase in ("READY", "FAILED", "RUNNING", "BLOCKED"))
        cases.extend([dict(view, selected="tree"), dict(view, selected=""), dict(view, profiles=[profile, profile]),
                      dict(view, sequence=True), dict(view, generation="bad"),
                      dict(view, profiles=[dict(profile, consistency="filesystem")])])
        for missing in ("exportMethod", "consistency"):
            cases.append(dict(view, profiles=[{k: v for k, v in profile.items() if k != missing}]))
        for bad in (PRIVATE, "<script>", "m" * 65, [], None):
            cases.append(dict(view, profiles=[dict(profile, exportMethod=bad)], prepared=dict(export, method=bad)))
        for lang in ("ru", "en"):
            for index, case in enumerate(cases):
                with self.subTest(lang=lang, index=index):
                    html = ui.render(case, "token", lang)
                    self.assertNotIn('id="prepared-export"', html)
                    self.assertNotIn("data-snapshot-unix=", html)
                    self.assertNotIn(PRIVATE, html)
                    self.assertNotIn("&lt;script&gt;", html)

    def test_export_not_advanced_preserves_last_confirmed_dates(self):
        view = snapshot()
        for lang, message in (("ru", "Новое поколение не создано"), ("en", "No new generation was created")):
            before = ui.render(view, "token", lang)
            after = ui.render(dict(view, message="EXPORT_NOT_ADVANCED"), "token", lang)
            self.assertIn(message, after)
            label = "Последнее завершённое поколение" if lang == "ru" else "Last completed generation"
            self.assertIn(f'{label} #3<code class="generation">{view["generation"]}</code>', after)
            self.assertNotIn(f"{label} #4", after)
            self.assertIn('id="prepared-export"', after)
            self.assertEqual(before.split('id="prepared-export"', 1)[1], after.split('id="prepared-export"', 1)[1])
            self.assertEqual(after.count('name="action" value="capture"'), 1)

    def test_export_head_confirmation_requires_separate_capture(self):
        view = snapshot()
        for lang, pending, notice, step in (
                ("ru", "Операция могла ещё не начаться", "Новая передача не запускалась",
                 "Проверьте подготовленный экспорт и отдельно подтвердите запуск"),
                ("en", "The operation may not have started", "No new transfer was started",
                 "Check the prepared export and confirm a new backup separately")):
            blocked = ui.render(dict(view, phase="BLOCKED", canRecheck=True), "token", lang)
            self.assertIn("data-manual-check", blocked)
            self.assertIn('name="action" value="check-capture"', blocked)
            self.assertIn(pending, blocked)
            self.assertNotIn('name="action" value="capture"', blocked)
            for phase in ("READY", "COMPLETE"):
                with self.subTest(lang=lang, phase=phase):
                    checked = dict(view, phase=phase, message="EXPORT_HEAD_CONFIRMED")
                    if phase == "READY":
                        checked.update(sequence=0, generation="")
                        del checked["prepared"]
                    html = ui.render(checked, "token", lang)
                    self.assertIn(notice, html)
                    self.assertIn(step, html)
                    self.assertIn('name="confirm" value="yes" required', html)
                    self.assertIn('name="action" value="capture"', html)
                    self.assertNotIn("data-manual-check", html)
                    self.assertEqual('id="prepared-export"' in html, phase == "COMPLETE")


if __name__ == "__main__":
    unittest.main()
