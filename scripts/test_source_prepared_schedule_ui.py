#!/usr/bin/env python3
"""Check prepared export scheduling using synthetic console snapshots."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui


PRIVATE = "/private/never-render"
GENERATION = "b" * 64
PROFILE = dict(id="archive", label="Archive", target="Receiver", limitBytes=128 << 20,
               exportMethod="sqlite-online-backup-v1", consistency="application", exclusions=[PRIVATE])
DIRECT = dict(id="tree", label="Files", target="Receiver")
RETRY = {"ru": "Производитель не выпустил новый подтверждённый экспорт. Новая резервная копия не создана.",
         "en": "The producer has not published a new verified export. No new backup was created."}
PRODUCER = {"ru": "Расписание резервного копирования его не запускает.",
            "en": "The backup schedule does not start the producer."}


def snapshot(*, previous=True, **schedule_changes):
    schedule = dict(phase="RETRY_WAIT", enabled=True, revision=3, intervalMinutes=90, attemptMinutes=15,
                    nextUnix=1704072600, retryUnix=1704067380, attempts=2, errorCode="EXPORT_NOT_ADVANCED",
                    lastCompletedUnix=1704067320 if previous else 0, pending=False)
    schedule.update(schedule_changes)
    view = dict(phase="COMPLETE" if previous else "READY", message="", selected="archive", profiles=[PROFILE],
                sequence=3 if previous else 0, generation=GENERATION if previous else "", history=[],
                revision="a" * 40, schedule=schedule)
    if previous:
        view["prepared"] = dict(method=PROFILE["exportMethod"], producerSequence=17, snapshotUnix=1704067200,
                                completedUnix=1704067260, attestation="producer-signed")
    return view


def panel(html):
    return html.split('<section class="schedule"', 1)[1].split("</section>", 1)[0]


class PreparedScheduleUITests(unittest.TestCase):
    def test_retry_keeps_confirmed_backup_and_export_evidence(self):
        for lang, previous, next_retry, limit in (
                ("ru", "Предыдущая копия подтверждена", "Следующая попытка", "Лимит времени на одну попытку в минутах"),
                ("en", "Previous backup confirmed", "Next retry", "Time limit per attempt in minutes")):
            with self.subTest(lang=lang):
                html = ui.render(snapshot(), "token", lang)
                schedule = panel(html)
                for text in (RETRY[lang], PRODUCER[lang], next_retry, "2024-01-01 00:03:00 UTC",
                             "2024-01-01 00:02:00 UTC", f"<dt>{limit}</dt><dd>15</dd>", "EXPORT_NOT_ADVANCED"):
                    self.assertIn(text, schedule)
                for text in (previous, 'data-export-sequence="17"', "2024-01-01 00:00:00 UTC",
                             "2024-01-01 00:01:00 UTC", PROFILE["exportMethod"], "134217728"):
                    self.assertIn(text, html)
                self.assertNotIn(GENERATION, schedule)
                self.assertNotIn(PRIVATE, html)
                self.assertNotIn('name="action" value="capture"', html)
                self.assertNotIn("The receiver confirmed receipt of the backup." if lang == "en"
                                 else "Приём резервной копии подтверждён.", html)

    def test_retry_before_any_receipt_does_not_claim_success(self):
        for lang, previous, empty in (
                ("ru", "Предыдущая копия подтверждена", "Пока нет"),
                ("en", "Previous backup confirmed", "None yet")):
            with self.subTest(lang=lang):
                html = ui.render(snapshot(previous=False), "token", lang)
                self.assertIn(RETRY[lang], panel(html))
                self.assertIn(empty, panel(html))
                self.assertNotIn(previous, html)
                self.assertNotIn('id="prepared-export"', html)
                self.assertNotIn('name="action" value="capture"', html)

    def test_requires_exactly_one_selected_direct_prepared_profile(self):
        view = snapshot()
        for overrides in (dict(selected=""), dict(selected="unknown"), dict(profiles=[DIRECT]),
                          dict(selected="tree", profiles=[PROFILE, DIRECT]), dict(profiles=[PROFILE, DIRECT]),
                          dict(profiles=[PROFILE, PROFILE]), dict(profiles=[dict(PROFILE, standby=True)]),
                          dict(profiles=[dict(PROFILE, consistency="filesystem")])):
            with self.subTest(overrides=overrides):
                schedule = panel(ui.render(dict(view, **overrides), "token", "en"))
                self.assertNotIn(RETRY["en"], schedule)
                self.assertNotIn(PRODUCER["en"], schedule)

    def test_retry_requires_local_wait_with_matching_error(self):
        for change in (dict(errorCode="IO_UNAVAILABLE"), dict(phase="READY"), dict(enabled=False)):
            with self.subTest(change=change):
                schedule = panel(ui.render(snapshot(**change), "token", "en"))
                self.assertNotIn(RETRY["en"], schedule)
        delegated = dict(delegated=True, authority="c" * 64, hold=False, minimumMinutes=60,
                         assignmentRevision=7, assignmentUntilUnix=1704072600,
                         acknowledged=True, offline=False, blocked=False)
        for change in (dict(delegated=True), dict(authority="c" * 64), delegated):
            with self.subTest(change=change):
                schedule = panel(ui.render(snapshot(**change), "token", "en"))
                self.assertNotIn(RETRY["en"], schedule)
                self.assertNotIn(PRODUCER["en"], schedule)

    def test_enable_describes_export_check_and_running_preserves_previous_export(self):
        for lang, first_check in (
                ("ru", "Проверить наличие нового экспорта сразу после включения расписания."),
                ("en", "Check for a new export as soon as the schedule is enabled.")):
            with self.subTest(lang=lang):
                paused = snapshot(phase="PAUSED", enabled=False, errorCode="")
                paused["message"] = "EXPORT_HEAD_CONFIRMED"
                html = ui.render(paused, "token", lang)
                self.assertIn(PRODUCER[lang], panel(html))
                self.assertIn(first_check, panel(html))
                self.assertNotIn('name="action" value="capture"', html)
                self.assertNotIn("confirm a new backup separately" if lang == "en"
                                 else "отдельно подтвердите запуск", html)
                running = snapshot(phase="RUNNING", errorCode="")
                running["profiles"] = [dict(PROFILE, exportMethod="btrfs-readonly-snapshot-v1",
                                            consistency="filesystem")]
                running["prepared"]["method"] = "btrfs-readonly-snapshot-v1"
                html = ui.render(running, "token", lang)
                self.assertIn(PRODUCER[lang], panel(html))
                self.assertIn('data-export-sequence="17"', html)


if __name__ == "__main__":
    unittest.main()
