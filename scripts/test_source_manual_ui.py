#!/usr/bin/env python3
"""Check manual capture progress and local pause with synthetic snapshots."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui
from source_control import PinnedControl
from test_source_schedule_ui import Forms, check_attempt_input


TOKEN = 'token" & <private>'
PRIVATE = "/private/never-render"


def page(lang, *, source="RUNNING", schedule=None, profiles=(), selected="", can_recheck=False, **changes):
    manual = dict(phase="CAPTURING", elapsedSeconds=73, canPause=True, pauseRequested=False,
                  operation=PRIVATE, path=PRIVATE, error=PRIVATE)
    manual.update(changes)
    view = dict(phase=source, message="RESUME" if source == "FAILED" else "", profiles=profiles,
                selected=selected, sequence=0, generation="", history=[], revision="a" * 40,
                schedule=schedule, manual=manual, canRecheck=can_recheck)
    return ui.render(view, TOKEN, lang)


class SourceManualUITests(unittest.TestCase):
    def test_capture_and_resume_offer_attempt_limit_only_above_64_mib(self):
        profile = dict(id="source", label="Source", target="A")
        for lang in ("ru", "en"):
            for source, action in (("READY", "capture"), ("COMPLETE", "capture"), ("FAILED", "resume")):
                for limit in (None, "107374182400", 1 << 20, 64 << 20, (64 << 20) + 1, 100 << 30):
                    selected = profile if limit is None else dict(profile, limitBytes=limit)
                    html = page(lang, source=source, selected="source", profiles=[selected])
                    forms = Forms(html)
                    self.assertEqual(forms.actions(), [action])
                    form, = forms.forms
                    fields = {item["name"]: item for item in form["inputs"]}
                    expected = ["token", "lang", "action", "confirm"]
                    if limit in ((64 << 20) + 1, 100 << 30):
                        expected.append("attemptMinutes")
                        check_attempt_input(self, html, fields["attemptMinutes"], lang)
                    self.assertCountEqual([field["name"] for field in form["inputs"]], expected)
            for source in ("BLOCKED", "UNCONFIGURED"):
                html = page(lang, source=source, selected="source", can_recheck=True,
                            profiles=[dict(profile, limitBytes=100 << 30)])
                self.assertNotIn('name="attemptMinutes"', html)

    def test_manual_attempt_limit_is_read_only_while_running(self):
        profile = dict(id="source", label="Source", target="A", limitBytes=100 << 30)
        for lang, label, unknown in (("ru", "Лимит времени на одну попытку в минутах", "Неизвестно"),
                                     ("en", "Time limit per attempt in minutes", "Unknown")):
            self.assertNotIn(label, page(lang))
            for minutes in (10, 90, 1440, 9, 1441, "<script>"):
                html = page(lang, profiles=[profile], selected="source", attemptMinutes=minutes)
                value = minutes if minutes in (10, 90, 1440) else unknown
                self.assertIn(f"<dt>{label}</dt><dd>{value}</dd>", html)
                self.assertNotIn("<script>", html)
                self.assertNotIn('name="attemptMinutes"', html)
                self.assertEqual(Forms(html).actions(), ["pause-capture"])

    def test_manual_progress_localizes_each_stage_without_claiming_success(self):
        for phase, ru, en in (
            ("STARTING", "Подготовка к запуску", "Starting"),
            ("PLANNED", "План составлен", "Plan ready"),
            ("CAPTURING", "Обработка файлов", "Processing files"),
            ("SEALED", "Каталог поколения сформирован", "Generation catalog sealed"),
            ("WAITING_COPIES", "Ожидание копий", "Waiting for copies"),
            ("CHECKPOINTED", "Контрольная точка сохранена", "Checkpoint saved"),
            ("RELEASING", "Завершение работы с источником", "Releasing the source"),
            ("RELEASED", "Источник освобождён", "Source released"),
            ("ACKNOWLEDGING", "Сверка с приёмником", "Confirming receipt with the receiver"),
            ("COMPLETE", "Агент закончил обработку", "Agent finished processing"),
            ("VERIFYING", "Проверка результата", "Verifying the result"),
        ):
            for lang, stage, receipt, success in (
                ("ru", ru, "проверить подтверждение приёмника", "Приём резервной копии подтверждён"),
                ("en", en, "verify the receiver's receipt", "The receiver confirmed receipt"),
            ):
                with self.subTest(lang=lang, phase=phase):
                    html = page(lang, phase=phase, canPause=False, completedFiles=7, totalFiles=7,
                                observedUnix=1704067200)
                    self.assertIn(f"<dd>{stage}</dd>", html)
                    self.assertIn("7 из 7" if lang == "ru" else "7 of 7", html)
                    self.assertIn("73 с" if lang == "ru" else "73 s", html)
                    self.assertIn('<time datetime="2024-01-01T00:00:00Z">2024-01-01 00:00:00 UTC</time>', html)
                    self.assertIn(receipt, html)
                    self.assertNotIn(success, html)
                    self.assertNotIn(PRIVATE, html)
                    self.assertEqual(Forms(html).forms, [])

    def test_manual_missing_measurements_are_distinct_from_zero(self):
        for lang, unknown in (("ru", "Неизвестно"), ("en", "Unknown")):
            with self.subTest(lang=lang):
                html = page(lang, phase="STARTING")
                self.assertEqual(html.count(f"<dd>{unknown}</dd>"), 2)
                self.assertNotIn("<progress", html)
                self.assertNotIn("<time ", html)
                html = page(lang, elapsedSeconds=0, completedFiles=0, totalFiles=3)
                self.assertIn("0 из 3" if lang == "ru" else "0 of 3", html)
                self.assertIn("<dd>0 с</dd>" if lang == "ru" else "<dd>0 s</dd>", html)
                self.assertIn('<progress id="manual-progress" aria-labelledby="manual-files"', html)
                self.assertIn('value="0" max="3"', html)
                self.assertIn('id="manual-files"', html)
                self.assertNotIn("<progress", page(lang, completedFiles=4, totalFiles=3))
                partial = page(lang, totalFiles=3)
                self.assertNotIn("<progress", partial)
                self.assertIn("Неизвестно (по плану 3)" if lang == "ru" else "Unknown (3 planned)", partial)
                self.assertIn("<dd>2</dd>", page(lang, completedFiles=2))
                html = page(lang, phase=PRIVATE, observedUnix=PRIVATE, elapsedSeconds=PRIVATE,
                            completedFiles=PRIVATE, totalFiles=PRIVATE)
                self.assertNotIn(PRIVATE, html)

    def test_manual_current_file_read_is_separate_from_entries_and_delivery(self):
        limit = 128 << 30
        for lang, entries, links, label, note, success in (
            ("ru", "Обработано записей", "Жёсткие ссылки", "Прочитано байтов из текущего файла",
             "Приём ещё не подтверждён", "Приём резервной копии подтверждён"),
            ("en", "Entries processed", "Hard links", "Bytes read from the current file",
             "Delivery is still unconfirmed", "The receiver confirmed receipt"),
        ):
            for read in (1, limit):
                with self.subTest(lang=lang, read=read):
                    html = page(lang, completedFiles=0, totalFiles=1, currentFileBytes=read, currentFileSize=limit)
                    self.assertIn(f'<dt id="manual-files">{entries}</dt>', html)
                    self.assertIn(links, html)
                    self.assertIn('value="0" max="1"', html)
                    self.assertIn("0 из 1" if lang == "ru" else "0 of 1", html)
                    self.assertIn(f'<dt id="manual-bytes">{label}</dt>', html)
                    self.assertIn('<progress id="manual-read" aria-labelledby="manual-bytes"', html)
                    self.assertIn(f'value="{read}" max="{limit}"', html)
                    self.assertIn(f"{read} из {limit}" if lang == "ru" else f"{read} of {limit}", html)
                    self.assertEqual(note in html, read == limit)
                    self.assertNotIn(success, html)
                    self.assertEqual(Forms(html).actions(), ["pause-capture"])

    def test_manual_current_file_requires_a_bounded_pair_during_capture(self):
        for read, size in ((None, 5), (1, None), (0, 5), (-1, 5), (6, 5), (1, (128 << 30) + 1),
                           (True, 1), (1, True), (1.0, 2), (1, 2.0), (PRIVATE, 5), (1, PRIVATE)):
            with self.subTest(read=read, size=size):
                html = page("en", currentFileBytes=read, currentFileSize=size)
                self.assertNotIn('id="manual-bytes"', html)
                self.assertNotIn("<progress", html)
                self.assertNotIn(PRIVATE, html)
        for phase in ("PLANNED", "SEALED", "COMPLETE", "VERIFYING"):
            html = page("ru", phase=phase, currentFileBytes=1, currentFileSize=1)
            self.assertNotIn('id="manual-bytes"', html)
            self.assertNotIn("<progress", html)

    def test_manual_pause_requires_only_confirmed_current_action(self):
        for lang, scope, outcome, refresh in (
            ("ru", "только этого ручного копирования", "задание может завершиться", "Обновить состояние"),
            ("en", "only this manual backup", "job may finish", "Refresh status"),
        ):
            with self.subTest(lang=lang):
                html = page(lang, schedule={"phase": "ABSENT", "enabled": False})
                self.assertNotIn('id="schedule"', html)
                self.assertNotIn("<script", html)
                self.assertIn(f'<a href="/?lang={lang}">{refresh}</a>', html)
                self.assertIn(scope, html)
                self.assertIn(outcome, html)
                self.assertNotIn(TOKEN, html)
                form, = Forms(html).forms
                self.assertEqual(form["attrs"]["method"], "post")
                self.assertEqual(form["attrs"]["action"], "/action")
                self.assertEqual(form["attrs"]["aria-labelledby"], "manual")
                self.assertIn('id="manual"', html)
                self.assertCountEqual([f["name"] for f in form["inputs"]], ["token", "lang", "action", "confirm"])
                fields = {f["name"]: f for f in form["inputs"]}
                for key, value in (("token", TOKEN), ("lang", lang), ("action", "pause-capture")):
                    self.assertEqual(fields[key]["type"], "hidden")
                    self.assertEqual(fields[key]["value"], value)
                confirm = fields["confirm"]
                self.assertEqual(confirm["type"], "checkbox")
                self.assertEqual(confirm["value"], "yes")
                self.assertIn("required", confirm)
                self.assertNotIn("checked", confirm)
                self.assertIn(f'id="{confirm["aria-describedby"]}"', html)
                button, = form["buttons"]
                self.assertEqual(button["type"], "submit")
                self.assertIn("data-manual-pause", button)
                self.assertNotIn("disabled", button)

    def test_manual_pause_pending_and_unavailable_prevent_repeat(self):
        for lang in ("ru", "en"):
            for can_pause in (True, False):
                html = page(lang, canPause=can_pause, pauseRequested=True)
                self.assertIn("Пауза запрошена" if lang == "ru" else "Pause requested", html)
                self.assertIn("может завершиться" if lang == "ru" else "may finish", html)
                self.assertEqual(Forms(html).forms, [])
            html = page(lang, canPause=False)
            self.assertIn("пауза недоступна" if lang == "ru" else "Pausing is unavailable", html)
            self.assertEqual(Forms(html).forms, [])
            for state, actions in (("COMPLETE", ["capture"]), ("FAILED", ["resume"]), ("BLOCKED", [])):
                html = page(lang, source=state)
                self.assertNotIn('id="manual"', html)
                self.assertEqual(Forms(html).actions(), actions)

    def test_manual_pause_remains_available_when_policy_blocks_new_work(self):
        for lang in ("ru", "en"):
            for status in ("offline", "unconfirmed", "changed", "rejected", "invalid"):
                with self.subTest(lang=lang, status=status):
                    control = SimpleNamespace(refresh=lambda: status == "offline", revision=7, status=status)
                    running = PinnedControl.decorate(control, page(lang), lang)
                    form, = Forms(running).forms
                    self.assertEqual(Forms(running).actions(), ["pause-capture"])
                    self.assertNotIn("disabled", form["buttons"][0])
                    ready = PinnedControl.decorate(control, page(lang, source="READY"), lang)
                    form, = Forms(ready).forms
                    self.assertEqual("disabled" in form["buttons"][0], status != "offline")


if __name__ == "__main__":
    unittest.main()
