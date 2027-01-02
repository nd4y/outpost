#!/usr/bin/env python3
"""Check the local-to-service schedule transfer using synthetic snapshots."""
from pathlib import Path
import re
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_source_schedule_ui import Forms, SERVICE, TOKEN, delegation, page


class ScheduleAdoptionUITests(unittest.TestCase):
    def test_adoption_is_a_separate_confirmed_choice_with_read_only_terms(self):
        for lang, title, local, service, history, interval, hold, revision in (
            ("ru", "Передать управление центру", "Локальное расписание", "Сверьте идентификатор",
             "История копирования и лимит времени на одну попытку сохранятся",
             "Текущий интервал (90 мин.) станет минимумом для центра",
             "сначала снимите локальную блокировку", "новой редакцией в центре"),
            ("en", "Transfer control to the management service", "Local schedule", "Match this ID",
             "Backup history and the time limit per attempt will be preserved",
             "The current interval (90 min) becomes the service's minimum",
             "release the local hold first", "through a new revision from the management service"),
        ):
            with self.subTest(lang=lang):
                html = page(lang, "PAUSED", authority=SERVICE, adoptionAvailable=True, attemptMinutes=120)
                rendered = Forms(html)
                self.assertEqual(rendered.actions(), ["schedule-enable", "schedule-adopt"])
                enable, transfer = rendered.forms
                self.assertIn("intervalMinutes", [field["name"] for field in enable["inputs"]])
                self.assertEqual(transfer["attrs"]["method"], "post")
                self.assertEqual(transfer["attrs"]["action"], "/action")
                self.assertEqual(transfer["attrs"]["aria-labelledby"], "schedule-adopt")
                self.assertCountEqual([field["name"] for field in transfer["inputs"]],
                                      ["token", "lang", "action", "confirm"])
                fields = {field["name"]: field for field in transfer["inputs"]}
                for key, value in (("token", TOKEN), ("lang", lang), ("action", "schedule-adopt")):
                    self.assertEqual(fields[key], dict(type="hidden", name=key, value=value))
                confirm = fields["confirm"]
                self.assertEqual([confirm["type"], confirm["value"]], ["checkbox", "yes"])
                self.assertIn("required", confirm)
                self.assertNotIn("checked", confirm)
                self.assertIn(f'<label class="confirm" for="{confirm["id"]}">', html)
                self.assertEqual(transfer["buttons"], [dict(type="submit")])
                self.assertIn(f'<h3 id="schedule-adopt">{title}</h3>', html)
                ids = re.findall(r'\sid="([^"]+)"', html)
                self.assertEqual(len(ids), len(set(ids)))
                for ref in confirm["aria-describedby"].split():
                    self.assertIn(ref, ids)
                for text in (local, service, SERVICE, history, interval, hold, revision):
                    self.assertIn(text, html)

    def test_adoption_requires_an_explicit_offer_and_an_eligible_local_schedule(self):
        for lang in ("ru", "en"):
            for phase in ("ABSENT", "READY", "RUNNING", "RETRY_WAIT", "BLOCKED"):
                with self.subTest(lang=lang, phase=phase):
                    self.assertNotIn("schedule-adopt",
                                     Forms(page(lang, phase, authority=SERVICE, adoptionAvailable=True)).actions())
            for changes in (dict(adoptionAvailable=False), dict(adoptionAvailable=1), dict(pending=True),
                            dict(reconciling=True), dict(enabled=True), dict(errorCode="BLOCKED"),
                            dict(authority=""), dict(authority=SERVICE.upper()), dict(authority=3),
                            dict(authority="<script>invalid</script>")):
                with self.subTest(lang=lang, changes=changes):
                    snapshot = dict(authority=SERVICE, adoptionAvailable=True)
                    snapshot.update(changes)
                    html = page(lang, "PAUSED", **snapshot)
                    self.assertNotIn("schedule-adopt", Forms(html).actions())
                    self.assertNotIn("<script>invalid</script>", html)
            self.assertEqual(Forms(page(lang, "PAUSED", authority=SERVICE)).actions(), ["schedule-enable"])

    def test_adopted_schedule_keeps_only_the_local_hold_release(self):
        for lang, revision, floor, no_floor in (
            ("ru", "Локальная редакция до передачи", "Последняя редакция центра при передаче", "Пока нет"),
            ("en", "Local revision before transfer", "Last service revision seen at transfer", "None yet"),
        ):
            with self.subTest(lang=lang):
                delegated = delegation(hold=True, adoptedRevision=3, adoptedFloor=11)
                delegated["adoptionAvailable"] = True
                html = page(lang, "PAUSED", **delegated)
                self.assertEqual(Forms(html).actions(), ["schedule-release"])
                self.assertIn(f"<dt>{revision}</dt><dd>3</dd>", html)
                self.assertIn(f"<dt>{floor}</dt><dd>11</dd>", html)
                self.assertIn(f"<dt>{floor}</dt><dd>{no_floor}</dd>",
                              page(lang, "PAUSED", **dict(delegated, adoptedFloor=0)))
                invalid = page(lang, "PAUSED", **dict(delegated, adoptedRevision=True, adoptedFloor=-1))
                self.assertNotIn(revision, invalid)
                self.assertNotIn(floor, invalid)


if __name__ == "__main__":
    unittest.main()
