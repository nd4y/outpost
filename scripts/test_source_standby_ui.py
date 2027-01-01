#!/usr/bin/env python3
"""Local source console views with one required copy and a standby receiver."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui


GENERATION = "b" * 64
DOMAIN = "d" * 64
HOST = "receiver.invalid"
PRIVATE = "/private/never-render"
PROFILE = dict(id="docs", label="Documents", target=HOST, standby=True, exclusions=[PRIVATE],
               limitBytes=64 << 20, domain=DOMAIN, keyFile=PRIVATE)
DIRECT = dict(id="tree", label="Other", target="Other receiver")
PREPARED = dict(id="archive", label="Archive", target="Archive receiver",
                exportMethod="sqlite-online-backup-v1", consistency="application")


def snapshot(**changes):
    receipt = dict(role="standby", generation=GENERATION, sequence=3)
    view = dict(profiles=[PROFILE, DIRECT], selected="docs", phase="COMPLETE", message="",
                sequence=3, generation=GENERATION, history=[], revision="a" * 40, standbyReceipt=receipt)
    view.update(changes)
    return view


class SourceStandbyUITests(unittest.TestCase):
    def page(self, lang, **changes):
        html = ui.render(snapshot(**changes), "token", lang)
        for value in (HOST, PRIVATE, DOMAIN):
            self.assertNotIn(value, html)
        return html

    def test_choice_and_capture_explain_single_copy_and_exact_predecessor(self):
        for lang, words in (
                ("ru", ("Основной или резервный приёмник", "требуется одна копия",
                        "в точности предыдущее полное поколение", "С этапа ACTIVE перенос невозможен")),
                ("en", ("Primary or standby receiver", "requires one copy",
                        "exact previous complete generation", "From ACTIVE onward, the job cannot move"))):
            choice = self.page(lang, profiles=[PREPARED, PROFILE], phase="UNCONFIGURED",
                               selected="", sequence=0, generation="")
            self.assertIn('aria-describedby="export-hint standby-hint"', choice)
            self.assertIn(PREPARED["exportMethod"], choice)
            self.assertIn('name="action" value="configure"', choice)
            ready = self.page(lang, phase="READY", sequence=0, generation="")
            self.assertIn('name="action" value="capture"', ready)
            self.assertIn("отправку одной копии" if lang == "ru" else "sending one copy", ready)
            for html in (choice, ready):
                for text in words:
                    self.assertIn(text, html)
                self.assertNotIn('id="standby-receiver"', html)
                self.assertIn('name="confirm" value="yes" required', html)

    def test_completed_generation_shows_only_the_confirmed_receiver_role(self):
        for role, ru, en in (("primary", "Основной приёмник", "Primary receiver"),
                             ("standby", "Резервный приёмник", "Standby receiver")):
            for lang, title in (("ru", ru), ("en", en)):
                for number in (1, (1 << 64) - 1):
                    with self.subTest(role=role, lang=lang, number=number):
                        receipt = dict(role=role, sequence=number, generation=GENERATION)
                        html = self.page(lang, standbyReceipt=receipt, sequence=number)
                        self.assertEqual(html.count('id="standby-receiver"'), 1)
                        card = html.split('id="standby-receiver"', 1)[1].split("</section>", 1)[0]
                        self.assertIn(f'data-receiver-role="{role}"', card)
                        self.assertIn(f'data-generation="{GENERATION}"', card)
                        self.assertIn(f"#{number}</h2>", card)
                        self.assertIn(f"<p>{title}</p>", card)
                        self.assertNotIn("<form", card)

    def test_unbound_or_malformed_receipt_never_names_a_holder(self):
        receipt = snapshot()["standbyReceipt"]
        invalid = [None, [], {}, dict(receipt, endpoint=HOST), dict(receipt, role=PRIVATE),
                   dict(receipt, role="PRIMARY"), dict(receipt, role=[]), dict(receipt, generation=DOMAIN),
                   dict(receipt, generation=GENERATION.upper()), dict(receipt, generation=GENERATION[:-1])]
        invalid.extend({k: v for k, v in receipt.items() if k != missing} for missing in receipt)
        cases = [dict(standbyReceipt=r) for r in invalid]
        for number in (0, -1, 3.0, "3", 1 << 64, True):
            cases.append(dict(sequence=number, standbyReceipt=dict(receipt, sequence=number)))
        cases.extend([dict(sequence=2), dict(sequence=1, standbyReceipt=dict(receipt, sequence=True)),
                      dict(sequence=True, standbyReceipt=dict(receipt, sequence=1)),
                      dict(generation=PRIVATE, standbyReceipt=dict(receipt, generation=PRIVATE)),
                      dict(generation=GENERATION.upper(), standbyReceipt=dict(receipt, generation=GENERATION.upper())),
                      dict(selected="tree"), dict(selected=""), dict(profiles=[PROFILE, PROFILE]),
                      dict(profiles=[dict(DIRECT, id="docs", standby=1)]),
                      dict(profiles=[dict(DIRECT, id="docs", standby=True, consistency="best-effort")]),
                      dict(profiles=[dict(PREPARED, id="docs", standby=True)])])
        cases.extend(dict(phase=phase) for phase in ("READY", "FAILED", "RUNNING", "BLOCKED"))
        for lang in ("ru", "en"):
            for index, case in enumerate(cases):
                with self.subTest(lang=lang, index=index):
                    html = self.page(lang, **case)
                    self.assertNotIn('id="standby-receiver"', html)
                    self.assertNotIn("data-receiver-role=", html)

    def test_resume_keeps_receiver_and_blocked_recheck_cannot_capture(self):
        for lang in ("ru", "en"):
            retry = self.page(lang, phase="FAILED", message="RESUME")
            self.assertIn("задание остаётся у того же приёмника" if lang == "ru" else "Retries use the same receiver", retry)
            self.assertIn('name="action" value="resume"', retry)
            blocked = self.page(lang, phase="BLOCKED", canRecheck=True)
            self.assertIn("Операция могла ещё не начаться" if lang == "ru" else "The operation may not have started", blocked)
            self.assertIn('name="action" value="check-capture"', blocked)
            self.assertIn("data-manual-check", blocked)
            self.assertNotIn("data-manual-check", self.page(lang, phase="BLOCKED"))
            for html in (retry, blocked):
                self.assertEqual(html.count("<form "), 1)
                self.assertIn('name="confirm" value="yes" required', html)
                self.assertNotIn('name="action" value="capture"', html)

    def test_receiver_head_confirmation_requires_explicit_new_backup(self):
        for lang in ("ru", "en"):
            for phase in ("READY", "COMPLETE"):
                with self.subTest(lang=lang, phase=phase):
                    state = dict(phase=phase, message="RECEIVER_HEAD_CONFIRMED")
                    if phase == "READY":
                        state.update(sequence=0, generation="", standbyReceipt=None)
                    html = self.page(lang, **state)
                    if phase == "COMPLETE":
                        self.assertIn("Проверена только прежняя копия" if lang == "ru" else "Only the previous backup was checked", html)
                    self.assertIn("Новая передача не запускалась" if lang == "ru" else "No new transfer was started", html)
                    self.assertIn("отдельно подтвердите запуск" if lang == "ru" else "Confirm a new backup separately", html)
                    self.assertEqual('id="standby-receiver"' in html, phase == "COMPLETE")
                    self.assertIn('name="confirm" value="yes" required', html)
                    self.assertEqual(html.count('name="action" value="capture"'), 1)
                    self.assertNotIn("data-manual-check", html)


if __name__ == "__main__":
    unittest.main()
