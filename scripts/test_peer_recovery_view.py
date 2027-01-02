#!/usr/bin/env python3
"""Exercise the private peer recovery HTML contract with synthetic data only."""

from html.parser import HTMLParser
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from peer_recovery_view import page


TOKEN = "a" * 64
AUDIT = "b" * 64
PRIVATE = "/private/never-render"
REASONS = ["OPERATOR_REQUEST", "RECOVERY_DRILL", "INCIDENT_RESPONSE"]


def entry(i=1, **changes):
    item = dict(file=f"{i:064x}", version=f"{i + 4096:064x}", names=[f"folder/file-{i}"], kind="file", size=37)
    item.update(changes)
    return item


def snapshot(phase, **changes):
    model = dict(phase=phase, tenant="1" * 64, domain="2" * 64, peer="3" * 64, generation="4" * 64,
                 destination='Local & <Test> "A"', cleanupPending=False, error=PRIVATE, endpoint=PRIVATE)
    if phase == "LISTED":
        model.update(listed=21, page=1, pages=2, entries=[entry(21)])
    if phase in ("REVIEW", "VERIFIED"):
        model.update(entry=entry(names=["folder/report.txt", "elsewhere/link.txt"]))
    if phase == "VERIFIED":
        model.update(verifiedUnix=1704067200, operation=AUDIT, restoredBytes=37)
    model.update(changes)
    return model


class Document(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.html = html
        self.forms = []
        self.links = []
        self.tags = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        if tag == "a":
            self.links.append(attributes["href"])
        elif tag == "form":
            self.forms.append(dict(attrs=attributes, fields=[], buttons=[], options=[]))
        elif tag in ("input", "select", "textarea"):
            self.forms[-1]["fields"].append(attributes)
        elif tag in ("button", "option"):
            self.forms[-1][tag + "s"].append(attributes)


class PeerRecoveryViewTests(unittest.TestCase):
    def render(self, lang, phase, actions, **changes):
        model = snapshot(phase, **changes)
        data = page(lang, model, TOKEN)
        self.assertIsInstance(data, bytes)
        doc = Document(data.decode())
        self.assertIn(f'<html lang="{lang}">', doc.html)
        self.assertIn(f'<main data-phase="{phase}">', doc.html)
        self.assertIn("Локальное восстановление" if lang == "ru" else "Local recovery", doc.html)
        self.assertIn("width=device-width", doc.html)
        self.assertIn(":focus-visible", doc.html)
        self.assertIn("overflow-wrap:anywhere", doc.html)
        self.assertIn("Local &amp; &lt;Test&gt; &quot;A&quot;", doc.html)
        self.assertNotIn(PRIVATE, doc.html)
        for key in ("tenant", "domain", "generation", "peer"):
            self.assertIn(model[key], doc.html)
        self.assertEqual(set(doc.links), {"/setup?lang=ru", "/setup?lang=en"})
        for tag, attrs in doc.tags:
            self.assertNotIn(tag, ("script", "iframe", "img", "link", "object", "base"))
            self.assertFalse(any(k.startswith("on") or k in ("src", "formaction", "tabindex") for k in attrs))
            for key in attrs:
                if key.startswith("data-"):
                    self.assertEqual((tag, key, attrs[key]), ("main", "data-phase", phase))
        self.assertEqual(len(doc.forms), len(actions))
        self.assertEqual(doc.html.count(TOKEN), len(doc.forms))
        for form, action in zip(doc.forms, actions):
            self.assertEqual(form["attrs"]["method"], "post")
            self.assertEqual(form["attrs"]["action"], "/setup?lang=" + lang)
            self.assertEqual(form["buttons"], [{"type": "submit"}])
            expected = {"list": ["reason", "confirm"], "release": ["confirm"], "stop": ["confirm"], "page": ["page"],
                        "pause": [], "resume": [],
                        "choose": ["version"], "restore": ["version", "reason", "confirm"]}[action]
            self.assertEqual([x["name"] for x in form["fields"]], ["token", "action", *expected])
            fields = {x["name"]: x for x in form["fields"]}
            for name, value in (("token", TOKEN), ("action", action)):
                self.assertEqual(fields[name], dict(type="hidden", name=name, value=value))
            if "confirm" in fields:
                self.assertEqual(fields["confirm"], dict(type="checkbox", name="confirm", value="yes", required=None))
            if "reason" in fields:
                self.assertIn("required", fields["reason"])
                self.assertEqual(form["options"][0], dict(value="", disabled=None, selected=None))
                self.assertEqual(form["options"][1:], [dict(value=reason) for reason in REASONS])
        return doc

    def test_ready_requires_explicit_consent_and_reason(self):
        for lang in ("ru", "en"):
            doc = self.render(lang, "READY", ["list"])
            self.assertIn("Получить список" if lang == "ru" else "Get list", doc.html)
            self.assertNotIn("folder/", doc.html)

    def test_listing_uses_zero_based_page_and_exact_versions(self):
        items = [entry(i) for i in range(1, 21)]
        for lang in ("ru", "en"):
            first = self.render(lang, "LISTED", ["page"] + ["choose"] * 20, page=0, entries=items)
            self.assertIn("только метаданные" if lang == "ru" else "Only metadata", first.html)
            self.assertEqual(first.forms[0]["options"], [dict(value="0", selected=None), dict(value="1")])
            for form, item in zip(first.forms[1:], items):
                self.assertEqual(form["fields"][2], dict(type="hidden", name="version", value=item["version"]))
                self.assertIn(item["names"][0], first.html)
            last = self.render(lang, "LISTED", ["page", "choose"])
            self.assertEqual(last.forms[0]["options"], [dict(value="0"), dict(value="1", selected=None)])
            self.assertEqual(last.forms[1]["fields"][2]["value"], entry(21)["version"])
            self.render(lang, "LISTED", ["choose"], pages=1, page=0, listed=1, entries=[entry()])

    def test_review_exposes_all_aliases_and_visible_control_escapes(self):
        item = entry(names=['δ/<script>"&.txt', "link/\u202eexe\u2069\n\t\u0085\u200b.txt", "trailing space "])
        for lang in ("ru", "en"):
            doc = self.render(lang, "REVIEW", ["restore"], entry=item)
            self.assertEqual(doc.forms[0]["fields"][2]["value"], item["version"])
            self.assertIn("жёсткие ссылки" if lang == "ru" else "hard links", doc.html)
            self.assertIn(f'<a href="/setup?lang={lang}">' +
                          ("Отменить выбор" if lang == "ru" else "Cancel selection") + "</a>", doc.html)
            self.assertIn(r"δ/&lt;script&gt;\&quot;&amp;.txt", doc.html)
            self.assertIn(r"link/\u202eexe\u2069\u000a\u0009\u0085\u200b.txt", doc.html)
            self.assertNotIn("\u202e", doc.html)
            self.assertIn('<bdi dir="ltr">"trailing space "</bdi>', doc.html)
            many = entry(names=[f"alias-{i}" for i in range(256)])
            self.assertEqual(self.render(lang, "REVIEW", ["restore"], entry=many).html.count("<li>"), 256)

    def test_pending_release_blocks_selection_and_repeat_reads(self):
        for lang in ("ru", "en"):
            for phase in ("LISTED", "VERIFIED", "FAILED"):
                with self.subTest(lang=lang, phase=phase):
                    doc = self.render(lang, phase, ["release"], cleanupPending=True)
                    self.assertIn("Новое чтение заблокировано" if lang == "ru" else "New reads are blocked", doc.html)
                    if phase == "VERIFIED":
                        self.assertIn(AUDIT, doc.html)
                        self.assertIn("elsewhere/link.txt", doc.html)

    def test_busy_or_failed_never_offers_a_retry(self):
        for lang in ("ru", "en"):
            for phase in ("LISTING", "RESTORING", "RELEASING", "FAILED", "UNCONFIRMED"):
                doc = self.render(lang, phase, [], cleanupPending=phase == "RELEASING", entry=entry())
                self.assertNotIn("folder/", doc.html)
                if phase in ("FAILED", "UNCONFIRMED"):
                    self.assertIn("Не повторяйте" if lang == "ru" else "Do not repeat", doc.html)
                else:
                    self.assertIn("пока неизвестен" if lang == "ru" else "still unknown", doc.html)

    def test_stop_requires_confirmation_and_late_stop_waits_for_reconciliation(self):
        for lang in ("ru", "en"):
            for phase in ("LISTING", "RESTORING"):
                doc = self.render(lang, phase, ["stop"], progress=dict(stopping=False))
                self.assertEqual(doc.forms[0]["attrs"]["id"], "stop-read")
                self.assertIn("Остановить чтение" if lang == "ru" else "Stop reading", doc.html)
                self.assertNotIn("<progress", doc.html)
                waiting = self.render(lang, phase, [], progress=dict(stopping=True, checked=1, total=2))
                self.assertIn('id="read-stopping" role="status"', waiting.html)
                self.assertIn("Чтение могло завершиться" if lang == "ru" else "may have finished first", waiting.html)
                for marker in ("<progress", "read-stopped", "stop-read", TOKEN):
                    self.assertNotIn(marker, waiting.html)
            listing = self.render(lang, "LISTING", ["stop"], progress=dict(stopping=False, checked=1, total=2))
            self.assertNotIn("<progress", listing.html)
            self.render(lang, "RELEASING", [], cleanupPending=True, progress=dict(stopping=False))

    def test_pause_resume_displays_only_confirmed_state_and_keeps_stop(self):
        for lang in ("ru", "en"):
            info = dict(stopping=False, checked=1, total=2, control=0, paused=False, transition="")
            running = self.render(lang, "RESTORING", ["pause", "stop"], controlToken=TOKEN, progress=info)
            self.assertIn("Приостановить чтение" if lang == "ru" else "Pause reading", running.html)
            for paused, pending, marker in ((False, "pause", "read-pausing"), (True, "resume", "read-resuming")):
                transition = dict(info, control=int(paused), paused=paused, transition=pending)
                for sent in (False, True):
                    doc = self.render(lang, "RESTORING", ["stop"], progress=dict(transition, sent=sent))
                    self.assertIn(f'id="{marker}" role="status"', doc.html)
                    self.assertEqual('id="read-command-sent"' in doc.html, sent)
                    self.assertNotIn('id="read-paused"', doc.html)
            paused = self.render(lang, "RESTORING", ["resume", "stop"], controlToken=TOKEN,
                                 progress=dict(info, control=1, paused=True))
            self.assertIn('id="read-paused" role="status"', paused.html)
            self.assertIn("Продолжить чтение" if lang == "ru" else "Resume reading", paused.html)
            self.assertIn("Срок доступа" if lang == "ru" else "Access can still expire", paused.html)
            self.render(lang, "RESTORING", ["stop"], progress=dict(info, checked=2))
            self.render(lang, "LISTING", ["stop"], progress=info)
            self.render(lang, "RESTORING", [], progress=dict(info, stopping=True, paused=True))

    def test_restore_progress_counts_only_checked_blocks_even_at_the_limit(self):
        for lang in ("ru", "en"):
            for count, total in ((0, 2), (1, 2), (524288, 524288)):
                info = dict(stopping=False, checked=count, total=total)
                doc = self.render(lang, "RESTORING", ["stop"], progress=info, entry=entry(), operation=AUDIT)
                bar, = [attrs for tag, attrs in doc.tags if tag == "progress"]
                self.assertEqual((bar["id"], bar["value"], bar["max"]), ("restore-progress", str(count), str(total)))
                label = (f"Проверено блоков {count} из {total}" if lang == "ru"
                         else f"Blocks verified {count} of {total}")
                self.assertIn(f'<label for="restore-progress">{label}</label>', doc.html)
                self.assertIn(f'id="{bar["aria-describedby"]}"', doc.html)
                self.assertIn("временный каталог" if lang == "ru" else "temporary directory", doc.html)
                for text in ("Восстановлено байтов", "Bytes restored", "Restore verified", "Восстановление проверено",
                             "folder/", AUDIT, "read-stopped"):
                    self.assertNotIn(text, doc.html)

    def test_invalid_progress_never_supplies_a_measurement_or_an_implicit_stop(self):
        for fields in (dict(checked=1), dict(total=2), dict(checked=1, total=0), dict(checked=-1, total=2),
                       dict(checked=3, total=2), dict(checked=0, total=524289), dict(checked=True, total=1),
                       dict(checked=0, total=True), dict(checked=0.0, total=2), dict(checked=PRIVATE, total=3)):
            info = dict(stopping=False, **fields)
            self.assertNotIn("<progress", self.render("en", "RESTORING", ["stop"], progress=info).html)
        for changes in (dict(progress={}), dict(progress=dict(stopping=0)), dict(progress=PRIVATE),
                        dict(cleanupPending=True, progress=dict(stopping=False))):
            with self.assertRaises(ValueError):
                page("en", snapshot("RESTORING", **changes), TOKEN)
        with self.assertRaises(ValueError):
            page("ru", snapshot("LISTING", progress=dict(stopping=False)), "")

    def test_confirmed_stop_requires_a_new_list_or_version_review(self):
        for lang in ("ru", "en"):
            initial = self.render(lang, "STOPPED", ["list"])
            self.assertEqual(initial.forms, self.render(lang, "READY", ["list"]).forms)
            listed = self.render(lang, "STOPPED", ["page", "choose"], entries=[entry(21)], page=1, pages=2, listed=21)
            self.assertEqual(listed.forms, self.render(lang, "LISTED", ["page", "choose"]).forms)
            for doc in (initial, listed):
                self.assertIn('id="read-stopped" role="status"', doc.html)
                self.assertIn("с начала" if lang == "ru" else "from the beginning", doc.html)
                self.assertIn("не удаляет исходную копию" if lang == "ru" else
                              "does not delete the original backup", doc.html)
                self.assertNotIn("<progress", doc.html)
                self.assertNotIn("stop-read", doc.html)
            self.assertIn("Выберите версию" if lang == "ru" else "Choose a version", listed.html)
        for changes in (dict(cleanupPending=True), dict(entries=[]), dict(listed=1, page=0, pages=1),
                        dict(entries=[entry()], page=0, pages=1, listed=2)):
            with self.assertRaises(ValueError):
                page("ru", snapshot("STOPPED", **changes), TOKEN)

    def test_verified_shows_original_audit_time_and_zero_bytes(self):
        for lang in ("ru", "en"):
            doc = self.render(lang, "VERIFIED", [], restoredBytes=0, entry=entry(size=0))
            self.assertIn('<time datetime="2024-01-01T00:00:00Z">2024-01-01 00:00:00 UTC</time>', doc.html)
            self.assertIn(AUDIT, doc.html)
            self.assertIn(("<dt>Восстановлено байтов" if lang == "ru" else "<dt>Bytes restored") +
                          "</dt><dd>0</dd>", doc.html)

    def test_validation_is_not_removed_by_python_optimization(self):
        for lang, token in (("ru", ""), ("fr", TOKEN), ("en", TOKEN.upper()), ("ru", '"><input>')):
            with self.assertRaises(ValueError):
                page(lang, snapshot("READY"), token)
        for model in (
            snapshot("UNKNOWN"), snapshot("READY", peer=PRIVATE), snapshot("READY", tenant="0" * 63),
            snapshot("READY", destination=PRIVATE), snapshot("READY", destination="local\u202e"),
            snapshot("READY", cleanupPending=1), snapshot("VERIFIED", operation=PRIVATE),
            snapshot("VERIFIED", verifiedUnix=True), snapshot("VERIFIED", restoredBytes=-1),
            snapshot("LISTED", page=False), snapshot("LISTED", pages=1), snapshot("LISTED", listed=4097),
            snapshot("LISTED", entries=[]), snapshot("LISTED", page=0, entries=[entry()] * 20),
            snapshot("LISTED", entries=[entry(i) for i in range(21)]),
        ):
            with self.assertRaises(ValueError):
                page("en", model, TOKEN)
        for changes in (
            dict(version=PRIVATE), dict(file=PRIVATE), dict(kind="device"), dict(size=True), dict(size=1 << 38),
            dict(kind="directory", size=1), dict(kind="symlink", size=4096), dict(extra=PRIVATE),
            dict(names=[]), dict(names=["duplicate", "duplicate"]), dict(names=["x"] * 257),
            dict(names=["a/../b"]), dict(names=["abs\\path"]), dict(names=["x\0"]), dict(names=["Ж" * 128]),
        ):
            with self.assertRaises(ValueError):
                page("ru", snapshot("REVIEW", entry=entry(**changes)), TOKEN)


if __name__ == "__main__":
    unittest.main()
