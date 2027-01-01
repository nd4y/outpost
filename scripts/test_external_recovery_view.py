#!/usr/bin/env python3
"""Exercise the private external recovery view with synthetic snapshots."""

from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from peer_recovery_view import page
from test_peer_recovery_view import AUDIT, Document, PRIVATE, REASONS, TOKEN, entry, snapshot


TARGET = "c" * 64


def external(phase, **changes):
    model = snapshot(phase)
    del model["peer"], model["tenant"]
    model.update(storageKind="s3", target=TARGET, secret=PRIVATE)
    model.update(changes)
    return model


class ExternalRecoveryViewTests(unittest.TestCase):
    def render(self, lang, phase, actions, **changes):
        model = external(phase, **changes)
        doc = Document(page(lang, model, TOKEN).decode())
        storage = model["storageKind"]
        self.assertIn(f'<main data-phase="{phase}">', doc.html)
        self.assertIn(f'<section id="external-source" data-storage-kind="{storage}">', doc.html)
        self.assertIn("Внешнее хранилище" if lang == "ru" else "External storage", doc.html)
        kind = "S3-совместимое" if lang == "ru" else "S3-compatible"
        self.assertIn(f'<dd>{kind if storage == "s3" else "WebDAV"}</dd>', doc.html)
        for key in ("target", "domain", "generation"):
            self.assertIn(f'<code>{model[key]}</code>', doc.html)
        self.assertIn("Local &amp; &lt;Test&gt; &quot;A&quot;", doc.html)
        for private in (PRIVATE, "держател", "удержани", "holder", "release", "tenant"):
            self.assertNotIn(private, doc.html.lower())
        self.assertEqual(set(doc.links), {"/setup?lang=ru", "/setup?lang=en"})
        self.assertFalse(any(tag in ("script", "iframe", "img", "link", "object", "base") or "src" in attrs
                             for tag, attrs in doc.tags))
        self.assertEqual(doc.html.count(TOKEN), len(actions))
        self.assertEqual(len(doc.forms), len(actions))
        for form, action in zip(doc.forms, actions):
            expected = dict(method="post", action=f"/setup?lang={lang}", autocomplete="off")
            if action == "stop":
                expected["id"] = "stop-read"
            self.assertEqual(form["attrs"], expected)
            fields = form["fields"]
            names = {"list": ["reason", "confirm"], "page": ["page"], "choose": ["version"], "stop": ["confirm"],
                     "restore": ["version", "reason", "confirm"]}[action]
            self.assertEqual([field["name"] for field in fields], ["token", "action", *names])
            self.assertEqual(fields[0], dict(type="hidden", name="token", value=TOKEN))
            self.assertEqual(fields[1], dict(type="hidden", name="action", value=action))
            if "confirm" in names:
                self.assertEqual(fields[-1], dict(type="checkbox", name="confirm", value="yes", required=None))
            if "reason" in names:
                self.assertIn("required", fields[-2])
                self.assertEqual(form["options"][0], dict(value="", disabled=None, selected=None))
                self.assertEqual([o["value"] for o in form["options"][1:]], REASONS)
                self.assertLess(doc.html.index('id="external-cost"'), doc.html.index("<form"))
                self.assertIn("плату за запросы и передачу данных" if lang == "ru" else
                              "charge for requests and data transfer", doc.html)
        return doc

    def test_metadata_consent_and_separate_restore_review(self):
        item = entry(names=["папка/<img>&.txt", "δ/\u202elink.txt"])
        for lang in ("ru", "en"):
            for kind in ("s3", "webdav"):
                with self.subTest(lang=lang, kind=kind):
                    ready = self.render(lang, "READY", ["list"], storageKind=kind)
                    self.assertIn("Разрешаю прочитать метаданные" if lang == "ru" else
                                  "I authorize reading metadata", ready.html)
                    listed = self.render(lang, "LISTED", ["page", "choose"], storageKind=kind, entries=[item])
                    self.assertIn("Проверены только метаданные" if lang == "ru" else
                                  "Only metadata has been checked", listed.html)
                    self.assertNotIn("link.txt", listed.html)
                    review = self.render(lang, "REVIEW", ["restore"], storageKind=kind, entry=item)
                    for doc in (listed, review):
                        self.assertEqual(doc.forms[-1]["fields"][2],
                                         dict(type="hidden", name="version", value=item["version"]))
                        self.assertIn("папка/&lt;img&gt;&amp;.txt", doc.html)
                    self.assertIn(r"δ/\u202elink.txt", review.html)
                    self.assertNotIn("\u202e", review.html)
                    self.assertIn("новый каталог" if lang == "ru" else "new directory", review.html)
                    self.assertIn("жёсткие ссылки" if lang == "ru" else "hard links", review.html)
                    self.assertNotIn(AUDIT, review.html)

    def test_no_retry_or_release_for_busy_and_unconfirmed_results(self):
        for lang in ("ru", "en"):
            for phase in ("LISTING", "RESTORING", "UNCONFIRMED", "FAILED"):
                doc = self.render(lang, phase, [], storageKind="webdav", entry=entry(), operation=AUDIT)
                self.assertNotIn("folder/", doc.html)
                self.assertNotIn(AUDIT, doc.html)
                if phase in ("UNCONFIRMED", "FAILED"):
                    self.assertIn("Не повторяйте" if lang == "ru" else "Do not repeat", doc.html)
                else:
                    self.assertIn("пока неизвестен" if lang == "ru" else "still unknown", doc.html)
            verified = self.render(lang, "VERIFIED", [])
            self.assertIn(AUDIT, verified.html)
            self.assertIn("2024-01-01 00:00:00 UTC", verified.html)
            self.assertIn("elsewhere/link.txt", verified.html)

    def test_external_read_progress_stop_and_wait_are_local_only(self):
        for lang in ("ru", "en"):
            for kind in ("s3", "webdav"):
                for phase in ("LISTING", "RESTORING"):
                    info = dict(stopping=False, checked=1, total=2)
                    doc = self.render(lang, phase, ["stop"], storageKind=kind, progress=info, operation=AUDIT)
                    self.assertIn("Остановить чтение" if lang == "ru" else "Stop reading", doc.html)
                    self.assertNotIn(AUDIT, doc.html)
                    self.assertNotIn('id="external-cost"', doc.html)
                    self.assertEqual('<progress id="restore-progress" value="1" max="2"' in doc.html,
                                     phase == "RESTORING")
                    waiting = self.render(lang, phase, [], storageKind=kind, progress=dict(info, stopping=True))
                    self.assertIn('id="read-stopping"', waiting.html)
                    for tag in ("<progress", "read-stopped", "stop-read"):
                        self.assertNotIn(tag, waiting.html)

    def test_external_stopped_list_warns_of_cost_and_stopped_restore_requires_choice(self):
        for lang in ("ru", "en"):
            for kind in ("s3", "webdav"):
                listing = self.render(lang, "STOPPED", ["list"], storageKind=kind)
                self.assertEqual(listing.forms, self.render(lang, "READY", ["list"], storageKind=kind).forms)
                self.assertIn("метаданных заново" if lang == "ru" else "metadata again", listing.html)
                restore = self.render(lang, "STOPPED", ["choose"], storageKind=kind, entries=[entry()],
                                      page=0, pages=1, listed=1)
                self.assertIn("подтвердите восстановление заново" if lang == "ru" else
                              "confirm the restore again", restore.html)
                self.assertEqual(restore.forms[0]["fields"][2]["value"], entry()["version"])
                for doc in (listing, restore):
                    self.assertIn('id="read-stopped"', doc.html)
                    self.assertNotIn("stop-read", doc.html)
                    self.assertNotIn("<progress", doc.html)
                with self.assertRaises(ValueError):
                    page(lang, external("STOPPED", storageKind=kind, cleanupPending=True), TOKEN)

    def test_reject_invalid_or_mixed_sources(self):
        for lang in ("ru", "en"):
            for changes in (dict(storageKind=None), dict(storageKind=[]), dict(storageKind="S3"),
                            dict(storageKind='"><script>'), dict(peer=TARGET), dict(tenant=TARGET),
                            dict(target=TARGET.upper()), dict(target=""), dict(domain=PRIVATE),
                            dict(generation=TARGET[:-1]), dict(destination=PRIVATE),
                            dict(cleanupPending=True), dict(cleanupPending=0)):
                with self.subTest(lang=lang, changes=changes), self.assertRaises(ValueError):
                    page(lang, external("READY", **changes), TOKEN)
            for model in (external("RELEASING"), external("VERIFIED", operation=PRIVATE),
                          external("LISTED", page=2), external("REVIEW", entry=entry(names=["../invalid"]))):
                with self.assertRaises(ValueError):
                    page(lang, model, TOKEN)
            with self.assertRaises(ValueError):
                page(lang, external("REVIEW"), "")


if __name__ == "__main__":
    unittest.main()
