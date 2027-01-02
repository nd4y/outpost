#!/usr/bin/env python3
"""Private source selection, grant scope and immutable profile checks."""
import base64
from copy import deepcopy
from html import escape
from html.parser import HTMLParser
from http.client import HTTPResponse
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_console_agent as agent
import source_console_ui as ui


def encoded(value, length=32):
    return base64.b64encode(bytes([value]) * length).decode("ascii")


class SourceExclusionTests(unittest.TestCase):
    def setUp(self):
        now = int(time.time())
        self.domain = "a" * 64
        self.grant = dict(format="outpost-ingress-authority-1", profile="b" * 64, tenant="c" * 64,
                          source="d" * 64, ingress="e" * 64, revision=1, maxBytes=1 << 20, maxObjects=10,
                          notBefore=now - 60, expiresUnix=now + 3600, signature=encoded(1, 64),
                          trust=dict(epoch=1, domain=self.domain, repository="f" * 64,
                                     writer=encoded(2), maintenance=encoded(3)))
        self.local = dict(node=self.grant["source"], ownerPublicKey=encoded(4))
        self.root = dict(prefix=".", domain=self.domain)
        self.profile = dict(id=self.grant["profile"], minimumCopies=1, copyTargets=[self.grant["ingress"]],
                            selection=dict(entryLimit=128, domains={self.domain: True}, rules=[self.root]))

    def test_literal_names_and_line_endings(self):
        paths = ["фото/Мои файлы", "cache", "Cache", ".hidden", "cache-old", "A&B/<copy>"]
        expected = [".hidden", "A&B/<copy>", "Cache", "cache", "cache-old", "фото/Мои файлы"]
        self.assertEqual(agent.validate_exclusions(paths), expected)
        self.assertEqual(paths[0], "фото/Мои файлы")
        for ending in ("\n", "\r\n"):
            for tail in ("", ending):
                self.assertEqual(agent.parse_exclusions(ending.join(paths) + tail), expected)
        self.assertEqual(agent.parse_exclusions(""), [])
        self.assertEqual(agent.selection_rules(self.domain, []), [self.root])
        self.assertEqual(agent.selection_rules(self.domain, paths),
                         [self.root] + [dict(prefix=p, deny=True) for p in expected])

    def test_refuses_ambiguous_names_without_normalizing(self):
        for path in ("", ".", "..", "/absolute", "//server", "a/", "a//b", "./a", "a/.", "a/../b",
                     "a\\b", "C:/cache", "d:relative", "a/C:tmp", "a/*", "?", "a[1]", "]",
                     " space", "space ", "a /b", "a/ b", "a/\tb", "a\nb", "\0", "a\rb", "\x7f",
                     "a\u00a0b", "\u202e", "\ud800", None, True, 3, b"cache"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                agent.validate_exclusions([path])
        for text in ("\n", "\r\n", "a\r", "\na", "a\n\n", "a\r\n\r\nb", "a\n \nb", "a\rb",
                     "a\r\r\n", "a\u2028b", "a\x0bb", None, b"a", []):
            with self.subTest(text=text), self.assertRaises(ValueError):
                agent.parse_exclusions(text)
        for items in (None, "cache", ("cache",), {"cache": True}):
            with self.assertRaises(ValueError):
                agent.validate_exclusions(items)

    def test_refuses_duplicate_and_overlapping_subtrees(self):
        for paths in (["a", "a"], ["a/b", "a"], ["a", "a-b", "a/b"], ["a/b/c/d", "a/b"]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                agent.parse_exclusions("\r\n".join(paths))
        self.assertEqual(agent.validate_exclusions(["a/b", "a/B", "A"]), ["A", "a/B", "a/b"])

    def test_entry_and_utf8_byte_limits(self):
        paths = [f"name-{i:02}" for i in range(32)]
        self.assertEqual(agent.parse_exclusions("\n".join(paths)), paths)
        with self.assertRaises(ValueError):
            agent.validate_exclusions(paths + ["extra"])
        full = "я" * 512
        self.assertEqual(agent.validate_exclusions([full]), [full])
        with self.assertRaises(ValueError):
            agent.validate_exclusions([full + "a"])
        # 4093 bytes of names and three separators. CRLF and an optional form
        # terminator do not change the stored names or the canonical byte count.
        paths = ["a" * 1024, "b" * 1024, "c" * 1021, full]
        self.assertEqual(agent.parse_exclusions("\r\n".join(paths) + "\r\n"), paths)
        paths[2] += "c"
        with self.assertRaises(ValueError):
            agent.parse_exclusions("\n".join(paths))

    def test_grant_accepts_legacy_and_sorted_denials(self):
        for rules in ([self.root], [dict(self.root, priority=0, deny=False, labels={})],
                      agent.selection_rules(self.domain, ["Временные", "tmp/cache"])):
            self.profile["selection"]["rules"] = rules
            agent.check_grant(self.grant, self.local, self.profile)

    def test_grant_rejects_noncanonical_or_broader_rules(self):
        root = self.root
        a, b = dict(prefix="a", deny=True), dict(prefix="b", deny=True)
        for rules in ([], [a], [a, root], [root, root], [root, b, a], [root, a, a],
                      [root, a, dict(prefix="a/b", deny=True)], [root, dict(prefix="../x", deny=True)],
                      [root, dict(prefix=".", deny=True)], [root, dict(prefix="tmp")], [root, None],
                      [root, dict(a, deny=1)], [root, dict(a, deny=False)], [root, dict(a, labels={})],
                      [root, dict(a, priority=0)], [root, dict(a, domain=self.domain)],
                      [root, dict(a, domain="9" * 64, deny=False)], [dict(root, domain="9" * 64), a],
                      [dict(root, labels={"class": "other"}), a], [dict(root, prefix="subtree"), a],
                      [root] + [dict(prefix=str(i), deny=True) for i in range(33)]):
            self.profile["selection"]["rules"] = rules
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                agent.check_grant(self.grant, self.local, self.profile)

    def test_exclusions_leave_receiver_and_domain_checks_in_force(self):
        self.profile["selection"]["rules"] = agent.selection_rules(self.domain, ["cache"])
        other = "9" * 64
        for changes in (dict(id=other), dict(minimumCopies=2), dict(copyTargets=[other]),
                        dict(copyTargets=[self.grant["ingress"], other])):
            with self.assertRaises(ValueError):
                agent.check_grant(self.grant, self.local, dict(self.profile, **changes))
        for changes in (dict(labels={"x": "y"}), dict(domains={self.domain: True, other: True}),
                        dict(domains={other: True}), dict(entryLimit=32769)):
            profile = deepcopy(self.profile)
            profile["selection"].update(changes)
            with self.assertRaises(ValueError):
                agent.check_grant(self.grant, self.local, profile)
        with self.assertRaises(ValueError):
            agent.check_grant(self.grant, dict(self.local, node=other), self.profile)

    def test_agent_binds_exclusions_to_the_reviewed_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            source, runtime, checkpoints = base / "tree", base / "volume" / "runtime", base / "checkpoints"
            for directory in (source, runtime, checkpoints):
                directory.mkdir(mode=0o700, parents=True)

            def write(name, data):
                path = base / name
                path.write_bytes(json.dumps(data).encode("utf-8"))
                path.chmod(0o600)
                return str(path)

            stub = write("private", {})
            local = dict(self.local, format="outpost-bootstrap-2", credentialFiles={}, directory=str(runtime),
                         certificateFile=stub, privateKeyFile=stub, caFile=stub,
                         volume=dict(format="outpost-volume-1", scope=self.local["node"], root=str(runtime.parent)))
            profile = dict(self.profile, origin="1" * 64, consistency="best-effort", maxSourceBytes=1 << 20)
            profile["selection"]["rules"] = agent.selection_rules(self.domain, ["tmp", "архив"])
            config = dict(format="outpost-source-agent-1", endpoint="https://receiver.invalid", profile=profile,
                          tree=dict(format="outpost-best-effort-tree-1", origin=profile["origin"], path=str(source)),
                          limits=dict(capacity=16 << 20, reserve=1 << 20, spool=4 << 20, telemetry=65536),
                          authorityFile=write("grant.json", self.grant), dataKeyFile=stub, writerKeyFile=stub,
                          local=local)
            item = agent.Agent(Path(sys.executable).resolve(), Path(write("source.json", config)), checkpoints)
            self.assertEqual(item.validate(), 1 << 20)
            profile["selection"]["rules"] = [self.root]
            write("source.json", config)
            with self.assertRaisesRegex(RuntimeError, "^source operation failed$"):
                item.validate()


    def setup_http(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        source, root, private, state = (base / name for name in ("source", "volume", "private", "console"))
        for path in (source, root, private, state):
            path.mkdir(mode=0o700)
        args = SimpleNamespace(directory=state, op=Path(sys.executable).resolve(), port=18765,
                               enroll=private, revision="a" * 40, upgrade_from=None)
        grant = dict(self.grant, maxBytes=64 << 20)
        for file in ("source.crt", "source.key", "ca.crt", "data-owner.json", "writer-key.json", "authority.json"):
            console.persist(private / file, grant if file == "authority.json" else {})
        volume = dict(format="outpost-volume-1", scope=grant["source"], epoch=1, root=str(root))
        tree = dict(format="outpost-best-effort-tree-1", origin="1" * 64, path=str(source))
        receiver = grant["ingress"]
        edge = {"from": grant["source"], "to": receiver, "mode": "push"}
        placement = dict(domain=self.domain, allowedClasses=["trusted"], holders=[receiver],
                         transit=[grant["source"]], edges=[edge])
        nodes = [{"id": name, "class": "trusted", "endpoint": "https://receiver.invalid"}
                 for name in (receiver, grant["source"])]
        policy = dict(node=receiver, ingress=[grant], nodes=nodes, notBefore=grant["notBefore"],
                      expiresUnix=grant["expiresUnix"], domains=[dict(trust=grant["trust"], placement=placement)])
        inventory = (volume, tree, grant, policy, dict(publicKey=self.local["ownerPublicKey"]))
        pinned = mock.patch.object(console.Enrollment, "inventory", return_value=inventory)
        self.addCleanup(pinned.stop)
        self.inventory = pinned.start()
        self.setup = console.Enrollment(args)
        self.addCleanup(self.setup.lock.close)
        self.server = SimpleNamespace(app=self.setup)
        self.addCleanup(lambda: self.server.app.lock.close())
        self.fields = dict(lang="en", token=self.setup.token(), confirm="yes", tree=tree["path"],
                           receiver=receiver, label="Personal <jobs>", targetLabel="Copy A",
                           limit="16", exclusions="photo/документ\r\ncache\r\n")

    def exchange(self, fields=None, *, raw=None, expected=303):
        body = raw if raw is not None else urlencode(fields)
        host = self.setup.host
        header = (f"POST /setup HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                  "Content-Type: application/x-www-form-urlencoded\r\n"
                  f"Content-Length: {len(body)}\r\n\r\n")
        client, channel = socket.socketpair(socket.AF_UNIX)
        with client, channel:
            client.settimeout(4)
            client.sendall((header + body).encode("ascii"))
            client.shutdown(socket.SHUT_WR)
            console.Request(channel, "", self.server)
            with HTTPResponse(client) as response:
                response.begin()
                self.assertEqual(response.status, expected)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                if expected == 303:
                    self.assertIn(response.headers["Location"], ("/?lang=en", "/?lang=ru"))
                else:
                    self.assertNotIn("cache", response.read().decode().lower())

    def decision(self, action="apply"):
        fields = dict(lang="en", token=self.setup.token(), action=action)
        if action == "apply":
            fields["confirm"] = "yes"
        return fields

    def test_setup_preview_edit_and_publish_only_confirmed_rules(self):
        self.setup_http()
        self.exchange(self.fields)
        self.assertFalse(self.setup.dest.exists())
        self.assertNotEqual(self.fields["token"], self.setup.token())
        self.assertEqual(self.setup.view()["review"]["exclusions"], ["cache", "photo/документ"])
        self.assertEqual([p.name for p in self.setup.dir.iterdir()], ["console.lock"])
        self.exchange(self.fields, expected=409)
        old = self.decision()
        for change in (dict(exclusions=""), dict(label="other"), dict(limit="32"),
                       dict(receiver="8" * 64), dict(confirm=""), dict(token=self.fields["token"])):
            self.exchange(dict(old, **change), expected=409)
        self.exchange(self.decision("edit"))
        self.assertIsNone(self.setup.view()["review"])
        self.assertEqual(self.setup.view()["editing"]["exclusions"], ["cache", "photo/документ"])
        fields = dict(self.fields, token=self.setup.token(), exclusions="private/<data>\r\ncache")
        self.exchange(fields)
        self.exchange(old, expected=409)
        self.assertFalse(self.setup.dest.exists())
        self.exchange(self.decision())
        self.assertIsInstance(self.server.app, console.Console)
        self.assertEqual(self.server.app.state["phase"], "UNCONFIGURED")
        profile = console.read(self.setup.dest / "source.json")["profile"]
        expected = [self.root, dict(prefix="cache", deny=True), dict(prefix="private/<data>", deny=True)]
        self.assertEqual(profile["selection"], dict(rules=expected, entryLimit=128, domains={self.domain: True}))
        self.assertEqual(profile["maxSourceBytes"], 16 << 20)
        self.assertEqual(self.server.app.view()["profiles"][0]["exclusions"], ("cache", "private/<data>"))
        for path in (self.setup.dest / "console.json", self.setup.dir / "state.json"):
            self.assertNotIn("private/<data>", path.read_text())
        self.assertFalse((Path(self.setup.inputs[0]["root"]) / "runtime").exists())

    def test_setup_review_loses_authority_and_never_uses_an_old_confirmation(self):
        self.setup_http()
        self.exchange(self.fields)
        self.setup.control = mock.Mock()
        self.setup.control.refresh.return_value = False
        stale = self.decision()
        self.exchange(stale)
        self.assertFalse(self.setup.dest.exists())
        self.setup.control.refresh.return_value = True
        self.exchange(stale, expected=409)
        changed = deepcopy(self.setup.inputs)
        changed[1]["path"] += "-changed"
        self.inventory.return_value = changed
        self.exchange(self.decision(), expected=409)
        self.inventory.return_value = self.setup.inputs
        with mock.patch.object(console.time, "time", return_value=self.setup.expiry):
            self.exchange(self.decision(), expected=409)
        self.assertFalse(self.setup.dest.exists())

    def test_setup_rejects_malformed_encoding_and_accepts_bounded_utf8(self):
        self.setup_http()
        initial = self.setup.token()
        prefix = urlencode({key: value for key, value in self.fields.items() if key != "exclusions"})
        for value in ("%FF", "%E1%81", "%GG", "%", "%00", "%2Froot", "cache%0Acache/item",
                      "a&exclusions=", "x" * 4097, "x" * 32769):
            self.exchange(raw=prefix + "&exclusions=" + value, expected=409)
            self.assertEqual(self.setup.token(), initial)
            self.assertIsNone(self.setup.view()["review"])
        paths = ["я" * 509 + str(i) for i in range(4)]
        self.exchange(dict(self.fields, exclusions="\r\n".join(paths)))
        self.assertEqual(self.setup.view()["review"]["exclusions"], paths)
        self.assertFalse(self.setup.dest.exists())

    def test_empty_choice_keeps_the_legacy_root_only_profile(self):
        self.setup_http()
        self.exchange(dict(self.fields, exclusions=""))
        self.assertEqual(self.setup.view()["review"]["exclusions"], [])
        self.exchange(self.decision())
        self.assertEqual(console.read(self.setup.dest / "source.json")["profile"]["selection"]["rules"], [self.root])
        self.assertEqual(self.server.app.view()["profiles"][0]["exclusions"], ())
        self.assertEqual(self.server.app.state["phase"], "UNCONFIGURED")

    def setup_page(self, lang, **state):
        view = dict(tree='/data/<Source & "A">', receiver=self.grant["ingress"],
                    target="https://receiver.invalid:9443", maxMiB=48, revision="a" * 40,
                    expires="2035-09-10T11:12:13+00:00", **state)
        token = 'token" & <sample>'
        page = ui.render_setup(view, token, lang)
        parsed = _SourcePage(page)
        self.assertIn(f'<html lang="{lang}">', page)
        self.assertNotIn("<script", page)
        self.assertNotIn(view["tree"], page)
        for key in ("tree", "receiver", "target", "expires"):
            self.assertIn(escape(view[key]), page)
        self.assertEqual(parsed.links, ["/?lang=ru", "/?lang=en"])
        for form in parsed.forms:
            self.assertEqual(form["attrs"]["method"], "post")
            self.assertEqual(form["attrs"]["action"], "/setup")
            self.assertEqual(form["attrs"]["autocomplete"], "off")
            self.assertEqual(form["buttons"], [{"type": "submit"}])
            fields = form["fields"]
            names = [item["name"] for item in fields]
            self.assertEqual(len(names), len(set(names)))
            for name, value in (("token", token), ("lang", lang)):
                field = fields[names.index(name)]
                self.assertEqual((field["type"], field["value"]), ("hidden", value))
            if "confirm" in names:
                field = fields[names.index("confirm")]
                self.assertEqual((field["type"], field["value"]), ("checkbox", "yes"))
                self.assertIn("required", field)
                self.assertNotIn("checked", field)
        return page, parsed

    def test_setup_optional_exclusions_and_review_only(self):
        for lang, words in (
            ("en", ("Exclusions (optional)", "case-sensitive", "Wildcards", "hard link",
                    "including excluded entries", "Review settings")),
            ("ru", ("Исключения (необязательно)", "Регистр", "Шаблоны", "жёсткую ссылку",
                    "включая исключённые", "Проверить параметры")),
        ):
            with self.subTest(lang=lang):
                page, parsed = self.setup_page(lang)
                for word in (*words, "32", "1024", "4096", "128"):
                    self.assertIn(word, page)
                self.assertNotIn("Create profile" if lang == "en" else "Создать профиль", page)
                self.assertEqual(len(parsed.forms), 1)
                fields = {item["name"]: item for item in parsed.forms[0]["fields"]}
                self.assertEqual(set(fields), {"label", "tree", "receiver", "targetLabel", "limit",
                                               "exclusions", "confirm", "lang", "token"})
                area = fields["exclusions"]
                self.assertIn(f'<label for="{area["id"]}">', page)
                self.assertIn(f'id="{area["aria-describedby"]}"', page)
                self.assertNotIn("required", area)
                self.assertEqual(area["spellcheck"], "false")
                self.assertEqual(parsed.textarea, "")
                self.assertEqual(parsed.selected, [])
                self.assertEqual(fields["limit"]["value"], "48")

    def test_setup_edit_restores_only_escaped_input(self):
        draft = dict(label='A & "B"', targetLabel='"><script>sample</script>', limit=15,
                     exclusions=["Cache/Несколько  слов", "cache/<A&B>", "</textarea><script>"])
        for lang in ("ru", "en"):
            with self.subTest(lang=lang):
                page, parsed = self.setup_page(lang, editing=draft)
                self.assertEqual(len(parsed.forms), 1)
                fields = {item["name"]: item for item in parsed.forms[0]["fields"]}
                for name in ("label", "targetLabel", "limit"):
                    self.assertEqual(fields[name]["value"], str(draft[name]))
                self.assertNotIn("action", fields)
                self.assertEqual(parsed.selected, ['/data/<Source & "A">', self.grant["ingress"]])
                self.assertEqual(parsed.textarea, "\n".join(draft["exclusions"]))
                self.assertIn(escape(parsed.textarea), page)

    def test_setup_review_posts_only_edit_or_explicit_apply(self):
        for lang, empty, effect in (
            ("ru", "всё дерево источника", "не запускает копирование"),
            ("en", "entire source tree", "does not start a backup"),
        ):
            for paths in ([], ["cache/<A&B>", "фото/Мои  документы"]):
                with self.subTest(lang=lang, count=len(paths)):
                    draft = dict(label='Job <one>', targetLabel='Receiver & "copy"', limit=19,
                                 exclusions=paths)
                    page, parsed = self.setup_page(lang, review=draft)
                    self.assertIn(effect, page)
                    self.assertIn("19 МиБ" if lang == "ru" else "19 MiB", page)
                    for value in (draft["label"], draft["targetLabel"], *paths):
                        self.assertEqual(page.count(escape(value)), 1)
                    self.assertEqual(empty in page, not paths)
                    self.assertNotIn("<textarea", page)
                    self.assertNotIn("<select", page)
                    self.assertEqual(len(parsed.forms), 2)
                    for form, action in zip(parsed.forms, ("edit", "apply")):
                        fields = {item["name"]: item for item in form["fields"]}
                        required = {"token", "lang", "action"}
                        if action == "apply":
                            required.add("confirm")
                        self.assertEqual(set(fields), required)
                        self.assertEqual(fields["action"]["type"], "hidden")
                        self.assertEqual(fields["action"]["value"], action)

    def test_selected_profile_exclusions_stay_out_of_links_and_history(self):
        profile = dict(id="selected", label="Job", target="Receiver", limitBytes=1 << 20)
        other = dict(profile, id="other", exclusions=["hidden/profile"])
        paths = ["a/<one & two>", "Фото/Документы"]
        for lang in ("ru", "en"):
            for exclusions in (None, [], paths, tuple(paths)):
                with self.subTest(lang=lang, exclusions=exclusions):
                    selected = profile if exclusions is None else dict(profile, exclusions=exclusions)
                    view = dict(phase="COMPLETE", selected=profile["id"], profiles=[other, selected],
                                sequence=1, generation="e" * 64, revision="b" * 40, message="",
                                history=[dict(sequence=1, generation="e" * 64, when="2035-01-01")])
                    page = ui.render(view, "private-token", lang)
                    self.assertNotIn("hidden/profile", page)
                    self.assertNotIn(paths[0], page)
                    self.assertEqual(_SourcePage(page).links, ["/?lang=ru", "/?lang=en", "/?lang=" + lang])
                    settings = page.split('id="settings"', 1)[1].split("</section>", 1)[0]
                    if exclusions:
                        for path in paths:
                            self.assertIn(escape(path), settings)
                            self.assertEqual(page.count(escape(path)), 1)
                    else:
                        self.assertIn("всё дерево источника" if lang == "ru" else "entire source tree",
                                      settings)


class _SourcePage(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.forms = []
        self.links = []
        self.selected = []
        self.textarea = ""
        self.inside_area = False
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.forms.append(dict(attrs=attrs, fields=[], buttons=[]))
        elif tag in ("input", "select", "textarea"):
            self.forms[-1]["fields"].append(attrs)
            self.inside_area = tag == "textarea"
        elif tag == "option" and "selected" in attrs:
            self.selected.append(attrs["value"])
        elif tag == "button":
            self.forms[-1]["buttons"].append(attrs)
        elif tag == "a":
            self.links.append(attrs["href"])

    def handle_endtag(self, tag):
        if tag == "textarea":
            self.inside_area = False

    def handle_data(self, data):
        if self.inside_area:
            self.textarea += data


if __name__ == "__main__":
    unittest.main()
