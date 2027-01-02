#!/usr/bin/env python3
"""Local enrollment ceilings, explicit review and saved-profile isolation."""
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_schedule_flow import FixtureEnrollment, request
from test_source_exclusions import _SourcePage, encoded


class SourceEnrollmentLimitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        source, root, private, state = (base / name for name in ("source", "volume", "private", "console"))
        for path in (source, root, private, state):
            path.mkdir(mode=0o700)
        self.path = private / "limits.json"
        for name, value in (("ENROLLMENT_LIMITS", self.path), ("Enrollment", FixtureEnrollment)):
            patch = mock.patch.object(console, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.args = SimpleNamespace(config=None, enroll=private, enrollment_limits=str(self.path), directory=state,
                                    op=Path(sys.executable).resolve(), port=18765, revision="a" * 40, upgrade_from=None)
        now = int(time.time())
        trust = dict(domain="a" * 64, repository="f" * 64, epoch=1, writer=encoded(2), maintenance=encoded(3))
        scope = dict(profile="b" * 64, source="d" * 64, ingress="e" * 64)
        self.grant = dict(scope, format="outpost-ingress-authority-1", tenant="c" * 64, revision=1,
                          maxBytes=32768 * (8 << 20), maxObjects=32768, notBefore=now - 60,
                          expiresUnix=now + 3600, trust=trust, signature=encoded(1, 64))
        self.limits = dict(scope, format="outpost-source-enrollment-limits-1", maxMiB=131072, entryLimit=32768)
        self.tree = dict(format="outpost-best-effort-tree-1", origin="1" * 64, path=str(source))
        self.volume = dict(format="outpost-volume-1", scope=scope["source"], epoch=1, root=str(root))
        edge = {"from": scope["source"], "to": scope["ingress"], "mode": "push"}
        placement = dict(domain=trust["domain"], allowedClasses=["trusted"], holders=[edge["to"]],
                         transit=[edge["from"]], edges=[edge])
        nodes = [{"id": name, "class": "trusted", "endpoint": "https://receiver.invalid"}
                 for name in (edge["from"], edge["to"])]
        policy = dict(node=edge["to"], ingress=[self.grant], nodes=nodes, notBefore=now - 60,
                      expiresUnix=now + 3600, domains=[dict(trust=trust, placement=placement)])
        for name, value in (("volume", self.volume), ("tree", self.tree), ("public", dict(publicKey=encoded(4))),
                            ("authority", self.grant), ("receiver-policy", policy), ("limits", self.limits)):
            console.persist(private / (name + ".json"), value)
        for name in ("source.crt", "source.key", "ca.crt", "data-owner.json", "writer-key.json"):
            console.persist(private / name, {})

    def start(self):
        self.server = SimpleNamespace(app=console.application(self.args))
        self.addCleanup(lambda server=self.server: server.app.lock.close())
        return self.server.app

    def fields(self, **updates):
        fields = dict(lang="en", token=self.server.app.token(), confirm="yes", tree=self.tree["path"],
                      receiver=self.grant["ingress"], label="Documents", targetLabel="Copy A",
                      limit="102400", exclusions="cache", entryLimit="2048")
        fields.update(updates)
        return fields

    def decision(self):
        return dict(lang="ru", token=self.server.app.token(), action="apply", confirm="yes")

    def inputs(self, lang):
        form, = _SourcePage(request(self.server, lang=lang)).forms
        return {field["name"]: field for field in form["fields"]}

    def test_limits_require_private_fixed_path_and_enroll(self):
        for option in ("limits.json", str(self.path) + "/", str(self.path.parent / "other.json")):
            with self.subTest(path=option), self.assertRaises(ValueError):
                console.application(SimpleNamespace(**dict(vars(self.args), enrollment_limits=option)))
        with self.assertRaises(ValueError):
            console.application(SimpleNamespace(config=self.path, enrollment_limits=str(self.path)))
        with self.assertRaises(ValueError):
            console.application(SimpleNamespace(**dict(vars(self.args), enroll=self.args.directory)))
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.start()
        self.path.chmod(0o600)
        other = self.path.with_name("other.json")
        other.hardlink_to(self.path)
        with self.assertRaises(ValueError):
            self.start()
        self.path.unlink()
        self.path.symlink_to(other)
        with self.assertRaises(ValueError):
            self.start()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.start()
        self.assertFalse((self.args.directory / "enrollment").exists())

    def test_limits_bind_scope_shape_and_grant_ceiling(self):
        read = console.read_enrollment_limits
        self.assertEqual(read(self.path, self.grant)[:2], (131072, 32768))
        with self.assertRaises(ValueError):
            read(self.path, dict(self.grant, maxBytes=self.grant["maxBytes"] - 1))
        with self.assertRaises(ValueError):
            read(self.path, dict(self.grant, maxBytes=float(self.grant["maxBytes"])))
        console.persist(self.path, dict(self.limits, maxMiB=1, entryLimit=1))
        self.assertEqual(read(self.path, dict(self.grant, maxBytes=2 << 20))[:2], (1, 1))
        with self.assertRaises(ValueError):
            read(self.path, dict(self.grant, maxBytes=(2 << 20) - 1))
        bad = [[], dict(self.limits, format="unknown"), dict(self.limits, extra=True)]
        bad.extend({k: v for k, v in self.limits.items() if k != key} for key in self.limits)
        for key in ("profile", "source", "ingress"):
            bad.append(dict(self.limits, **{key: "9" * 64}))
        for key in ("maxMiB", "entryLimit"):
            for value in (None, True, 1.0, "1", 0, -1, self.limits[key] + 1):
                bad.append(dict(self.limits, **{key: value}))
        for index, value in enumerate(bad):
            with self.subTest(index=index), self.assertRaises(ValueError):
                console.persist(self.path, value)
                read(self.path, self.grant)
        self.path.write_text(json.dumps(self.limits)[:-1] + ', "entryLimit": 10}')
        with self.assertRaises(ValueError):
            read(self.path, self.grant)

    def test_form_enforces_canonical_limits_and_small_defaults(self):
        console.persist(self.path, dict(self.limits, maxMiB=4, entryLimit=3))
        app = self.start()
        fields = self.inputs("ru")
        for key, high in (("limit", "4"), ("entryLimit", "3")):
            self.assertEqual((fields[key]["max"], fields[key]["value"]), (high, high))
        valid = self.fields(limit="1", entryLimit="1")
        for key in ("limit", "entryLimit"):
            request(self.server, {k: v for k, v in valid.items() if k != key}, post_status=409)
            for value in ("0", "01", "-1", "5", "1.0", "1e0", "１", " 1", ""):
                with self.subTest(key=key, value=value):
                    request(self.server, dict(valid, **{key: value}), post_status=409)
        request(self.server, dict(valid, entryLimit="4"), post_status=409)
        self.assertIsNone(app.review)
        request(self.server, valid)
        self.assertEqual((app.review["limit"], app.review["entryLimit"]), (1, 1))

    def test_scan_description_tracks_enrollment_limits_in_both_languages(self):
        self.start()
        for review in (False, True):
            if review:
                request(self.server, self.fields(entryLimit="512"))
            for lang, phrase, old in (("ru", "выбранный лимит", "128 записей"),
                                      ("en", "selected entry limit", "128 entries")):
                page = request(self.server, lang=lang)
                self.assertIn(phrase, page)
                self.assertNotIn(old, page)
                if review:
                    self.assertIn("<dd>512</dd>", page)

    def test_review_apply_and_reopen_use_only_confirmed_limits(self):
        app = self.start()
        for lang in ("ru", "en"):
            fields = self.inputs(lang)
            for key, high, default in (("limit", "131072", "64"), ("entryLimit", "32768", "128")):
                field = fields[key]
                self.assertEqual((field["type"], field["min"], field["max"], field["value"]),
                                 ("number", "1", high, default))
                self.assertIn("required", field)
        request(self.server, self.fields(limit="131072", entryLimit="32768"))
        request(self.server, dict(action="edit", token=app.token(), lang="en"))
        fields = self.inputs("ru")
        self.assertEqual((fields["limit"]["value"], fields["entryLimit"]["value"]), ("131072", "32768"))
        request(self.server, self.fields())
        for lang, unit, label in (("ru", "МиБ", "Лимит записей при обходе"), ("en", "MiB", "Scan entry limit")):
            page = request(self.server, lang=lang)
            self.assertIn("102400 " + unit, page)
            self.assertIn(f"<dt>{label}</dt><dd>2048</dd>", page)
            self.assertNotIn('name="entryLimit"', page)
        request(self.server, dict(self.decision(), entryLimit="32768"), post_status=409)
        self.assertFalse(app.dest.exists())
        request(self.server, self.decision())
        saved = app.dest / "source.json"
        boot = console.read(saved)
        self.assertEqual(boot["profile"]["maxSourceBytes"], 102400 << 20)
        self.assertEqual(boot["profile"]["selection"]["entryLimit"], 2048)
        self.assertEqual(boot["limits"], dict(capacity=256 << 20, reserve=54 << 20, spool=64 << 20, telemetry=1 << 20))
        self.assertFalse((Path(self.volume["root"]) / "runtime").exists())
        self.server.app.lock.close()
        self.path.unlink()
        for option in (str(self.path), None):
            self.args.enrollment_limits = option
            reopened = self.start()
            self.assertEqual(reopened.state["phase"], "UNCONFIGURED")
            self.assertEqual(reopened.profiles[0]["limitBytes"], 102400 << 20)
            self.assertEqual(console.read(saved), boot)
            reopened.lock.close()

    def test_changed_inputs_or_expiry_abort_publication(self):
        app = self.start()
        original = self.path.read_bytes()
        self.path.write_bytes(original + b"\n")
        request(self.server, self.fields(), post_status=409)
        self.path.write_bytes(original)
        request(self.server, self.fields())
        authority = self.args.enroll / "authority.json"
        authority.write_bytes(authority.read_bytes() + b"\n")
        request(self.server, self.decision(), post_status=409)
        console.persist(authority, dict(self.grant, revision=2))
        request(self.server, self.decision(), post_status=409)
        console.persist(authority, self.grant)
        with mock.patch.object(console.time, "time", return_value=app.expiry):
            request(self.server, self.decision(), post_status=409)
        validate = console.Agent.validate

        def replace_at_validation(agent):
            result = validate(agent)
            console.persist(self.path, dict(self.limits, entryLimit=4096))
            return result

        with mock.patch.object(console.Agent, "validate", replace_at_validation):
            request(self.server, self.decision(), post_status=409)
        self.assertEqual(console.read(self.path)["entryLimit"], 4096)
        self.assertFalse(app.dest.exists())
        self.assertEqual([p.name for p in app.dir.iterdir()], ["console.lock"])

    def test_legacy_setup_keeps_original_limits(self):
        self.args.enrollment_limits = None
        app = self.start()
        self.assertNotIn("entryLimit", self.inputs("en"))
        self.assertEqual(app.view()["maxMiB"], 64)
        fields = self.fields(limit="64")
        request(self.server, fields, post_status=409)
        del fields["entryLimit"]
        request(self.server, dict(fields, limit="65"), post_status=409)
        request(self.server, fields)
        request(self.server, self.decision())
        profile = console.read(app.dest / "source.json")["profile"]
        self.assertEqual(profile["maxSourceBytes"], 64 << 20)
        self.assertEqual(profile["selection"]["entryLimit"], 128)


if __name__ == "__main__":
    unittest.main()
