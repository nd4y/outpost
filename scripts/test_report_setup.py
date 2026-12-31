#!/usr/bin/env python3
"""Exercise report setup with synthetic enrollment documents and a read-only API."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_setup
import test_management_setup as staged


class ReportSetupTests(unittest.TestCase):
    def setUp(self):
        pair = staged.SetupTests()
        self.addCleanup(pair.doCleanups)
        pair.setUp()
        self.inbox = pair.root
        self.endpoint = "https://receiver.invalid:9443"
        pair.policy["nodes"][1]["endpoint"] = self.endpoint
        pair.stage("policy", pair.policy)
        self.output = self.new_output()
        self.identity = "f" * 64
        self.tenant, self.node, self.domain = "c" * 64, "b" * 64, "d" * 64
        self.session = dict(format="outpost-management-session-1", actor="1" * 64,
                            roles=["owner"], scopes=[dict(tenant=self.tenant, domain=self.domain)])
        self.configuration = dict(format="outpost-management-config-1", node=self.node,
                                  revision=1, digest=self.policy_digest())
        self.nodes_path = f"/api/v1/tenants/{self.tenant}/nodes?limit=128"
        self.live = {"node": self.node, "class": "trusted", "tenant": self.tenant, "domains": [self.domain],
                     "revoked": False, "enrollmentRevision": 1, "reportSequence": 0, "reportState": "MISSING"}
        self.nodes = dict(format="outpost-management-nodes-1", revision=3, items=[self.live])
        self.config_path = f"/api/v1/tenants/{self.tenant}/nodes/{self.node}/configuration"
        self.report_path = f"/api/v1/tenants/{self.tenant}/nodes/{self.node}/domains/{self.domain}/report"
        self.report = (404, b'{"code":"UNAVAILABLE"}')
        self.reads = []

    def new_output(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        root.chmod(0o700)
        return root

    def policy_digest(self):
        return hashlib.sha256((self.inbox / "policy.json").read_bytes()).hexdigest()

    def request(self, method, path, body=b""):
        self.assertEqual((method, body), ("GET", b""))
        self.reads.append(path)
        if path == "/api/v1/session":
            value = self.session
        elif path == self.nodes_path:
            value = self.nodes
        elif path == self.report_path:
            return self.report
        elif path == self.config_path:
            value = self.configuration
        else:
            self.fail("unexpected management request")
        return 200, json.dumps(value).encode()

    def handle(self, method, body=b"", lang="en"):
        status, page = report_setup.handle(method, body, lang, self.inbox, self.output,
                                           self.identity, Path("/private"), Path("/worker"), self.request)
        self.assertIsInstance(page, bytes)
        return status, page.decode("utf-8")

    def get_form(self, lang="en"):
        status, page = self.handle("GET", lang=lang)
        self.assertEqual(status, 200)
        self.assertIn(f'lang="{lang}"', page)
        tokens = re.findall(r'name="token" value="([^"]+)"', page)
        self.assertEqual(len(tokens), 1)
        self.assertIn('name="interval"', page)
        self.assertIn('name="confirm"', page)
        self.assertEqual(list(self.output.iterdir()), [])
        return dict(token=tokens[0], confirm="yes", interval="60")

    def post(self, fields, lang="en"):
        return self.handle("POST", urlencode(fields, doseq=True).encode(), lang)[0]

    def reject(self, fields):
        self.assertGreaterEqual(self.post(fields), 400)
        self.assertEqual(list(self.output.iterdir()), [])

    def profiles(self, seconds):
        collector, worker = self.output / "collector.json", self.output / "worker-report.json"
        for path in (collector, worker):
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        client = json.loads(collector.read_bytes())
        self.assertEqual(client, dict(format="outpost-report-pull-client-1", tenant=self.tenant,
                                      domain=self.domain, node=self.node, endpoint=self.endpoint,
                                      identity=self.identity, intervalSeconds=seconds,
                                      certificateFile="/private/collector.crt",
                                      privateKeyFile="/private/collector.key", caFile="/private/ca.crt"))
        profile = json.loads(worker.read_bytes())
        self.assertEqual(profile["format"], "outpost-report-profile-1")
        self.assertEqual(profile["identity"], self.identity)
        self.assertEqual(profile["domain"], self.domain)
        self.assertEqual(profile["enrollmentFile"], "/worker/receiver.json")
        self.assertTrue(profile["endpoint"].startswith("https://"))
        self.assertEqual(profile["schedule"]["format"], "outpost-report-dispatch-1")
        self.assertIs(profile["schedule"]["enabled"], False)
        return [(p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes()) for p in (collector, worker)]

    def test_owner_socket_checks_host_and_reads_session_and_configuration(self):
        directory = self.new_output()
        with report_setup.web.listener(directory) as server:
            server.host = "127.0.0.1:38766"
            server.inbox = None
            server.management = SimpleNamespace(request=self.request)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            try:
                read = report_setup.read_gateway
                for path, want in (("/api/v1/session", self.session), (self.config_path, self.configuration)):
                    code, response = read(directory, 38766, "GET", path)
                    self.assertEqual((code, json.loads(response)), (200, want))
                with self.assertRaises(ValueError):
                    read(directory, 38765, "GET", "/api/v1/session")
                with self.assertRaises(ValueError):
                    read(directory, 38766, "POST", self.config_path, b"{}")
                self.assertEqual(self.reads, ["/api/v1/session", self.config_path])
            finally:
                server.shutdown()
                thread.join(3)
            self.assertFalse(thread.is_alive())
        self.assertFalse((directory / "management.sock").exists())

    def test_owner_get_is_read_only_and_identical_post_preserves_both_files(self):
        self.get_form("ru")
        fields = self.get_form("en")
        self.reads.clear()
        self.assertEqual(self.post(fields), 200)
        self.assertIn("/api/v1/session", self.reads)
        self.assertIn(self.config_path, self.reads)
        self.assertIn(self.nodes_path, self.reads)
        first = self.profiles(60)
        self.assertEqual(self.post(fields, "ru"), 200)
        self.assertEqual(self.profiles(60), first)
        self.assertGreaterEqual(self.post(dict(fields, interval="61")), 400)
        self.assertEqual(self.profiles(60), first)

    def test_interval_bounds_and_form_integrity(self):
        fields = self.get_form()
        for value in ("", "0", "29", "86401", "-60", "60.0", "6e1", ["60", "61"]):
            with self.subTest(interval=value):
                self.reject(dict(fields, interval=value))
        for key in fields:
            self.reject({k: v for k, v in fields.items() if k != key})
        for change in (dict(confirm="no"), dict(confirm=["yes", "yes"]), dict(token="invalid"),
                       dict(token=[fields["token"], fields["token"]]),
                       dict(endpoint="https://other.invalid"), dict(receiver="other"),
                       dict(identity="9" * 64), dict(privateKeyFile="/other/key"), dict(enabled="true")):
            self.reject(dict(fields, **change))
        for seconds, lang in ((30, "ru"), (86400, "en")):
            with self.subTest(seconds=seconds):
                self.output = self.new_output()
                self.assertEqual(self.post(dict(self.get_form(lang), interval=str(seconds)), lang), 200)
                self.profiles(seconds)

    def test_live_owner_scope_and_policy_are_rechecked_before_creation(self):
        fields = self.get_form()
        session, configuration = self.session, self.configuration
        for changes in (dict(roles=["operator"]), dict(roles=["viewer"]), dict(scopes=[]),
                        dict(scopes=[dict(tenant="2" * 64, domain=self.domain)]),
                        dict(scopes=[dict(tenant=self.tenant, domain="3" * 64)])):
            self.session = dict(session, **changes)
            self.reject(fields)
        self.session = session
        for changes in (dict(node="2" * 64), dict(revision=2), dict(digest="3" * 64)):
            self.configuration = dict(configuration, **changes)
            self.reject(fields)

    def test_review_binds_staged_inputs_even_if_new_policy_is_published(self):
        fields = self.get_form()
        for name in ("source", "receiver", "policy"):
            path = self.inbox / (name + ".json")
            original = path.read_bytes()
            doc = json.loads(original)
            doc["signature"] = "replacement"
            path.write_text(json.dumps(doc))
            self.configuration["digest"] = self.policy_digest()
            with self.subTest(document=name):
                self.reject(fields)
            path.write_bytes(original)
        self.configuration["digest"] = self.policy_digest()
        self.identity = "8" * 64
        self.reject(fields)

    def test_prior_report_or_uncertain_history_blocks_new_counter(self):
        fields = self.get_form()
        original = self.nodes
        for changes in (dict(items=[]), dict(items=[self.live, self.live]), dict(nextCursor="more"),
                        dict(format="unknown")):
            self.nodes = dict(original, **changes)
            self.reject(fields)
        for changes in (dict(node="0" * 64), dict(tenant="0" * 64), dict(domains=[]),
                        dict(revoked=True), dict(enrollmentRevision=2), dict(enrollmentRevision=True),
                        {"class": "untrusted"}, dict(reportSequence=1), dict(reportSequence=False),
                        dict(reportState="CURRENT"), dict(reportState="STALE")):
            with self.subTest(live=changes):
                self.nodes = dict(original, items=[dict(self.live, **changes)])
                self.reject(fields)
        self.nodes = original
        fields = self.get_form()
        for prior in [(200, b'{"sequence":32}'), (503, b'{"code":"UNAVAILABLE"}'),
                      (404, b'{"code":"INVALID"}'), (200, b'null')]:
            self.report = prior
            self.reject(fields)

    def test_existing_profiles_and_links_are_never_overwritten(self):
        for name in ("collector.json", "worker-report.json"):
            for linked in (False, True):
                with self.subTest(name=name, linked=linked):
                    self.output = self.new_output()
                    fields = self.get_form()
                    path = self.output / name
                    target = self.inbox / "foreign.json" if linked else path
                    target.write_bytes(b"existing private file")
                    target.chmod(0o600)
                    if linked:
                        path.symlink_to(target)
                    before = path.lstat().st_ino
                    self.assertGreaterEqual(self.post(fields), 400)
                    self.assertEqual(path.lstat().st_ino, before)
                    self.assertEqual(target.read_bytes(), b"existing private file")

    def test_staged_file_permissions_and_output_permissions_are_rechecked(self):
        fields = self.get_form()
        policy = self.inbox / "policy.json"
        policy.chmod(0o644)
        self.reject(fields)
        policy.chmod(0o600)
        self.output.chmod(0o755)
        self.reject(fields)


if __name__ == "__main__":
    unittest.main()
