#!/usr/bin/env python3
"""Exercise the optional receiver policy check without network or credentials."""
import hashlib
import json
from pathlib import Path
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control as control


class SourceControlTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.receiver = "a" * 64
        grant = dict(ingress=self.receiver, trust=dict(domain="d" * 64, epoch=1),
                     notBefore=1, expiresUnix=int(time.time()) + 600)
        self.raw = json.dumps(dict(node=self.receiver, ingress=[grant], revision=42,
                                   domains=[dict(trust=grant["trust"])],
                                   notBefore=1, expiresUnix=grant["expiresUnix"])).encode()
        self.policy = self.root / "policy.json"
        for name, value in (("authority.json", json.dumps(grant).encode()), ("policy.json", self.raw),
                            ("source.crt", b"fixture"), ("source.key", b"fixture"), ("ca.crt", b"fixture")):
            path = self.root / name
            path.write_bytes(value)
            path.chmod(0o600)
        for obj, key, value in ((control, "PRIVATE", self.root), (control, "POLICY", self.policy),
                                (ssl.SSLContext, "load_verify_locations", mock.Mock()),
                                (ssl.SSLContext, "load_cert_chain", mock.Mock())):
            patcher = mock.patch.object(obj, key, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.config = self.open_control()
        patcher = mock.patch.object(control.http.client, "HTTPSConnection")
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)
        self.client = self.connect.return_value
        self.reply = self.client.getresponse.return_value.__enter__.return_value
        self.reply.status = 200
        self.reply.length = None
        self.reply.getheader.side_effect = {"Content-Type": "application/json"}.get
        self.reply.read.return_value = self.raw

    def open_control(self):
        return control.PinnedControl("https://control:9443", self.root, console.persist)

    def test_exact_document_and_relay_path(self):
        tls = self.config.tls
        self.assertEqual(tls.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(tls.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertTrue(tls.check_hostname)
        self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
        tls.load_verify_locations.assert_called_once_with(cafile=str(self.root / "ca.crt"))
        tls.load_cert_chain.assert_called_once_with(str(self.root / "source.crt"),
                                                   str(self.root / "source.key"), password="")
        page = self.config.decorate("<main></main>", "en")
        self.assertIn("matches the local copy", page)
        self.assertIn("<code>42</code>", page)
        self.connect.assert_called_once_with("control", 9443, context=tls, timeout=3)
        self.client.request.assert_called_once_with("GET", "/v1/config/" + self.receiver,
                                                    headers={"Accept": "application/json"})
        self.reply.read.assert_called_once_with(len(self.raw) + 1)
        self.client.close.assert_called_once()
        self.assertFalse(self.config.marker.exists())

    def test_changed_bytes_block_across_restart_and_outage_until_exact_match(self):
        self.reply.read.return_value = self.raw + b"\n"
        page = self.config.decorate('<main><button type="submit">Run</button></main>', "ru")
        self.assertIn("Политика изменилась", page)
        self.assertIn('type="submit" disabled', page)
        self.assertEqual(console.read(self.config.marker), {"blocked": True})
        reopened = self.open_control()
        self.client.request.side_effect = TimeoutError
        self.assertFalse(reopened.refresh())
        self.client.request.side_effect = None
        self.reply.read.return_value = self.raw
        self.assertTrue(reopened.refresh())
        self.assertEqual(console.read(reopened.marker), {"blocked": False})

    def test_rejects_redirect_denial_tls_failure_and_local_policy_drift(self):
        for status in (301, 403, 404):
            self.reply.status = status
            self.assertFalse(self.config.refresh())
        self.reply.read.assert_not_called()
        self.client.request.side_effect = ssl.SSLCertVerificationError()
        self.assertFalse(self.config.refresh())
        self.assertEqual(self.config.status, "rejected")
        self.client.request.side_effect = TimeoutError
        self.policy.write_bytes(self.raw + b" ")
        self.assertFalse(self.config.refresh())
        self.assertEqual(self.config.status, "invalid")

    def test_backup_rechecks_after_page_load_and_outage_preserves_autonomy(self):
        app = console.Console.__new__(console.Console)
        app.control = self.config
        app.state = dict(nonce="nonce", phase="READY", selected="job", sequence=0, generation="", history=[])
        app.key = bytes(32)
        app.path = self.root / "state.json"
        app.paths = {"job": self.policy}
        app.profile_pins = {"job": hashlib.sha256(self.raw).digest()}
        agent = mock.Mock()
        app.agents = {"job": agent}
        agent.capture.return_value = dict(sequence=1, generation="e" * 64)
        self.assertIn("matches", app.control.decorate("<main></main>", "en"))
        form = dict(action="capture", confirm="yes", lang="en", token=app.token())
        self.reply.read.return_value = b"{}"
        app.act(form)
        agent.capture.assert_not_called()
        self.assertEqual(app.state["phase"], "READY")
        self.reply.read.return_value = self.raw
        self.assertTrue(app.control.refresh())
        with self.assertRaises(ValueError):
            app.act(form)
        self.client.request.side_effect = ConnectionRefusedError
        app.act(dict(form, token=app.token()))
        agent.capture.assert_called_once_with(0, resume=False)
        self.assertEqual(app.state["phase"], "COMPLETE")
        self.assertIn("Центр недоступен", app.control.decorate("<main></main>", "ru"))

    def test_domain_deadline_is_exclusive_online_and_offline(self):
        doc = json.loads(self.raw)
        deadline = doc["expiresUnix"] - 300
        doc["domains"][0]["offlineUntilUnix"] = deadline
        body = json.dumps(doc).encode()
        self.policy.write_bytes(body)
        self.reply.read.return_value = body
        for outcome in ("online", "offline"):
            with self.subTest(outcome=outcome):
                config = self.open_control()
                self.assertEqual(config.end, deadline)
                self.client.request.side_effect = None
                with mock.patch.object(control.time, "time", return_value=deadline - 1):
                    self.assertTrue(config.refresh())
                    if outcome == "offline":
                        self.client.request.side_effect = TimeoutError
                        self.assertTrue(config.refresh())
                before = self.client.request.call_count
                with mock.patch.object(control.time, "time", return_value=deadline):
                    self.assertFalse(config.refresh())
                    self.assertFalse(self.open_control().refresh())
                self.assertEqual(self.client.request.call_count, before)
                self.assertEqual(config.status, "invalid")
        self.client.request.side_effect = None
        with mock.patch.object(control.time, "time", side_effect=[deadline - 1, deadline]):
            self.assertFalse(config.refresh())

    def test_rejects_bad_domain_windows_and_ambiguous_trust(self):
        doc = json.loads(self.raw)
        original = doc["domains"][0]
        self.assertEqual(self.config.end, doc["expiresUnix"])
        for bad in (False, None, "0", -1, 1, doc["expiresUnix"] + 1, 10.1):
            self.policy.write_bytes(json.dumps(dict(doc, domains=[dict(original, offlineUntilUnix=bad)])).encode())
            with self.subTest(bad=bad), self.assertRaises((ValueError, KeyError)):
                self.open_control()
        for domains in ([], [original, original], [dict(trust=dict(domain="f" * 64))],
                        [dict(trust=dict(original["trust"], epoch=7))]):
            self.policy.write_bytes(json.dumps(dict(doc, domains=domains)).encode())
            with self.assertRaises((ValueError, KeyError)):
                self.open_control()
        self.policy.write_bytes(json.dumps(dict(doc, domains=[dict(original, offlineUntilUnix=0)])).encode())
        self.assertEqual(self.open_control().end, doc["expiresUnix"])

    def test_endpoint_is_https_origin_only(self):
        for value in ("http://control", "https://user@control", "https://control/other",
                      "https://control:0", "https://control?", "https://control#frag", "https://control\\host"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                control.origin(value)


if __name__ == "__main__":
    unittest.main()
