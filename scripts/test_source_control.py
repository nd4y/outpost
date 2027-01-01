#!/usr/bin/env python3
"""Exercise receiver policy and schedule transport without network or credentials."""
import base64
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
        self.tenant = "b" * 64
        grant = dict(tenant=self.tenant, ingress=self.receiver, source="e" * 64, profile="f" * 64,
                     trust=dict(domain="d" * 64, epoch=1),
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
        # A regular source has no producer attestation or standby route.
        agent = mock.Mock(export_method=None, standby=False)
        app.agents = {"job": agent}
        def capture(previous, *, resume, progress):
            progress.bind("1" * 64, "")
            return dict(sequence=1, generation="e" * 64)

        agent.capture.side_effect = capture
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
        job = app.manual
        job.worker.join(3)
        app.finish_manual()
        agent.capture.assert_called_once_with(0, resume=False, progress=job)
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

    def test_schedule_observation_put_requires_exact_scope_and_signed_echo(self):
        now = int(time.time())
        scope = dict(tenant=self.tenant, node=self.receiver, domain="d" * 64, source="e" * 64, profile="f" * 64)
        value = dict(format="outpost-source-observation-1", **scope, operationId="1" * 64,
                     revision=1, orderDigest="2" * 64, localRevision=3, observedUnix=now, updatedUnix=now - 2,
                     enabled=False, hold=True, blocked=False, phase="PAUSED", nextUnix=now + 90,
                     lastSequence=0, attempts=0, signature=base64.b64encode(bytes(64)).decode())
        document = base64.b64encode(json.dumps(value, separators=(",", ":")).encode()).decode()
        view = dict(format="outpost-source-observation-view-1", **scope, revision=1, orderDigest="2" * 64,
                    configurationDigest=hashlib.sha256(self.raw).hexdigest(), state="CURRENT", observation=value)
        path = f"/api/v1/tenants/{self.tenant}/nodes/{self.receiver}/domains/{scope['domain']}/source-schedule"
        self.reply.read.return_value = json.dumps(view).encode()
        self.assertEqual(self.config.observe_assignment(document), ("CURRENT", now))
        self.connect.assert_called_once_with("control", 9443, context=self.config.tls, timeout=3)
        self.client.request.assert_called_once_with(
            "PUT", path + "/observation",
            body=b'{"format":"outpost-source-observation-upload-1","document":"' + document.encode() + b'"}',
            headers={"Accept": "application/json", "Content-Type": "application/json", "X-Outpost-Request": "1"})
        self.reply.read.return_value = json.dumps(dict(view, state="STALE")).encode()
        self.assertEqual(self.config.observe_assignment(document), ("STALE", now))
        for change in (dict(state="NONE"), dict(extra=True), dict(profile="0" * 64),
                       dict(configurationDigest="0" * 64), dict(revision=True), dict(orderDigest="0" * 64),
                       dict(observation=dict(value, hold=1)), dict(observation=dict(value, observedUnix=now - 1)),
                       dict(observation=dict(value, signature="changed"))):
            self.reply.read.return_value = json.dumps(dict(view, **change)).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.config.observe_assignment(document)
        before = self.client.request.call_count
        for change in (dict(tenant="0" * 64), dict(operationId="private"), dict(path="/private"), dict(hold=1)):
            raw = json.dumps(dict(value, **change), separators=(",", ":")).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.config.observe_assignment(base64.b64encode(raw).decode())
        self.assertEqual(self.client.request.call_count, before)
        for status in (404, 405, 501):
            self.reply.status = status
            with self.assertRaises(control.ObservationUnsupported):
                self.config.observe_assignment(document)
        for status in (403, 409):
            self.reply.status = status
            with self.assertRaises(ValueError):
                self.config.observe_assignment(document)
        self.reply.status = 503
        self.assertIsNone(self.config.observe_assignment(document))
        self.assertFalse(self.config.blocked)
        self.assertFalse(self.config.marker.exists())

    def test_schedule_assignment_and_ack_use_exact_relay_scope_and_tls(self):
        path = f"/api/v1/tenants/{self.tenant}/nodes/{self.receiver}/domains/{'d' * 64}/source-schedule"
        document = base64.b64encode(b"opaque signed order").decode()
        self.reply.read.return_value = json.dumps(dict(format="outpost-source-assignment-delivery-1",
                                                       document=document)).encode()
        self.reply.length = len(self.reply.read.return_value)
        self.reply.getheader.side_effect = {"Content-Type": "application/json",
                                            "Content-Length": str(self.reply.length)}.get
        self.assertEqual(self.config.assignment(), document)
        self.connect.assert_called_once_with("control", 9443, context=self.config.tls, timeout=3)
        self.client.request.assert_called_once_with("GET", path + "/assignment", body=None,
                                                    headers={"Accept": "application/json"})
        self.reply.read.assert_called_once_with((16 << 10) + 1)
        self.reply.getheader.side_effect = {"Content-Type": "application/json", "Transfer-Encoding": "chunked"}.get
        self.reply.length = None
        self.reply.read.return_value = b'{"format":"outpost-source-assignment-delivery-1","document":""}'
        self.assertEqual(self.config.assignment(), "")
        receipt = base64.b64encode(b"opaque signed receipt").decode()
        answer = dict(format="outpost-source-assignment-acknowledged-1", orderDigest="a" * 64,
                      revision=1, localRevision=(1 << 53) - 1)
        self.reply.read.return_value = json.dumps(answer).encode()
        self.assertEqual(self.config.acknowledge(receipt), answer)
        self.client.request.assert_called_with(
            "PUT", path + "/receipt",
            body=b'{"format":"outpost-source-assignment-ack-1","document":"' + receipt.encode() + b'"}',
            headers={"Accept": "application/json", "Content-Type": "application/json", "X-Outpost-Request": "1"})
        self.reply.read.assert_called_with(4097)
        self.assertEqual(self.client.close.call_count, 3)
        self.assertFalse(self.config.marker.exists())

    def test_schedule_refusal_transports_only_the_exact_source_statement(self):
        value = dict(format="outpost-source-assignment-refusal-1", tenant=self.tenant, node=self.receiver,
                     domain="d" * 64, source="e" * 64, profile="f" * 64, operationId="2" * 64, revision=2,
                     orderDigest="3" * 64, reason="INTERVAL_BELOW_LOCAL_MINIMUM", minimumMinutes=30,
                     signature=base64.b64encode(bytes(64)).decode())
        document = base64.b64encode(json.dumps(value).encode()).decode()
        ack = dict(format="outpost-source-assignment-refused-1", orderDigest=value["orderDigest"],
                   revision=2, minimumMinutes=30)
        self.reply.read.return_value = json.dumps(ack).encode()
        self.assertEqual(self.config.refuse(document), ack)
        path = f"/api/v1/tenants/{self.tenant}/nodes/{self.receiver}/domains/{'d' * 64}/source-schedule/refusal"
        self.client.request.assert_called_once_with(
            "PUT", path,
            body=b'{"format":"outpost-source-assignment-refusal-upload-1","document":"' + document.encode() + b'"}',
            headers={"Accept": "application/json", "Content-Type": "application/json", "X-Outpost-Request": "1"})
        for changes in (dict(source="5" * 64), dict(node="7" * 64), dict(profile="6" * 64),
                        dict(domain="1" * 64), dict(path="/private"), dict(reason="OTHER"),
                        dict(revision=True), dict(minimumMinutes=15), dict(signature="e30=")):
            bad = base64.b64encode(json.dumps(dict(value, **changes)).encode()).decode()
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.config.refuse(bad)
        self.assertEqual(self.client.request.call_count, 1)
        for changes in (dict(format="unknown"), dict(orderDigest="0" * 64), dict(revision=3),
                        dict(minimumMinutes=31), dict(minimumMinutes=True), dict(extra=1)):
            self.reply.read.return_value = json.dumps(dict(ack, **changes)).encode()
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.config.refuse(document)
        self.reply.status = 503
        self.assertIsNone(self.config.refuse(document))
        for status in (301, 400, 403, 404, 405, 409, 501):
            self.reply.status = status
            with self.assertRaises(ValueError):
                self.config.refuse(document)

    def test_schedule_offline_is_distinct_from_rejection_and_tls_errors(self):
        for action in (self.config.assignment, lambda: self.config.acknowledge("e30=")):
            for status in (502, 503, 504):
                self.reply.status = status
                self.assertIsNone(action())
            for status in (201, 204, 301, 307, 400, 403, 404, 409, 429, 500):
                self.reply.status = status
                with self.subTest(status=status), self.assertRaises(ValueError):
                    action()
            for reason in (TimeoutError, ConnectionRefusedError, OSError):
                self.client.request.side_effect = reason
                self.assertIsNone(action())
            for reason in (ssl.SSLCertVerificationError, ssl.SSLError, control.http.client.BadStatusLine("bad")):
                self.client.request.side_effect = reason
                with self.subTest(reason=reason), self.assertRaises(ValueError):
                    action()
            self.client.request.side_effect = None
        self.reply.read.assert_not_called()
        self.assertEqual(self.client.close.call_count, self.connect.call_count)
        self.assertFalse(self.config.marker.exists())
        self.reply.status = 200
        self.assertTrue(self.config.refresh())

    def test_schedule_rechecks_local_authority_and_deadline_even_after_timeout(self):
        deadline = self.config.end
        for action in (self.config.assignment, lambda: self.config.acknowledge("e30=")):
            for outcome in (None, TimeoutError):
                self.client.request.side_effect = outcome
                self.reply.read.return_value = b'{}'
                before = self.connect.call_count
                with mock.patch.object(control.time, "time", return_value=deadline), self.assertRaises(ValueError):
                    action()
                self.assertEqual(self.connect.call_count, before)
                with mock.patch.object(control.time, "time", side_effect=[deadline - 1, deadline]), self.assertRaises(ValueError):
                    action()
                self.assertEqual(self.connect.call_count, before + 1)
            for path in (self.policy, self.root / "authority.json"):
                saved = path.read_bytes()

                def change_while_waiting(*args, **kwargs):
                    path.write_bytes(saved + b"\n")
                    raise TimeoutError

                self.client.request.side_effect = change_while_waiting
                with self.assertRaises(ValueError):
                    action()
                path.unlink()
                before = self.connect.call_count
                with self.assertRaises(ValueError):
                    action()
                self.assertEqual(self.connect.call_count, before)
                path.write_bytes(saved)
                path.chmod(0o600)
            self.client.request.side_effect = None
        self.config.blocked = True
        before = self.connect.call_count
        with self.assertRaises(ValueError):
            self.config.assignment()
        self.assertEqual(self.connect.call_count, before)

    def test_schedule_rejects_noncanonical_base64_and_bad_envelopes(self):
        delivery = {"format": "outpost-source-assignment-delivery-1", "document": "e30="}
        for bad in (None, 42, False, [], "!", "e30", "e30=\n", "e31=", "-_8=", "é",
                    base64.b64encode(bytes(8193)).decode()):
            before = self.connect.call_count
            with self.subTest(bad=type(bad)), self.assertRaises(ValueError):
                self.config.acknowledge(bad)
            self.assertEqual(self.connect.call_count, before)
            self.reply.read.return_value = json.dumps(dict(delivery, document=bad)).encode()
            with self.assertRaises(ValueError):
                self.config.assignment()
        with self.assertRaises(ValueError):
            self.config.acknowledge("")
        for env in (dict(delivery, extra=1), dict(delivery, format="wrong"), {"format": delivery["format"]}):
            self.reply.read.return_value = json.dumps(env).encode()
            with self.assertRaises(ValueError):
                self.config.assignment()
        ack = dict(format="outpost-source-assignment-acknowledged-1", orderDigest="f" * 64,
                   revision=1, localRevision=9)
        for change in (dict(orderDigest="F" * 64), dict(orderDigest=None), dict(localRevision=True),
                       dict(revision=1 << 53), dict(localRevision=0), dict(revision=1.0), dict(extra=1),
                       dict(format="outpost-source-assignment-ack-1")):
            self.reply.read.return_value = json.dumps(dict(ack, **change)).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.config.acknowledge("e30=")
        self.reply.read.return_value = b'{"format":"outpost-source-assignment-delivery-1","document":"","document":""}'
        with self.assertRaises(ValueError):
            self.config.assignment()

    def test_schedule_limits_framing_body_and_encoding(self):
        for action, limit in ((self.config.assignment, 16 << 10), (lambda: self.config.acknowledge("e30="), 4096)):
            for headers in ({"Content-Type": "text/plain"}, {"Content-Encoding": "gzip"},
                            {"Content-Length": "-1"}, {"Transfer-Encoding": "gzip"},
                            {"Transfer-Encoding": "chunked", "Content-Length": "3"}):
                self.reply.getheader.side_effect = {"Content-Type": "application/json", **headers}.get
                with self.assertRaises(ValueError):
                    action()
            self.reply.getheader.side_effect = {"Content-Type": "application/json"}.get
            self.reply.length = limit + 1
            before = self.reply.read.call_count
            with self.assertRaises(ValueError):
                action()
            self.assertEqual(self.reply.read.call_count, before)
            self.reply.length = None
            for body in (b"\xff", b"", b"[]" + b" " * limit, b"{}{}"):
                self.reply.read.return_value = body
                with self.assertRaises(ValueError):
                    action()
                self.reply.read.assert_called_with(limit + 1)
            self.reply.length = 99
            self.reply.read.return_value = b'{"format":"outpost-source-assignment-delivery-1","document":""}'
            with self.assertRaises(ValueError):
                action()
            self.reply.length = None

    # Transport fixtures exercise bounded envelopes and bindings. The policy
    # and order signatures themselves belong to the separate Go verifier.
    def successor(self, **changes):
        policy = dict(json.loads(self.raw), format="outpost-control-1", revision=43,
                      signature=base64.b64encode(bytes(64)).decode())
        return json.dumps({**policy, **changes}).encode()

    def delivery(self, policy, **changes):
        grant = json.loads(self.config.authority)
        order = dict(format="outpost-source-assignment-1", service="1" * 64,
                     publicKey=base64.b64encode(bytes(32)).decode(), tenant=self.tenant,
                     node=self.receiver, domain=grant["trust"]["domain"], source=grant["source"],
                     profile=grant["profile"], configurationDigest=hashlib.sha256(policy).hexdigest(),
                     operationId="2" * 64, actor="3" * 64, revision=2, enabled=False,
                     intervalMinutes=30, issuedUnix=int(time.time()) - 10, expiresUnix=grant["expiresUnix"],
                     signature=base64.b64encode(bytes(64)).decode())
        document = base64.b64encode(json.dumps({**order, **changes}).encode()).decode()
        return json.dumps(dict(format="outpost-source-assignment-delivery-1", document=document)).encode()

    def slot(self, name, policy):
        path = self.root / name
        path.write_bytes(policy)
        path.chmod(0o600)
        return path, hashlib.sha256(policy).hexdigest()

    def test_candidate_reads_paused_successor_without_unblocking_or_ack(self):
        raw = self.successor()
        self.reply.read.return_value = raw
        self.assertFalse(self.config.refresh())
        before = self.config.marker.read_bytes()
        self.config.persist = mock.Mock()
        self.connect.reset_mock()
        delivery = self.delivery(raw)
        self.reply.read.side_effect = [raw, delivery]
        self.assertEqual(self.config.candidate(), (raw, json.loads(delivery)["document"]))
        self.connect.assert_called_once_with("control", 9443, context=self.config.tls, timeout=3)
        path = f"/api/v1/tenants/{self.tenant}/nodes/{self.receiver}/domains/{'d' * 64}/source-schedule"
        headers = {"Accept": "application/json"}
        self.assertEqual(self.client.request.call_args_list, [
            mock.call("GET", "/v1/config/" + self.receiver, headers=headers),
            mock.call("GET", path + "/assignment", headers=headers)])
        self.assertEqual(self.reply.read.call_args_list, [mock.call(control.LIMIT + 1), mock.call((16 << 10) + 1)])
        self.client.close.assert_called_once()
        self.assertTrue(self.config.blocked)
        self.assertEqual((self.config.pin, self.config.revision), (self.raw, 42))
        self.assertEqual(self.config.marker.read_bytes(), before)
        self.config.persist.assert_not_called()
        for action in (self.config.assignment, lambda: self.config.acknowledge("e30=")):
            with self.assertRaises(ValueError):
                action()
        self.assertEqual(self.client.request.call_count, 2)

    def test_candidate_rejects_replaced_grant_wrong_scope_and_non_successor(self):
        grant = json.loads(self.config.authority)
        for change in (dict(revision=42), dict(revision=1), dict(revision=True), dict(revision=43.0),
                       dict(node="5" * 64), dict(format="other"), dict(signature=""),
                       dict(ingress=[grant, grant]), dict(ingress=[dict(grant, source="5" * 64)]),
                       dict(ingress=[dict(grant, trust=dict(grant["trust"], epoch=True))]),
                       dict(ingress=[dict(reversed(list(grant.items())))]),
                       dict(notBefore=grant["expiresUnix"] - 1), dict(expiresUnix=2),
                       dict(domains=[dict(trust=grant["trust"]), dict(trust={"domain": "1" * 64})]),
                       dict(domains=[dict(trust=grant["trust"], offlineUntilUnix=2)])):
            before = self.client.request.call_count
            self.reply.read.side_effect = [self.successor(**change)]
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                self.config.candidate()
            self.assertEqual(self.client.request.call_count, before + 1)
        raw = self.successor()
        for change in (dict(enabled=True), dict(enabled=0), dict(domain="1" * 64), dict(tenant="1" * 64),
                       dict(source="1" * 64), dict(node="1" * 64), dict(profile="1" * 64),
                       dict(configurationDigest="1" * 64), dict(expiresUnix=grant["expiresUnix"] + 1),
                       dict(issuedUnix=grant["expiresUnix"] - 1), dict(expiresUnix=int(time.time()) - 1),
                       dict(signature=""), dict(extra=1)):
            self.reply.read.side_effect = [raw, self.delivery(raw, **change)]
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                self.config.candidate()
        self.assertFalse(self.config.marker.exists())
        self.assertEqual(self.config.pin, self.raw)

    def test_candidate_transport_is_bounded_and_fails_closed(self):
        raw = self.successor()
        delivery = self.delivery(raw)
        for status in (301, 403, 404, 503):
            self.reply.status = status
            with self.assertRaises(ValueError):
                self.config.candidate()
        self.reply.status = 200
        for first, second in ((raw, TimeoutError), (raw, ssl.SSLError), (raw, b'{}'),
                              (raw, b'{"format":"outpost-source-assignment-delivery-1","document":""}'),
                              (raw, delivery.ljust((16 << 10) + 1)), (raw.ljust(control.LIMIT + 1), delivery)):
            self.reply.read.side_effect = [first, second]
            with self.assertRaises(ValueError):
                self.config.candidate()
        self.reply.length = control.LIMIT + 1
        self.reply.read.reset_mock()
        with self.assertRaises(ValueError):
            self.config.candidate()
        self.reply.read.assert_not_called()
        large = raw.ljust(control.LIMIT)
        envelope = self.delivery(large)
        self.reply.length = len(large)
        self.reply.getheader.side_effect = lambda name: {
            "Content-Type": "application/json", "Content-Length": str(self.reply.length)}.get(name)

        def body(size):
            if size == control.LIMIT + 1:
                self.reply.length = len(envelope)
                return large
            return envelope

        self.reply.read.side_effect = body
        self.assertEqual(self.config.candidate()[0], large)
        self.assertEqual(self.client.close.call_count, self.connect.call_count)

    def test_candidate_rechecks_local_files_and_expiry_during_download(self):
        raw = self.successor()
        for path in (self.policy, self.root / "authority.json"):
            saved = path.read_bytes()
            for during_policy in (True, False):
                def change(size):
                    if (size == control.LIMIT + 1) == during_policy:
                        path.write_bytes(saved + b"\n")
                    return raw if size == control.LIMIT + 1 else self.delivery(raw)

                self.reply.read.side_effect = change
                with self.assertRaises(ValueError):
                    self.config.candidate()
                path.write_bytes(saved)
        end = self.config.end
        self.reply.read.side_effect = [raw, self.delivery(raw)]
        with mock.patch.object(control.time, "time", side_effect=[end - 1, end - 1, end]), self.assertRaises(ValueError):
            self.config.candidate()
        before = self.connect.call_count
        with mock.patch.object(control.time, "time", return_value=end), self.assertRaises(ValueError):
            self.config.candidate()
        self.assertEqual(self.connect.call_count, before)

    def test_select_reviewed_requires_match_before_offline_restart(self):
        raw = self.successor()
        path, digest = self.slot("policy-0.json", raw)
        self.config.select_reviewed(path, digest)
        self.assertEqual((self.config.pin, self.config.revision, self.config.policy_path), (raw, 43, path))
        self.assertTrue(self.config.blocked)
        self.assertTrue(console.read(self.config.marker)["blocked"])
        self.assertEqual(self.policy.read_bytes(), self.raw)
        self.connect.assert_not_called()
        self.client.request.side_effect = TimeoutError
        self.assertFalse(self.config.refresh())
        for blocked in (True, False):
            restarted = self.open_control()
            self.assertEqual(restarted.pin, self.raw)
            restarted.persist = mock.Mock()
            restarted.select_reviewed(path, digest, restore=True)
            self.assertIs(restarted.blocked, blocked)
            self.assertIs(restarted.refresh(), not blocked)
            restarted.persist.assert_not_called()
            if blocked:
                self.client.request.side_effect = None
                self.reply.read.return_value = raw
                self.assertTrue(self.config.refresh())
                self.client.request.side_effect = TimeoutError
        next_raw = self.successor(revision=44)
        restarted.select_reviewed(*self.slot("policy-1.json", next_raw))
        restarted.persist.assert_called_once_with(restarted.marker, {"blocked": True})
        self.assertTrue(restarted.blocked)
        self.assertEqual(restarted.pin, next_raw)
        with self.assertRaises(ValueError):
            restarted.select_reviewed(path, digest)
        self.assertEqual(self.policy.read_bytes(), self.raw)

    def test_reviewed_policy_is_private_pinned_and_rechecked(self):
        raw = self.successor()
        path, digest = self.slot("policy-0.json", raw)
        other, _ = self.slot("policy-2.json", raw)
        alias = self.root / "policy-1.json"
        alias.symlink_to(path)
        for target, claimed in ((path, "0" * 64), (other, digest), (alias, digest), (path.name, digest)):
            with self.assertRaises(ValueError):
                self.config.select_reviewed(target, claimed)
        alias.unlink()
        alias.hardlink_to(path)
        with self.assertRaises(ValueError):
            self.config.select_reviewed(path, digest)
        alias.unlink()
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.config.select_reviewed(path, digest)
        path.chmod(0o600)
        for change in (dict(node="5" * 64), dict(ingress=[]), dict(revision=42)):
            args = self.slot("policy-1.json", self.successor(**change))
            with self.assertRaises(ValueError):
                self.config.select_reviewed(*args, restore=True)
        with mock.patch.object(self.config, "persist", side_effect=OSError), self.assertRaises(ValueError):
            self.config.select_reviewed(path, digest)
        self.assertTrue(self.config.blocked)
        self.assertEqual(self.config.pin, self.raw)
        self.assertFalse(self.config.marker.exists())
        self.config.select_reviewed(path, digest)
        self.reply.read.return_value = raw
        for drift in (path, self.policy, self.root / "authority.json"):
            self.assertTrue(self.config.refresh())
            saved = drift.read_bytes()
            drift.write_bytes(saved + b"\n")
            before = self.connect.call_count
            with self.assertRaises(ValueError):
                self.config.assignment()
            self.assertFalse(self.config.refresh())
            self.assertEqual(self.connect.call_count, before)
            drift.write_bytes(saved)

    def test_expired_reviewed_pin_can_only_be_restored_for_review(self):
        expired = self.successor(expiresUnix=2)
        args = self.slot("policy-0.json", expired)
        with self.assertRaises(ValueError):
            self.config.select_reviewed(*args)
        self.config.select_reviewed(*args, restore=True)
        self.assertFalse(self.config.marker.exists())
        self.assertFalse(self.config.refresh())
        self.connect.assert_not_called()
        raw = self.successor(revision=44)
        self.reply.read.side_effect = [raw, self.delivery(raw)]
        self.assertEqual(self.config.candidate()[0], raw)
        self.assertTrue(self.config.blocked)
        self.assertEqual(self.config.pin, expired)

    def renewal_pair(self):
        # The original grant has expired. The renewed receiver policy
        # ends sooner than the new grant.
        now = int(time.time())
        original = json.loads(self.config.authority)
        trust = dict(original["trust"], repository="c" * 64, writer=base64.b64encode(bytes(32)).decode(),
                     maintenance=base64.b64encode(bytes([1]) * 32).decode())
        anchor = dict(original, format="outpost-ingress-authority-1", revision=2, trust=trust,
                      maxBytes=1 << 20, maxObjects=10, expiresUnix=now - 100,
                      signature=base64.b64encode(bytes(64)).decode())
        self.anchor, anchor_digest = self.slot("authority.json", json.dumps(anchor).encode())
        self.raw = self.successor(ingress=[anchor], revision=42, domains=[dict(trust=trust)],
                                  expiresUnix=anchor["expiresUnix"])
        self.policy.write_bytes(self.raw)
        self.config = self.open_control()
        grant = dict(anchor, revision=3, notBefore=now - 10, expiresUnix=now + 3600,
                     signature=base64.b64encode(bytes([2]) * 64).decode())
        self.deadline = now + 600
        raw = self.successor(ingress=[grant], notBefore=grant["notBefore"], expiresUnix=self.deadline)
        authority, candidate_digest = self.slot("next-authority.json", json.dumps(grant).encode())
        policy, digest = self.slot("next-policy.json", raw)
        self.reply.read.return_value = raw
        review = dict(format="outpost-source-schedule-renewal-review-1", profile=grant["profile"],
                      anchorDigest=anchor_digest, candidateDigest=candidate_digest, candidateRevision=3,
                      candidateNotBefore=grant["notBefore"], candidateExpiresUnix=grant["expiresUnix"],
                      policy=digest, policyRevision=43, policyExpiresUnix=self.deadline, applied=False)
        return authority, policy, review

    def test_check_renewal_is_exact_online_and_read_only(self):
        authority, policy, review = self.renewal_pair()
        self.config.interlock()
        self.config.persist = mock.Mock()
        self.config.check_renewal(authority, policy, review)
        self.connect.assert_called_once_with("control", 9443, context=self.config.tls, timeout=3)
        self.client.request.assert_called_once_with("GET", "/v1/config/" + self.receiver,
                                                    headers={"Accept": "application/json"})
        self.reply.read.assert_called_once_with(control.LIMIT + 1)
        for response in (self.raw, policy.read_bytes() + b"\n", TimeoutError(), ssl.SSLError()):
            self.reply.read.side_effect = [response]
            with self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, review)
        self.reply.status = 503
        with self.assertRaises(ValueError):
            self.config.check_renewal(authority, policy, review)
        self.assertEqual(self.connect.call_count, self.client.close.call_count)
        self.config.persist.assert_not_called()
        self.assertTrue(self.config.blocked)
        self.assertEqual((self.config.pin, self.config.authority), (self.raw, self.anchor.read_bytes()))

    def test_renewal_binds_review_fields_and_private_paths_before_io(self):
        authority, policy, review = self.renewal_pair()
        applied = dict(review, applied=True)
        for field in review:
            wrong = "0" * 64 if type(review[field]) is str else 0
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, {**review, field: wrong})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.config.select_renewal(authority, policy, {**applied, field: wrong})
        with self.assertRaises(ValueError):
            self.config.select_renewal(authority, policy, review)
        with self.assertRaises(ValueError):
            self.config.check_renewal(authority, policy, applied)
        alias = self.root / "alias"
        alias.symlink_to(policy)
        slot, _ = self.slot("policy-0.json", policy.read_bytes())
        for grant, config in ((authority.name, policy), (authority, alias), (authority, slot)):
            with self.assertRaises(ValueError):
                self.config.check_renewal(grant, config, review)
        authority.chmod(0o644)
        with self.assertRaises(ValueError):
            self.config.select_renewal(authority, policy, applied, restore=True)
        self.connect.assert_not_called()
        self.assertFalse(self.config.marker.exists())

    def test_renewal_rejects_wider_scope_or_different_embedded_grant(self):
        authority, policy, review = self.renewal_pair()
        grant = json.loads(authority.read_bytes())
        config = json.loads(policy.read_bytes())
        for change in (dict(maxBytes=grant["maxBytes"] + 1), dict(maxObjects=11), dict(tenant="0" * 64),
                       dict(ingress="9" * 64), dict(source="7" * 64), dict(trust=dict(grant["trust"], epoch=True)),
                       dict(extra=True), None):
            candidate = dict(grant, **(change or {}))
            embedded = candidate if change else dict(reversed(list(candidate.items())))
            new = dict(config, ingress=[embedded], domains=[dict(trust=embedded["trust"])])
            _, digest = self.slot(authority.name, json.dumps(candidate).encode())
            _, pin = self.slot(policy.name, json.dumps(new).encode())
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, dict(review, candidateDigest=digest, policy=pin))
        for patch in (dict(revision=42), dict(node="5" * 64), dict(ingress=[grant, grant]),
                      dict(domains=config["domains"] * 2), dict(notBefore=self.deadline + 1)):
            _, pin = self.slot(policy.name, json.dumps(dict(config, **patch)).encode())
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, dict(review, policy=pin,
                                                                 policyRevision=patch.get("revision", 43)))
        self.connect.assert_not_called()
        self.assertFalse(self.config.marker.exists())

    def test_renewal_rechecks_all_files_and_deadline_after_get(self):
        authority, policy, review = self.renewal_pair()
        raw = policy.read_bytes()
        for path in (self.policy, self.anchor, authority, policy):
            saved = path.read_bytes()

            def change(_):
                path.write_bytes(saved + b"\n")
                return raw

            self.reply.read.side_effect = change
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, review)
            path.write_bytes(saved)
        with mock.patch.object(control.time, "time", return_value=self.deadline - 1) as clock:
            def expire(_):
                clock.return_value = self.deadline
                return raw

            self.reply.read.side_effect = expire
            with self.assertRaises(ValueError):
                self.config.check_renewal(authority, policy, review)
            with self.assertRaises(ValueError):
                self.config.select_renewal(authority, policy, dict(review, applied=True), restore=True)
        self.assertEqual(self.client.request.call_count, 5)
        self.assertFalse(self.config.marker.exists())
        self.assertEqual(self.config.pin, self.raw)

    def test_renewal_restore_preserves_interlock_and_offline_deadline(self):
        authority, policy, review = self.renewal_pair()
        applied = dict(review, applied=True)
        self.config.select_renewal(authority, policy, applied)
        self.assertEqual((self.config.pin, self.config.policy_path, self.config.authority),
                         (policy.read_bytes(), policy, authority.read_bytes()))
        self.assertEqual((self.config.revision, self.config.start, self.config.end),
                         (43, review["candidateNotBefore"], self.deadline))
        self.assertTrue(self.config.blocked)
        self.assertTrue(console.read(self.config.marker)["blocked"])
        self.connect.assert_not_called()
        for blocked in (True, False):
            fresh = self.open_control()
            with mock.patch.object(fresh, "persist") as persist:
                fresh.select_renewal(authority, policy, applied, restore=True)
                self.assertIs(fresh.blocked, blocked)
                with mock.patch.object(self.client, "request", side_effect=TimeoutError):
                    self.assertIs(fresh.refresh(), not blocked)
                persist.assert_not_called()
            if blocked:
                self.assertTrue(fresh.refresh())
                self.assertFalse(console.read(fresh.marker)["blocked"])
        with mock.patch.object(control.time, "time", return_value=self.deadline):
            before = self.connect.call_count
            self.assertFalse(fresh.refresh())
            self.assertEqual(self.connect.call_count, before)
        self.assertEqual(self.policy.read_bytes(), self.raw)
        self.assertEqual(hashlib.sha256(self.anchor.read_bytes()).hexdigest(), review["anchorDigest"])

    def test_renewal_active_pair_detects_drift_and_forbids_delegation(self):
        authority, policy, review = self.renewal_pair()
        applied = dict(review, applied=True)
        self.config.select_renewal(authority, policy, applied)
        self.assertTrue(self.config.refresh())
        before = self.connect.call_count
        other = dict(json.loads(policy.read_bytes()), revision=44)
        slot = self.slot("policy-0.json", json.dumps(other).encode())
        for action in (self.config.candidate, self.config.assignment, lambda: self.config.acknowledge("e30="),
                       lambda: self.config.select_reviewed(*slot),
                       lambda: self.config.select_renewal(authority, policy, applied, restore=True)):
            with self.assertRaises(ValueError):
                action()
        self.assertEqual(self.connect.call_count, before)
        for path in (self.policy, self.anchor, authority, policy):
            fresh = self.open_control()
            saved = path.read_bytes()
            path.write_bytes(saved + b"\n")
            before = self.connect.call_count
            self.assertFalse(self.config.refresh())
            self.assertEqual(self.connect.call_count, before)
            with self.assertRaises(ValueError):
                fresh.select_renewal(authority, policy, applied, restore=True)
            path.write_bytes(saved)
            self.assertTrue(self.config.refresh())

    def test_renewal_failed_interlock_does_not_replace_pin(self):
        authority, policy, review = self.renewal_pair()
        with mock.patch.object(self.config, "persist", side_effect=OSError), self.assertRaises(ValueError):
            self.config.select_renewal(authority, policy, dict(review, applied=True))
        self.assertEqual((self.config.pin, self.config.authority), (self.raw, self.anchor.read_bytes()))
        self.assertTrue(self.config.blocked)
        self.connect.assert_not_called()

    def test_endpoint_is_https_origin_only(self):
        for value in ("http://control", "https://user@control", "https://control/other",
                      "https://control:0", "https://control?", "https://control#frag", "https://control\\host"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                control.origin(value)


if __name__ == "__main__":
    unittest.main()
