#!/usr/bin/env python3
"""Exercise the local HTTP boundary without a network or client identity."""
from email.message import Message
from http.client import HTTPResponse
import json
from pathlib import Path
import socket
import ssl
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import management_socket as adapter


HOST = "127.0.0.1:38766"
ORIGIN = "http://" + HOST
CHANGE = ["Origin: " + ORIGIN, "Sec-Fetch-Site: same-origin", "X-Outpost-Request: 1",
          "Content-Type: application/json", "Content-Length: 2"]
API = "/api/v1/tenants/abc/nodes/xyz/configuration/preview?include=declared-peer-volume"
OPERATIONS = f"/api/v1/tenants/{'a' * 64}/operations/"
OPERATION = OPERATIONS + "b" * 64
COMMAND_STAGE = "Outpost-Command-Stage"
RECEIPT = json.dumps(dict(format="outpost-management-receipt-1", operationId="b" * 64,
                          requestDigest="c" * 64, state="COMPLETE", observedUnix=1)).encode()


class Requests(unittest.TestCase):
    def setUp(self):
        self.forward = mock.Mock(return_value=(200, b"{}"))
        self.app = SimpleNamespace(host=HOST, management=SimpleNamespace(request=self.forward), inbox=None)

    def send(self, path, method="GET", headers=(), data=b"", host=HOST):
        client, server = socket.socketpair(socket.AF_UNIX)
        with client, server:
            client.settimeout(3)
            lines = [f"{method} {path} HTTP/1.1", "Host: " + host, *headers, "", ""]
            client.sendall("\r\n".join(lines).encode("ascii") + data)
            client.shutdown(socket.SHUT_WR)
            adapter.Request(server, "", self.app)
            with HTTPResponse(client) as response:
                response.begin()
                return response.status, response.headers, response.read()

    def command_upstream(self):
        with mock.patch.object(adapter, "tls_context"):
            self.app.management = adapter.Management("https://control:9443", Path("/unused"))
        patch = mock.patch.object(adapter, "HTTPSConnection")
        connector = patch.start()
        self.addCleanup(patch.stop)
        conn = connector.return_value
        return conn, conn.getresponse.return_value.__enter__.return_value

    def test_command_stage_forwards_only_exact_operation_receipt(self):
        conn, reply = self.command_upstream()
        for stage in ("UNPUBLISHED", "PUBLISHED", "ACKNOWLEDGED", "ABANDONED"):
            with self.subTest(stage=stage):
                reply.status, reply.headers = 200, Message()
                reply.headers["Content-Type"] = "application/json"
                reply.headers[COMMAND_STAGE] = stage
                reply.headers["Set-Cookie"] = "private=upstream"
                reply.headers["X-Unrelated"] = "upstream only"
                reply.read.return_value = RECEIPT
                status, headers, body = self.send(OPERATION, headers=[f"{COMMAND_STAGE}: browser supplied"])
                self.assertEqual((status, body), (200, RECEIPT))
                self.assertEqual(headers.get_all(COMMAND_STAGE), [stage])
                self.assertNotIn("Set-Cookie", headers)
                self.assertNotIn("X-Unrelated", headers)
                conn.request.assert_called_with("GET", OPERATION, None, {
                    "Host": "control:9443", "Origin": "https://control:9443", "Connection": "close"})
                self.assertEqual(self.app.management.request("GET", OPERATION), (200, RECEIPT))

    def test_command_stage_drops_invalid_and_unrelated_metadata(self):
        _, reply = self.command_upstream()
        cases = [
            ("valid", "GET", OPERATION, 200, ["PUBLISHED"], RECEIPT, "PUBLISHED"),
            ("absent", "GET", OPERATION, 200, [], RECEIPT, None),
            ("duplicate", "GET", OPERATION, 200, ["PUBLISHED", "PUBLISHED"], RECEIPT, None),
            ("comma list", "GET", OPERATION, 200, ["PUBLISHED, ACKNOWLEDGED"], RECEIPT, None),
            ("unknown", "GET", OPERATION, 200, ["published"], RECEIPT, None),
            ("injection", "GET", OPERATION, 200, ["PUBLISHED\r\nSet-Cookie: injected"], RECEIPT, None),
            ("different ID", "GET", OPERATIONS + "d" * 64, 200, ["PUBLISHED"], RECEIPT, None),
            ("short ID", "GET", OPERATIONS + "b", 200, ["PUBLISHED"], RECEIPT, None),
            ("query", "GET", OPERATION + "?limit=1", 200, ["PUBLISHED"], RECEIPT, None),
            ("suffix", "GET", OPERATION + "/resolution", 200, ["PUBLISHED"], RECEIPT, None),
            ("post", "POST", OPERATION, 200, ["PUBLISHED"], RECEIPT, None),
            ("other success", "GET", OPERATION, 201, ["PUBLISHED"], RECEIPT, None),
            ("denied", "GET", OPERATION, 403, ["PUBLISHED"], b'{"code":"DENIED"}', None),
            ("truncated", "GET", OPERATION, 200, ["PUBLISHED"], RECEIPT[:-1], None),
            ("non-object", "GET", OPERATION, 200, ["PUBLISHED"], b"[]", None),
            ("non-receipt", "GET", OPERATION, 200, ["PUBLISHED"], b"{}", None),
            ("ambiguous ID", "GET", OPERATION, 200, ["PUBLISHED"],
             RECEIPT[:-1] + f', "operationId":"{"b" * 64}"}}'.encode(), None),
            ("non-JSON constant", "GET", OPERATION, 200, ["PUBLISHED"],
             RECEIPT[:-1] + b', "extra":NaN}', None),
        ]
        for name, method, path, expected_status, stages, data, expected_stage in cases:
            with self.subTest(name=name):
                reply.status, reply.headers = expected_status, Message()
                reply.headers["Content-Type"] = "application/json"
                for index, value in enumerate(stages):
                    reply.headers[COMMAND_STAGE if index == 0 else COMMAND_STAGE.lower()] = value
                reply.read.return_value = data
                inbound = [f"{COMMAND_STAGE}: ACKNOWLEDGED"]
                status, headers, body = self.send(path, method, CHANGE + inbound if method == "POST" else inbound,
                                                  b"{}" if method == "POST" else b"")
                self.assertEqual(status, expected_status)
                self.assertEqual(headers.get_all(COMMAND_STAGE), [expected_stage] if expected_stage else None)
                self.assertNotIn("Set-Cookie", headers)
                if status < 300:
                    self.assertEqual(body, data)

    def test_external_navigation_only_gets_a_static_link(self):
        self.app.inbox = Path("/inbox")
        for site in ("same-site", "cross-site"):
            headers = ["Sec-Fetch-Site: " + site, "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"]
            for path in ("/", "/setup?lang=ru"):
                status, response, data = self.send(path, headers=headers)
                self.assertEqual(status, 200)
                self.assertIn(('href="' + path + '"').encode(), data)
                self.assertNotIn(b"token", data)
                self.assertIn("form-action 'none'", response["Content-Security-Policy"])
            for path in ("/api/v1/session", "/ui/app.js", "/ui/recovery-list.js", "/ui/retention.js",
                         "/ui/locales.js", "/ui/retention-panel.js"):
                self.assertEqual(self.send(path, headers=headers)[0], 403)
            self.assertEqual(self.send("/", headers=headers + ["Origin: null"])[0], 403)
            self.assertEqual(self.send("/", headers=headers, host="example.org")[0], 403)
        self.forward.assert_not_called()

    def test_report_setup_listener_rejects_all_unrelated_routes(self):
        self.app.inbox = Path("/inbox")
        self.app.setup_only = mock.Mock(return_value=(200, b"review"))
        for path in ("/", "/ui/app.js", "/ui/recovery-list.js", API, "/api/v1/session",
                     "/ui/retention.js", "/ui/locales.js", "/ui/retention-panel.js", "/setup?lang=fr"):
            self.assertEqual(self.send(path)[0], 404)
        self.assertEqual(self.send("/setup", "PUT", CHANGE, b"{}")[0], 404)
        self.assertEqual(self.send("/setup", "POST", CHANGE, b"{}")[0], 403)
        self.app.setup_only.assert_not_called()
        status, headers, body = self.send("/setup?lang=ru")
        self.assertEqual((status, body), (200, b"review"))
        self.assertEqual(headers["Content-Security-Policy"], adapter.SETUP_CSP)
        self.app.setup_only.assert_called_once_with("GET", b"", "ru")
        headers = ["Origin: " + ORIGIN, "Sec-Fetch-Site: same-origin",
                   "Content-Type: application/x-www-form-urlencoded", "Content-Length: 3"]
        self.assertEqual(self.send("/setup?lang=en", "POST", headers, b"a=b")[0], 200)
        self.app.setup_only.assert_called_with("POST", b"a=b", "en")
        self.forward.assert_not_called()

    def test_native_routes_and_safe_headers(self):
        self.assertEqual(set(adapter.ASSETS), {"/", "/ui/app.js", "/ui/app.css", "/ui/journal.js",
                                               "/ui/recovery-list.js", "/ui/retention.js", "/ui/locales.js", "/ui/retention-panel.js"})
        for script in ("/ui/recovery-list.js", "/ui/retention.js", "/ui/locales.js", "/ui/retention-panel.js"):
            self.assertEqual(adapter.ASSETS[script], "text/javascript; charset=utf-8")
        for path, media in adapter.ASSETS.items():
            status, headers, _ = self.send(path)
            self.forward.assert_called_with("GET", path, b"")
            self.assertEqual((status, headers["Content-Type"]), (200, media))
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["Content-Security-Policy"], adapter.UI_CSP)
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        path = "/api/v1/tenants/abc/nodes?limit=32&cursor=Abc-_123"
        self.assertEqual(self.send(path)[0], 200)
        self.forward.assert_called_with("GET", path, b"")
        for method in ("POST", "PUT"):
            self.assertEqual(self.send(API, method, CHANGE + ["Cookie: ignored"], b"{}")[0], 200)
            self.forward.assert_called_with(method, API, b"{}")

    def test_invalid_paths_origins_and_methods_never_forward(self):
        for path in ("/setup", "/ui/unknown", "/v1/config/abc", "//api/v1/session", "/api/v1/../ui",
                     "/ui/locales.js?", "/ui/locales.js.map", "/ui/retention-panel.js?x=1", "/ui/retention.js?", "/ui/retention.js.map",
                     "/ui/recovery-list.js?", "/ui/recovery-list.js?cache=1", "/ui/recovery-list.js.map",
                     "/ui/recovery%2Dlist.js",
                     "/api/v1/%2e%2e/session", "/api/v1/session#fragment", "https://example.org/api/v1/session"):
            with self.subTest(path=path):
                self.assertGreaterEqual(self.send(path)[0], 400)
        for header in ("Host: " + HOST, "Sec-Fetch-Site: cross-site", "Origin: null", "Content-Length: 5"):
            self.assertGreaterEqual(self.send("/", headers=[header])[0], 400)
        self.assertGreaterEqual(self.send("/", host="localhost:38766")[0], 400)
        self.assertGreaterEqual(self.send("/", "POST", CHANGE, b"{}")[0], 400)
        for method in ("POST", "PUT"):
            for script in ("/ui/recovery-list.js", "/ui/retention.js", "/ui/locales.js", "/ui/retention-panel.js"):
                self.assertEqual(self.send(script, method, CHANGE, b"{}")[0], 404)
        self.assertGreaterEqual(self.send(API, "DELETE", CHANGE, b"{}")[0], 400)
        self.forward.assert_not_called()

    def test_mutations_require_exact_single_headers_and_bounded_body(self):
        invalid = [CHANGE[:i] + CHANGE[i + 1:] for i in range(len(CHANGE))]
        invalid += [CHANGE + [field] for field in CHANGE + ["Transfer-Encoding: chunked", "Content-Encoding: gzip"]]
        for i, bad in enumerate(("Origin: null", "Sec-Fetch-Site: same-site", "X-Outpost-Request: 0",
                                 "Content-Type: text/plain", "Content-Length: 99999999")):
            invalid.append(CHANGE[:i] + [bad] + CHANGE[i + 1:])
        for headers in invalid:
            with self.subTest(headers=headers):
                self.assertGreaterEqual(self.send(API, "POST", headers, b"{}")[0], 400)
        self.assertGreaterEqual(self.send(API, "POST", CHANGE, b"{")[0], 400)
        self.forward.assert_not_called()

    def test_setup_stays_local_with_form_and_origin(self):
        self.app.inbox = Path("/inbox")
        handle = mock.Mock(return_value=(200, "готово"))
        fields = ["Content-Type: application/x-www-form-urlencoded", "Content-Length: 3"]
        with mock.patch.dict(sys.modules, management_setup=SimpleNamespace(handle=handle)):
            self.assertEqual(self.send("/setup")[0], 200)
            handle.assert_called_once_with("GET", b"", "ru", self.app.inbox, self.forward)
            for headers in (fields, fields + ["Origin: null"], CHANGE,
                            fields + ["Origin: " + ORIGIN, "Sec-Fetch-Site: cross-site"]):
                self.assertGreaterEqual(self.send("/setup", "POST", headers, b"x=y")[0], 400)
            self.assertEqual(self.send("/setup?lang=de")[0], 404)
            self.assertEqual(handle.call_count, 1)
            status, headers, body = self.send("/setup?lang=en", "POST", fields + ["Origin: " + ORIGIN], b"x=y")
            handle.assert_called_with("POST", b"x=y", "en", self.app.inbox, self.forward)
            self.assertEqual((status, body.decode()), (200, "готово"))
            self.assertIn("style-src 'unsafe-inline'", headers["Content-Security-Policy"])
            self.assertNotIn("script-src", headers["Content-Security-Policy"])
        self.forward.assert_not_called()

    def test_no_exception_details(self):
        self.forward.side_effect = RuntimeError("internal detail")
        status, _, body = self.send("/")
        self.assertEqual((status, body), (502, b""))


class PrivateService(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.origin = "https://control:9443"

    def test_singleton_only_replaces_refused_owner_socket(self):
        path = self.root / "management.sock"
        path.write_bytes(b"keep")
        with self.assertRaises(ValueError), adapter.listener(self.root):
            self.fail()
        self.assertEqual(path.read_bytes(), b"keep")
        path.unlink()
        with socket.socket(socket.AF_UNIX) as active:
            active.bind(str(path))
            active.listen(1)
            path.chmod(0o600)
            with self.assertRaises(ValueError), adapter.listener(self.root):
                self.fail()
        with adapter.listener(self.root):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(BlockingIOError), adapter.listener(self.root):
                self.fail()
        self.assertFalse(path.exists())
        self.root.chmod(0o750)
        with self.assertRaises(ValueError), adapter.listener(self.root):
            self.fail()

    def test_tls_uses_only_private_ca_and_client_identity(self):
        for name in ("ca.crt", "client.crt", "client.key"):
            path = self.root / name
            path.write_bytes(b"fixture")
            path.chmod(0o600)
        with mock.patch.object(ssl.SSLContext, "load_verify_locations") as ca, \
                mock.patch.object(ssl.SSLContext, "load_cert_chain") as client:
            ctx = adapter.tls_context(self.root)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.get_ca_certs(), [])
            ca.assert_called_once_with(cafile=str(self.root / "ca.crt"))
            client.assert_called_once_with(self.root / "client.crt", self.root / "client.key", password=b"")
            (self.root / "client.key").chmod(0o644)
            with self.assertRaises(ValueError):
                adapter.tls_context(self.root)

    def test_upstream_is_pinned_and_does_not_redirect_or_echo_errors(self):
        with mock.patch.object(adapter, "tls_context") as context:
            for origin in ("http://control:9443", self.origin + "/", "https://name@control:9443", self.origin + "?x"):
                with self.assertRaises(ValueError):
                    adapter.Management(origin, self.root)
            service = adapter.Management(self.origin, self.root)
        with mock.patch.object(adapter, "HTTPSConnection") as connector:
            conn = connector.return_value
            reply = conn.getresponse.return_value.__enter__.return_value
            reply.status, reply.headers = 200, Message()
            reply.headers["Content-Type"] = "application/json"
            reply.read.return_value = b"{}"
            self.assertEqual(service.request("PUT", API, b"{}"), (200, b"{}"))
            connector.assert_called_once_with("control", 9443, context=context.return_value, timeout=11)
            conn.request.assert_called_once_with("PUT", API, b"{}", {
                "Origin": self.origin, "Host": "control:9443", "Content-Type": "application/json",
                "Connection": "close", "Sec-Fetch-Site": "same-origin", "X-Outpost-Request": "1"})
            reply.read.assert_called_once_with(adapter.MAX_REPLY + 1)
            reply.status = 302
            with self.assertRaises(ValueError):
                service.request("GET", API)
            self.assertEqual(conn.request.call_count, 2)
            reply.status = 403
            reply.read.return_value = b'{"code":"DENIED","detail":"private"}'
            status, error = service.request("GET", API)
            self.assertEqual((status, json.loads(error)["code"]), (403, "DENIED"))
            self.assertNotIn(b"private", error)
            reply.headers["Content-Length"] = str(adapter.MAX_REPLY + 1)
            with self.assertRaises(ValueError):
                service.request("GET", API)
            self.assertEqual(conn.close.call_count, 4)


if __name__ == "__main__":
    unittest.main()
