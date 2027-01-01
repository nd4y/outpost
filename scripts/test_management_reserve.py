#!/usr/bin/env python3
"""Exercise management admission over the real private Linux listener."""
from contextlib import ExitStack
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import management_socket as adapter


HOST = "127.0.0.1:38766"
SESSION = "/api/v1/session"
NODE = "/api/v1/tenants/" + "a" * 64 + "/nodes/" + "b" * 64
COMMAND = NODE + "/commands"
CONFIG = NODE + "/configuration"
PREVIEW = CONFIG + "/preview"
MIB = 1 << 20
CHANGE = ("Origin: http://" + HOST, "Sec-Fetch-Site: same-origin",
          "X-Outpost-Request: 1", "Content-Type: application/json")


def document(size):
    return b"{" + b" " * (size - 2) + b"}"


@unittest.skipUnless(sys.platform == "linux", "Linux Unix socket admission")
class ManagementReserveTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        relative = len(os.fsencode(root / "management.sock")) >= 108
        if relative:
            stack.callback(os.chdir, Path.cwd())
            os.chdir(root)
        server = stack.enter_context(adapter.listener(root, concurrent=True, relative=relative))
        self.path = server.server_address
        self.forward = Mock(return_value=(200, b"{}"))
        server.host, server.inbox = HOST, None
        server.management = SimpleNamespace(request=self.forward)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)

    def connect(self):
        client = socket.socket(socket.AF_UNIX)
        self.addCleanup(client.close)
        client.settimeout(3)
        client.connect(self.path)
        return client

    def send(self, method, path, body=b"", *, length=None, headers=CHANGE):
        client = self.connect()
        lines = [f"{method} {path} HTTP/1.1", "Host: " + HOST]
        if method != "GET":
            lines.extend(headers)
            lines.append(f"Content-Length: {len(body) if length is None else length}")
        client.sendall("\r\n".join([*lines, "", ""]).encode("ascii") + body)
        return client

    def reply(self, client, status=200):
        with client, HTTPResponse(client) as response:
            response.begin()
            data = response.read()
            self.assertEqual(response.status, status)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            if status == 429:
                self.assertEqual(response.headers["Content-Type"], "application/json")
                self.assertEqual(json.loads(data), {"format": "outpost-management-error-1", "code": "BUSY"})
            if status == 200:
                self.assertEqual(data, b"{}")
            self.assertEqual(client.recv(1), b"")

    def hold(self, method, path, body=b""):
        entered, release = threading.Event(), threading.Event()

        def wait(*args):
            entered.set()
            if not release.wait(20):
                raise TimeoutError("test request was not released")
            return 200, b"{}"

        self.forward.side_effect = wait
        try:
            client = self.send(method, path, body)
            self.addCleanup(release.set)
            self.assertTrue(entered.wait(3), "request never reached management")
            self.forward.assert_called_with(method, path, body)
        finally:
            self.forward.side_effect = None

        def finish():
            release.set()
            self.reply(client)

        return finish

    def busy(self, method, path, size=2):
        # Keep the write side open. Admission cannot wait for the omitted body.
        before = self.forward.call_count
        self.reply(self.send(method, path, length=size), 429)
        self.assertEqual(self.forward.call_count, before)

    def test_only_exact_command_and_session_bypass_three_busy_reads(self):
        self.assertEqual(adapter.REGULAR_SLOTS, 3)
        reads = [self.hold("GET", CONFIG) for _ in range(3)]
        for method, path in (("GET", CONFIG), ("GET", COMMAND), ("PUT", COMMAND),
                             ("POST", COMMAND + "?page=1"),
                             ("POST", COMMAND.replace("a" * 64, "a" * 63)),
                             ("POST", COMMAND.replace("b" * 64, "g" * 64)),
                             ("POST", COMMAND + "/extra"), ("GET", SESSION + "?page=1"),
                             ("POST", SESSION)):
            with self.subTest(method=method, path=path):
                self.busy(method, path)
        self.reply(self.send("POST", PREVIEW, length=2, headers=CHANGE[1:]), 403)
        self.reply(self.send("GET", SESSION))
        body = document(2 * MIB)
        self.reply(self.send("POST", COMMAND, body))
        self.assertEqual(self.forward.call_args_list, [call("GET", CONFIG, b"")] * 3 +
                         [call("GET", SESSION, b""), call("POST", COMMAND, body)])
        self.busy("GET", CONFIG)
        for finish in reads:
            finish()

    def test_command_reserve_is_single_and_independent(self):
        session = self.hold("GET", SESSION)
        self.busy("GET", SESSION)
        command = self.hold("POST", COMMAND, b"{}")
        self.busy("POST", COMMAND)
        reads = [self.hold("GET", CONFIG) for _ in range(3)]
        self.busy("GET", CONFIG)
        finish_read = reads.pop()
        finish_read()
        self.busy("GET", SESSION)
        self.busy("POST", COMMAND)
        self.reply(self.send("GET", CONFIG))
        command()
        self.busy("GET", SESSION)
        self.reply(self.send("POST", COMMAND, b"{}"))
        session()
        self.reply(self.send("GET", SESSION))
        for finish in reads:
            finish()

    def test_large_regular_body_does_not_consume_command_reserve(self):
        finish = self.hold("POST", PREVIEW, document(2 * MIB + 1))
        self.busy("POST", PREVIEW, MIB + 1)
        read = self.hold("GET", CONFIG)
        self.reply(self.send("POST", PREVIEW, document(MIB)))
        self.reply(self.send("POST", COMMAND, document(2 * MIB)))
        finish()
        self.reply(self.send("POST", PREVIEW, document(MIB + 1)))
        read()

    def test_rejects_bad_headers_and_oversize_command_before_body(self):
        for path in (COMMAND, PREVIEW):
            for bad in (CHANGE[1:], CHANGE[:1] + CHANGE[2:], CHANGE[:2] + CHANGE[3:],
                        CHANGE[:-1], CHANGE + ("Origin: null",), CHANGE + ("Content-Length: 2",),
                        CHANGE + ("Transfer-Encoding: chunked",), CHANGE + ("Host: " + HOST,)):
                with self.subTest(path=path, headers=bad):
                    self.reply(self.send("POST", path, length=2, headers=bad), 403)
        self.reply(self.send("POST", COMMAND, length=2 * MIB + 1), 403)
        self.forward.assert_not_called()
        self.reply(self.send("POST", COMMAND, b"{}"))

    def test_short_body_and_upstream_exception_return_permits(self):
        for path in (COMMAND, PREVIEW):
            with self.subTest(path=path):
                before = self.forward.call_count
                client = self.send("POST", path, b"{", length=MIB + 1)
                client.shutdown(socket.SHUT_WR)
                self.reply(client, 403)
                self.assertEqual(self.forward.call_count, before)
                self.forward.side_effect = OSError("synthetic upstream failure")
                self.reply(self.send("POST", path, document(MIB + 1)), 502)
                self.forward.side_effect = None
                self.reply(self.send("POST", path, document(MIB + 1)))
                self.assertEqual(self.forward.call_count, before + 2)
        reads = [self.hold("GET", CONFIG) for _ in range(3)]
        for finish in reads:
            finish()

    def test_client_limit_closes_excess_connection_before_http(self):
        self.assertEqual(adapter.CLIENT_SLOTS, 10)
        clients = []
        for _ in range(10):
            client = self.connect()
            # More than the Linux send buffer. Completion requires an active
            # handler to consume bytes. Leave the final header unfinished.
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            client.sendall(b"GET /api/v1/session HTTP/1.1\r\nX-Hold: " + b"a" * 32768)
            clients.append(client)
        with self.connect() as excess:
            self.assertEqual(excess.recv(1), b"")
        self.forward.assert_not_called()
        for client in clients:
            client.sendall(("\r\nHost: " + HOST + "\r\n\r\n").encode("ascii"))
            self.reply(client)
        self.assertEqual(self.forward.call_count, 10)
        self.reply(self.send("GET", SESSION))


if __name__ == "__main__":
    unittest.main()
