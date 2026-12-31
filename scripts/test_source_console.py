#!/usr/bin/env python3
"""Exercise source console forms and durable state without starting the backup CLI."""
from html import escape
from http.client import HTTPResponse
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console


class FakeAgent:
    def __init__(self):
        self.revision = None
        self.calls = []
        self.interrupt = False
        self.report = dict(phase="IDLE", sequence=0, generation="", resumable=False)

    def validate(self):
        return 16777216

    def initialize(self):
        self.calls.append("initialize")

    def status(self):
        return self.report.copy()

    def capture(self, previous, resume):
        self.calls.append((previous, resume))
        if self.interrupt:
            self.interrupt = False
            self.report.update(phase="ACTIVE", resumable=True)
            raise InterruptedError
        self.report.update(phase="COMPLETE", sequence=previous + 1,
                           generation=f"{previous + 1:064x}", resumable=False)
        return self.status()


class SourceConsoleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        state = root / "state"
        state.mkdir(mode=0o700)
        # Use an existing executable for the path check even on a noexec test disk.
        op = Path(sys.executable).resolve()
        profiles, agents = [], {}
        for name in ("other", "documents"):
            path = root / (name + ".json")
            path.write_text(json.dumps({"id": name}), encoding="utf-8")
            path.chmod(0o600)
            agents[path] = FakeAgent()
            profiles.append(dict(id=name, label=name + ' <A & B>', target='Shelf "B"', bootstrap=str(path)))
        self.agent, self.other = agents[root / "documents.json"], agents[root / "other.json"]
        self.config = root / "console.json"
        self.config.write_text(json.dumps(dict(format="outpost-source-console-1", op=str(op),
                                              directory=str(state), port=18765, revision="a" * 40,
                                              profiles=profiles)), encoding="utf-8")
        self.config.chmod(0o600)

        def bind(binary, profile, checkpoints):
            self.assertEqual((binary, checkpoints), (op, state / profile.stem))
            return agents[profile]

        patch = mock.patch.object(console, "Agent", side_effect=bind)
        patch.start()
        self.addCleanup(patch.stop)
        self.open_console()

    def open_console(self):
        if hasattr(self, "app"):
            self.app.lock.close()
        self.app = console.Console(self.config)
        self.addCleanup(self.app.lock.close)

    def form(self, action, **fields):
        return dict(action=action, token=self.app.token(), confirm="yes", lang="en", **fields)

    def test_only_selected_profile_runs_and_each_capture_needs_fresh_confirmation(self):
        setup = self.form("configure", profile="documents")
        for invalid in (dict(setup, profile="unknown"), dict(setup, confirm="no"), self.form("capture")):
            with self.assertRaises(ValueError):
                self.app.act(invalid)
        self.app.act(setup)
        self.assertEqual(self.app.view()["phase"], "READY")
        self.assertEqual(self.agent.revision, "a" * 40)
        self.assertEqual(self.agent.calls, ["initialize"])
        first = self.form("capture")
        for invalid in (setup, dict(first, profile="other"), dict(first, confirm="")):
            with self.assertRaises(ValueError):
                self.app.act(invalid)
        self.app.act(first)
        with self.assertRaises(ValueError):
            self.app.act(first)
        stale = self.form("capture")
        self.open_console()
        with self.assertRaises(ValueError):
            self.app.act(stale)
        self.app.act(self.form("capture"))
        self.assertEqual(self.other.calls, [])
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])
        self.assertEqual([r["generation"] for r in self.app.view()["history"]], [f"{i:064x}" for i in (1, 2)])

    def test_changed_bootstrap_cannot_reuse_a_reviewed_profile(self):
        self.app.act(self.form("configure", profile="documents"))
        confirmed = self.form("capture")
        path = self.config.parent / "documents.json"
        path.write_bytes((path.parent / "other.json").read_bytes())
        with self.assertRaises(ValueError):
            self.app.act(confirmed)
        self.assertEqual(self.agent.calls, ["initialize"])
        self.assertEqual(self.other.calls, [])

    def interrupt_second_capture(self):
        self.app.act(self.form("configure", profile="documents"))
        self.app.act(self.form("capture"))
        self.agent.interrupt = True
        self.app.act(self.form("capture"))
        self.assertEqual(self.app.view()["message"], "RESUME")

    def test_reopening_never_resumes_without_confirmation(self):
        self.interrupt_second_capture()
        self.open_console()
        self.assertEqual(self.app.view()["phase"], "FAILED")
        with self.assertRaises(ValueError):
            self.app.act(self.form("capture"))
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])
        self.app.act(self.form("resume"))
        self.assertEqual(self.agent.calls[-1], (1, True))
        self.assertEqual(self.app.view()["phase"], "COMPLETE")
        self.assertEqual([row["sequence"] for row in self.app.view()["history"]], [1, 2])

    def assert_resume_blocked(self, **changed):
        self.interrupt_second_capture()
        self.agent.report.update(changed)
        self.open_console()
        self.assertEqual(self.app.view()["phase"], "BLOCKED")
        for action in ("resume", "capture"):
            with self.assertRaises(ValueError):
                self.app.act(self.form(action))
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])
        self.assertEqual(self.app.view()["sequence"], 1)

    def test_resume_rejects_same_sequence_with_different_generation(self):
        self.assert_resume_blocked(generation="b" * 64)

    def test_resume_rejects_unexpected_next_sequence(self):
        self.assert_resume_blocked(sequence=2)

    def test_unconfirmed_completion_does_not_create_history_on_restart(self):
        self.assert_resume_blocked(phase="COMPLETE", sequence=2, generation="b" * 64, resumable=False)
        self.assertEqual(len(self.app.view()["history"]), 1)

    def request(self, path, body=None, host="127.0.0.1:18765", origin="http://127.0.0.1:18765"):
        # A connected Unix socket pair exercises the real HTTP parser without a listener.
        client, server = socket.socketpair(socket.AF_UNIX)
        with client, server:
            client.settimeout(3)
            header = f"{'GET' if body is None else 'POST'} {path} HTTP/1.0\r\nHost: {host}\r\n"
            if body is not None:
                header += f"Origin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                header += f"Content-Length: {len(body)}\r\n"
            client.sendall((header + "\r\n" + (body or "")).encode("ascii"))
            client.shutdown(socket.SHUT_WR)
            console.Request(server, "", SimpleNamespace(app=self.app))
            with HTTPResponse(client) as response:
                response.begin()
                return response.status, response.headers, response.read().decode("utf-8")

    def test_http_renders_escaped_choices_and_only_accepts_same_origin_current_form(self):
        self.assertEqual(self.request("/", host="localhost")[0], 404)
        status, headers, page = self.request("/?lang=en")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        for value in ("documents <A & B>", 'Shelf "B"'):
            self.assertIn(escape(value), page)
            self.assertNotIn(value, page)
        self.assertNotIn(str(self.config.parent), page)
        fields = dict(re.findall(r'name="(token|action|lang)" value="([^"]+)"', page))
        fields["profile"] = "documents"
        self.assertEqual(self.request("/action", urlencode(fields))[0], 409)
        body = urlencode(dict(fields, confirm="yes"))
        self.assertEqual(self.request("/action", body, origin="http://localhost")[0], 409)
        self.assertEqual(self.request("/action", body, host="localhost")[0], 409)
        self.assertEqual(self.request("/action", body + "&profile=other")[0], 409)
        self.assertEqual(self.agent.calls, [])
        status, headers, _ = self.request("/action", body)
        self.assertEqual((status, headers["Location"]), (303, "/?lang=en"))
        self.assertEqual(self.request("/action", body)[0], 409)
        self.assertIn('<html lang="ru">', self.request("/?lang=ru")[2])
        self.assertEqual(self.agent.calls, ["initialize"])
        self.assertEqual(self.other.calls, [])


if __name__ == "__main__":
    unittest.main()
