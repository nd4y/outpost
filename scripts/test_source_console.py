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
    exclusions = ()

    def __init__(self):
        self.revision = None
        self.calls = []
        self.interrupt = False
        self.report = dict(phase="IDLE", sequence=0, generation="", resumable=False)

    def validate(self):
        return 16777216

    def verify_manual_cli(self):
        pass

    def initialize(self):
        self.calls.append("initialize")

    def status(self):
        return self.report.copy()

    def recover_manual(self, operation, previous, generation):
        if self.receipt != (operation, self.report["sequence"], self.report["generation"]):
            raise RuntimeError("unverified head")
        return self.status()

    def capture(self, previous, resume, *, progress):
        self.calls.append((previous, resume))
        operation = f"{100 + previous:064x}"
        progress.bind(operation, self.report["generation"])
        self.receipt = (operation, previous, self.report["generation"])
        if self.interrupt:
            self.interrupt = False
            self.report.update(phase="ACTIVE", resumable=True)
            raise InterruptedError
        self.report.update(phase="COMPLETE", sequence=previous + 1,
                           generation=f"{previous + 1:064x}", resumable=False)
        self.receipt = (operation, self.report["sequence"], self.report["generation"])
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

    def finish_manual(self):
        self.assertEqual(self.app.state["phase"], "RUNNING")
        self.app.manual.worker.join(3)
        self.app.finish_manual()
        self.assertIsNone(self.app.manual)

    def upgrade_args(self):
        self.app.lock.close()
        return SimpleNamespace(config=None, enroll=self.config.parent, directory=self.app.dir,
                               op=Path(sys.executable).resolve(), port=18765,
                               revision="b" * 40, upgrade_from="a" * 40)

    def saved_enrollment(self):
        args = self.upgrade_args()
        dest = args.directory / "enrollment"
        dest.mkdir(mode=0o700)
        self.config = self.config.rename(dest / "console.json")
        return args

    def test_upgrade_checks_cli_before_reconcile_and_keeps_enrollment(self):
        self.app.act(self.form("configure", profile="documents"))
        self.app.act(self.form("capture"))
        self.finish_manual()
        args = self.saved_enrollment()
        files = [self.config, self.app.path, *self.app.paths.values()]
        before = [path.read_bytes() for path in files]
        self.other._call = mock.Mock(return_value=dict(revision=args.revision))
        upgraded = console.application(args)
        self.addCleanup(upgraded.lock.close)
        self.other._call.assert_called_once_with("version")
        self.assertEqual(upgraded.view(), dict(self.app.view(), revision=args.revision))
        self.assertEqual({a.revision for a in upgraded.agents.values()}, {args.revision})
        self.assertEqual(self.agent.calls, ["initialize", (0, False)])
        self.assertEqual([path.read_bytes() for path in files], before)
        upgraded.lock.close()
        args.revision, args.upgrade_from = args.upgrade_from, None
        original = console.application(args)
        self.addCleanup(original.lock.close)
        self.assertEqual(original.view(), self.app.view())
        self.other._call.assert_called_once_with("version")

    def test_upgrade_rejects_wrong_binary_without_reconciling(self):
        self.app.act(self.form("configure", profile="documents"))
        args = self.saved_enrollment()
        before = self.app.path.read_bytes()
        self.other._call = mock.Mock(return_value=dict(revision=args.upgrade_from))
        with mock.patch.object(console.Console, "reconcile") as reconcile:
            with self.assertRaises(ValueError):
                console.application(args)
            reconcile.assert_not_called()
        self.assertEqual(self.app.path.read_bytes(), before)

    def test_upgrade_requires_exact_existing_enrollment_and_distinct_pins(self):
        args = self.saved_enrollment()
        for change in (dict(upgrade_from=None), dict(upgrade_from=""), dict(upgrade_from="c" * 40),
                       dict(revision=args.upgrade_from), dict(revision="b" * 39), dict(port=18766),
                       dict(op=self.config)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                console.application(SimpleNamespace(**dict(vars(args), **change)))

    def test_upgrade_rejects_new_enrollment_and_config_mode(self):
        args = self.upgrade_args()
        with mock.patch.object(console, "Enrollment") as fresh, self.assertRaises(ValueError):
            console.application(args)
        fresh.assert_not_called()
        with self.assertRaises(ValueError):
            console.application(SimpleNamespace(config=self.config, op=None, directory=None, revision=None,
                                                port=None, upgrade_from=args.upgrade_from))

    def enrollment_form(self):
        view = dict(tree='/data/<A & "B">', receiver="b" * 64, target="https://receiver.example",
                    maxMiB=64, revision="a" * 40, expires="2035-01-01T00:00:00+00:00")
        fake = SimpleNamespace(view=lambda: view, token=lambda: "c" * 64)
        fields = dict(lang="ru", token=fake.token(), tree=view["tree"], receiver=view["receiver"],
                      label="Документы", targetLabel="Копия", limit="64", exclusions="", confirm="yes")
        return fake, fields

    def test_setup_accepts_only_the_reviewed_source_and_receiver(self):
        fake, fields = self.enrollment_form()
        form = console.Enrollment.form
        self.assertEqual(form(fake, fields), ("Документы", "Копия", 64, []))
        for name in fields:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                form(fake, {k: v for k, v in fields.items() if k != name})
        for change in (dict(lang="fr"), dict(confirm="no"), dict(token="d" * 64), dict(tree="/other"),
                       dict(receiver="e" * 64), dict(target=fake.view()["target"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                form(fake, dict(fields, **change))

    def test_setup_bounds_labels_and_requires_canonical_mib(self):
        fake, fields = self.enrollment_form()
        form = console.Enrollment.form
        small = dict(fields, lang="en", label="A", targetLabel="B" * 80, limit="1")
        self.assertEqual(form(fake, small), ("A", "B" * 80, 1, []))
        for value in ("", "0", "01", "65", "+1", " 1", "1.0", "１", 1):
            with self.subTest(limit=value), self.assertRaises(ValueError):
                form(fake, dict(fields, limit=value))
        for name in ("label", "targetLabel"):
            for value in ("", " left", "right ", "a\nb", "x" * 81):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    form(fake, dict(fields, **{name: value}))

    def test_setup_escapes_tree_and_includes_form_fields(self):
        fake, fields = self.enrollment_form()
        for lang in ("ru", "en"):
            with self.subTest(lang=lang):
                page = console.render_setup(fake.view(), fake.token(), lang)
                self.assertIn(escape(fields["tree"]), page)
                self.assertNotIn(fields["tree"], page)
                self.assertIn(fake.token(), page)
                for name in fields:
                    self.assertIn(f'name="{name}"', page)

    def test_manual_window_is_per_confirmation_and_never_derived_from_request_size(self):
        self.agent.validate = mock.Mock(return_value=100 << 30)
        self.open_console()
        with self.assertRaises(ValueError):
            self.app.act(self.form("configure", profile="documents", attemptMinutes="30"))
        self.app.act(self.form("configure", profile="documents"))
        self.app.control = SimpleNamespace(refresh=lambda: True, end=2000000000)
        for value in ("", "9", "010", "30.0", "600 ", "1441", "99a", "５１", 30, True):
            with self.assertRaises(ValueError):
                self.app.act(self.form("capture", attemptMinutes=value))
        self.agent.validate.return_value = 64 << 20
        with self.assertRaises(ValueError):
            self.app.act(self.form("capture", attemptMinutes="1440"))
        self.agent.validate.return_value = 100 << 30
        self.agent.interrupt = True
        self.app.act(self.form("capture", attemptMinutes="1440"))
        self.assertEqual(self.app.manual.attempt_seconds, 86400)
        self.assertEqual(self.app.manual.deadline_unix, self.app.control.end)
        self.assertEqual(self.app.view()["manual"]["attemptMinutes"], 1440)
        self.finish_manual()
        self.assertEqual(self.app.view()["message"], "RESUME")
        self.app.act(self.form("resume", attemptMinutes="60"))
        self.assertEqual(self.app.manual.attempt_seconds, 3600)
        self.finish_manual()
        self.app.act(self.form("capture"))
        self.assertEqual(self.app.manual.attempt_seconds, 600)
        self.finish_manual()
        self.assertEqual(self.app.view()["sequence"], 2)

    def test_small_profile_does_not_accept_an_attempt_time_override(self):
        self.app.act(self.form("configure", profile="documents"))
        for value in ("10", "15", "1440"):
            with self.assertRaises(ValueError):
                self.app.act(self.form("capture", attemptMinutes=value))
        self.assertEqual(self.agent.calls, ["initialize"])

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
        self.finish_manual()
        stale = self.form("capture")
        self.open_console()
        with self.assertRaises(ValueError):
            self.app.act(stale)
        self.app.act(self.form("capture"))
        self.finish_manual()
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

    def test_manual_recheck_after_transient_read_failure_never_starts_a_capture(self):
        self.interrupt_second_capture()
        with mock.patch.object(self.agent, "recover_manual", side_effect=RuntimeError):
            self.open_console()
        self.assertEqual(self.app.state["phase"], "BLOCKED")
        for lang, title in (("ru", "Повторить сверку"), ("en", "Recheck result")):
            page = console.render(self.app.view(), self.app.token(), lang)
            self.assertIn(title, page)
            self.assertIn('name="action" value="check-capture"', page)
            self.assertNotIn(self.agent.receipt[0], page)
            self.assertNotIn('name="action" value="resume"', page)
        self.app.control = mock.Mock()
        self.app.control.refresh.return_value = False
        form = self.form("check-capture")
        self.app.act(form)
        self.finish_manual()
        self.app.control.refresh.assert_not_called()
        self.assertEqual(self.app.state["message"], "RESUME")
        with self.assertRaises(ValueError):
            self.app.act(form)
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])

    def test_manual_restart_rechecks_only_a_blocked_bound_operation(self):
        self.interrupt_second_capture()
        with mock.patch.object(self.agent, "recover_manual", side_effect=RuntimeError):
            self.open_console()
            self.assertEqual(self.app.state["phase"], "BLOCKED")
        self.open_console()
        self.assertEqual(self.app.state["message"], "RESUME")
        blocked = dict(self.app.state, phase="BLOCKED", message="CHECK_SOURCE")
        del blocked["manualOperation"]
        console.persist(self.app.path, blocked)
        with mock.patch.object(self.agent, "status") as status:
            self.open_console()
            status.assert_not_called()
        self.assertEqual(self.app.state["phase"], "BLOCKED")
        self.assertNotIn("canRecheck", self.app.view())
        with self.assertRaises(ValueError):
            self.app.act(self.form("check-capture"))

    def test_manual_older_cli_refused_before_any_intent(self):
        self.app.act(self.form("configure", profile="documents"))
        before = self.app.path.read_bytes()
        with mock.patch.object(self.agent, "verify_manual_cli", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.app.act(self.form("capture"))
        self.assertEqual(self.agent.calls, ["initialize"])
        self.assertEqual(self.app.path.read_bytes(), before)
        self.assertIsNone(self.app.manual)

    def test_manual_restart_after_verified_head_records_only_one_generation(self):
        self.app.act(self.form("configure", profile="documents"))
        self.app.act(self.form("capture"))
        old = self.app.manual
        old.worker.join(3)
        self.assertFalse(old.worker.is_alive())
        self.assertNotIn("manualOperation", self.app.view())
        self.assertEqual(console.read(self.app.path)["manualOperation"], self.agent.receipt[0])
        self.assertEqual(self.app.state["phase"], "RUNNING")
        # Simulate losing the console write after a successful child exit.
        self.open_console()
        self.assertNotIn("manualOperation", self.app.state)
        self.assertEqual(self.app.state["phase"], "COMPLETE")
        self.open_console()
        self.assertEqual(self.agent.calls, ["initialize", (0, False)])
        self.assertEqual([row["sequence"] for row in self.app.view()["history"]], [1])

    def test_manual_resume_must_match_the_bound_operation(self):
        self.interrupt_second_capture()
        saved = self.app.state.copy()
        console.persist(self.app.path, dict(saved, manualOperation="f" * 64))
        self.open_console()
        self.assertEqual(self.app.state["phase"], "BLOCKED")
        self.assertNotIn("manualOperation", self.app.view())
        with self.assertRaises(ValueError):
            self.app.act(self.form("resume"))
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])

    def test_manual_progress_is_private_and_pause_is_one_local_action(self):
        import threading
        self.app.act(self.form("configure", profile="documents"))
        arrived, release = threading.Event(), threading.Event()

        def run(previous, *, resume, progress):
            progress.bind("1" * 64, "")
            progress.observe(dict(phase="CAPTURING", completedFiles=1, totalFiles=3, observedUnix=9))
            progress.observe(dict(phase="CAPTURING", completedFiles=0, totalFiles=3, observedUnix=10))
            progress.observe(dict(phase="CAPTURING", completedFiles=2, totalFiles=4, observedUnix=10))
            arrived.set()
            release.wait(5)
            self.agent.report.update(phase="ACTIVE", resumable=True)
            self.agent.receipt = ("1" * 64, 0, "")
            raise InterruptedError

        self.agent.capture = run
        self.app.act(self.form("capture"))
        try:
            self.assertTrue(arrived.wait(3))
            self.app.control = mock.Mock()
            self.app.control.refresh.return_value = False
            manual = self.app.view()["manual"]
            self.assertEqual((manual["completedFiles"], manual["totalFiles"]), (1, 3))
            self.assertTrue(manual["canPause"])
            pause = self.form("pause-capture")
            for bad in (dict(pause, confirm=""), dict(pause, extra="1"), self.form("schedule-create",
                        intervalMinutes="15"), self.form("capture"), self.form("resume")):
                with self.assertRaises(ValueError):
                    self.app.act(bad)
            self.app.act(pause)
            self.assertTrue(self.app.manual.stop.is_set())
            self.assertFalse(self.app.view()["manual"]["canPause"])
            self.assertTrue(self.app.view()["manual"]["pauseRequested"])
            for duplicate in (pause, self.form("pause-capture")):
                with self.assertRaises(ValueError):
                    self.app.act(duplicate)
            self.app.control.refresh.assert_not_called()
        finally:
            release.set()
            self.finish_manual()
        self.assertNotIn("manual", self.app.view())
        self.assertEqual(self.app.state["message"], "RESUME")
        self.app.act(self.form("resume"))
        self.app.control.refresh.assert_called_once_with()
        self.assertIsNone(self.app.manual)

    def interrupt_second_capture(self):
        self.app.act(self.form("configure", profile="documents"))
        self.app.act(self.form("capture"))
        self.finish_manual()
        self.agent.interrupt = True
        self.app.act(self.form("capture"))
        self.finish_manual()
        self.assertEqual(self.app.view()["message"], "RESUME")

    def test_reopening_never_resumes_without_confirmation(self):
        self.interrupt_second_capture()
        self.open_console()
        self.assertEqual(self.app.view()["phase"], "FAILED")
        with self.assertRaises(ValueError):
            self.app.act(self.form("capture"))
        self.assertEqual(self.agent.calls, ["initialize", (0, False), (1, False)])
        self.app.act(self.form("resume"))
        self.finish_manual()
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

    def expired(self, phase="IDLE", sequence=0, **extra):
        action = {"PREPARING": "RETIRE_UNSTARTED", "ACTIVE": "RECONCILE_RECEIVER"}.get(phase, "RENEW_AUTHORITY")
        status = dict(format="outpost-source-expired-status-1", profile="a" * 64, authorityDigest="c" * 64,
                      expiresUnix=1704067200, phase=phase, action=action, sequence=sequence)
        if sequence:
            status["generation"] = f"{sequence:064x}"
        status.update(extra)
        self.agent.validate = mock.Mock(side_effect=console.ExpiredGrant())
        self.agent.expired_status = mock.Mock(side_effect=lambda: (16777216, status.copy()))
        return status

    def test_expired_cold_start_uses_local_get_without_mutation_or_approval(self):
        self.app.act(self.form("configure", profile="documents"))
        before = self.app.path.read_bytes()
        calls = self.agent.calls.copy()
        for phase in ("IDLE", "PREPARING", "ACTIVE"):
            status = self.expired(phase)
            self.open_console()
            self.assertIsNone(self.app.scheduler)
            self.app.control = mock.Mock()
            server = SimpleNamespace(app=self.app)
            console.Server.service_actions(server)
            for lang in ("en", "ru"):
                code, headers, body = self.request("/?lang=" + lang)
                self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
                self.assertIn('id="expired-source"', body)
                self.assertIn(f'data-phase="{phase}"', body)
                self.assertIn(f'data-action="{status["action"]}"', body)
                for private in (self.app.token(), status["authorityDigest"], "<form", "other &lt;", str(self.app.dir)):
                    self.assertNotIn(private, body)
            for action in ("configure", "capture", "resume", "check-capture", "schedule-create", "schedule-enable",
                           "schedule-delegate", "schedule-pause", "schedule-release", "schedule-review-policy"):
                fields = self.form(action)
                self.assertEqual(self.request("/action", urlencode(fields))[0], 409)
            self.assertEqual(self.app.control.mock_calls, [])
            self.assertEqual(self.app.path.read_bytes(), before)
            self.assertEqual(self.agent.calls, calls)
            self.assertIsNone(self.app.manual)
            with self.assertRaises(ValueError):
                self.app.save(phase="RUNNING")

    def test_expired_verified_head_must_match_saved_history_or_one_admitted_pass(self):
        self.app.act(self.form("configure", profile="documents"))
        self.app.act(self.form("capture"))
        self.finish_manual()
        self.expired("COMPLETE", 1)
        self.open_console()
        self.assertIn(f"{1:064x}", self.request("/?lang=ru")[2])
        self.assertEqual(self.app.state["sequence"], 1)
        self.agent.expired_status.return_value = (16777216, self.app.expired.copy())
        self.agent.expired_status.side_effect = RuntimeError("private diagnostic removed")
        code, _, body = self.request("/")
        self.assertEqual(code, 409)
        self.assertNotIn("private diagnostic", body)
        self.agent.expired_status.side_effect = None
        self.agent.expired_status.return_value[1]["generation"] = "b" * 64
        self.assertEqual(self.request("/")[0], 409)
        with self.assertRaises(ValueError):
            self.open_console()
        self.expired("COMPLETE", 2)
        with self.assertRaises(ValueError):
            self.open_console()
        saved = console.read(self.app.path)
        saved.update(phase="RUNNING", manualOperation="d" * 64)
        console.persist(self.app.path, saved)
        self.open_console()
        self.assertEqual(self.app.view()["expiredStatus"]["sequence"], 2)
        self.assertEqual(console.read(self.app.path), saved)
        self.expired("COMPLETE", 3)
        with self.assertRaises(ValueError):
            self.open_console()

    def test_expired_diagnostic_cannot_initialize_or_mask_a_different_failure(self):
        self.expired()
        with self.assertRaises(ValueError):
            self.open_console()
        self.agent.expired_status.assert_not_called()
        self.agent.validate.side_effect = RuntimeError("not a verified expiry")
        with self.assertRaises(RuntimeError):
            self.open_console()
        self.agent.expired_status.assert_not_called()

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
        send = socket.socket.sendall

        def send_nonempty(sock, payload, *args):
            if not payload:
                raise BrokenPipeError("client closed after the redirect headers")
            return send(sock, payload, *args)

        with mock.patch.object(socket.socket, "sendall", send_nonempty):
            status, headers, page = self.request("/action", body)
        self.assertEqual((status, headers["Location"]), (303, "/?lang=en"))
        self.assertEqual((headers["Content-Length"], page), ("0", ""))
        self.assertEqual(self.request("/action", body)[0], 409)
        self.assertIn('<html lang="ru">', self.request("/?lang=ru")[2])
        self.assertEqual(self.agent.calls, ["initialize"])
        self.assertEqual(self.other.calls, [])


if __name__ == "__main__":
    unittest.main()
