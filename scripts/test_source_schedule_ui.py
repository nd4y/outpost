#!/usr/bin/env python3
"""Check the local source schedule forms using synthetic snapshots only."""
from html.parser import HTMLParser
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console_ui as ui
from source_control import PinnedControl


TOKEN = 'token" & <sample>'
SERVICE = "abc12345" * 8


def delegation(**changes):
    status = dict(authority=SERVICE, delegated=True, hold=False, minimumMinutes=60,
                  assignmentRevision=7, assignmentUntilUnix=1704067200,
                  acknowledged=True, offline=False, blocked=False)
    status.update(changes)
    return status


def policy_preview(**changes):
    preview = dict(format="outpost-source-policy-review-1", previousDigest="a" * 64, configurationDigest="b" * 64,
                   previousRevision=12, configurationRevision=19, orderDigest="e" * 64, operationId="d" * 64,
                   revision=9, expiresUnix=1704153600, approval="c" * 64)
    preview.update(changes)
    return preview


def page(lang, phase=None, source="READY", *, profiles=(), selected="", **changes):
    view = dict(phase=source, message="RESUME" if source == "FAILED" else "", profiles=profiles,
                selected=selected, sequence=0, generation="", history=[], revision="a" * 40)
    if phase is not None:
        schedule = dict(phase=phase, enabled=phase in ("READY", "RUNNING", "RETRY_WAIT"),
                        revision=0 if phase == "ABSENT" else 3,
                        intervalMinutes=0 if phase == "ABSENT" else 90,
                        nextUnix=0, retryUnix=0, lastCompletedUnix=0,
                        attempts=0, errorCode="", pending=False)
        schedule.update(changes)
        view["schedule"] = schedule
    return ui.render(view, TOKEN, lang)


class Forms(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.forms = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            self.forms.append(dict(attrs=dict(attrs), inputs=[], buttons=[]))
        elif tag in ("input", "select", "textarea"):
            self.forms[-1]["inputs"].append(dict(attrs))
        elif tag == "button":
            self.forms[-1]["buttons"].append(dict(attrs))

    def actions(self):
        return [field["value"] for form in self.forms for field in form["inputs"] if field["name"] == "action"]


def check_attempt_input(test, html, field, lang):
    label, notice = (("Лимит времени на одну попытку в минутах", "Лимит не продлевает срок действия полномочий.")
                     if lang == "ru" else ("Time limit per attempt in minutes", "This limit does not extend authorization."))
    test.assertEqual([field[k] for k in ("type", "inputmode", "min", "max", "step", "value")],
                     ["number", "numeric", "10", "1440", "1", "10"])
    test.assertIn("required", field)
    test.assertEqual(html.count(f'id="{field["id"]}"'), 1)
    test.assertIn(f'<label for="{field["id"]}">{label}</label>', html)
    test.assertEqual(html.count(f'id="{field["aria-describedby"]}"'), 1)
    test.assertIn(notice, html)


class ScheduleUITests(unittest.TestCase):
    def check_form(self, html, lang, action, minutes=None, *, start_now=False, approval=None, attempt=False):
        forms = Forms(html)
        form = forms.forms[forms.actions().index(action)]
        self.assertEqual(form["attrs"]["method"], "post")
        self.assertEqual(form["attrs"]["action"], "/action")
        heading = "delegate" if action == "schedule-delegate" else "schedule"
        policy = action in ("schedule-review-policy", "schedule-apply-policy")
        if policy:
            heading = "schedule-policy"
        self.assertEqual(form["attrs"]["aria-labelledby"], heading)
        self.assertIn(f'id="{heading}"', html)
        fields = {item["name"]: item for item in form["inputs"]}
        expected = ["token", "lang", "action", "confirm"]
        if attempt:
            expected.append("attemptMinutes")
            check_attempt_input(self, html, fields["attemptMinutes"], lang)
        if approval is not None:
            expected.append("approval")
            self.assertEqual(fields["approval"], dict(type="hidden", name="approval", value=approval))
        if start_now:
            expected.append("startNow")
        if action in ("schedule-delegate", "schedule-release"):
            expected.append("allowImmediate")
            opt_in = fields["allowImmediate"]
            prefix = "delegate" if action == "schedule-delegate" else "schedule"
            self.assertEqual(opt_in, dict(type="checkbox", id=f"{prefix}-allow-immediate",
                                          name="allowImmediate", value="yes",
                                          **{"aria-describedby": f"{prefix}-allow-immediate-help"}))
            self.assertEqual(html.count(f'id="{opt_in["id"]}"'), 1)
            self.assertEqual(html.count(f'id="{opt_in["aria-describedby"]}"'), 1)
            self.assertIn(f'<label class="confirm" for="{opt_in["id"]}">', html)
        if minutes is not None:
            expected.append("intervalMinutes")
            number = fields["intervalMinutes"]
            self.assertEqual([number[k] for k in ("type", "min", "max", "step", "value")],
                             ["number", "15", "525600", "1", str(minutes)])
            self.assertIn("required", number)
            self.assertIn(f'<label for="{number["id"]}">', html)
            self.assertIn(f'id="{number["aria-describedby"]}"', html)
        self.assertCountEqual([field["name"] for field in form["inputs"]], expected)
        for key, value in (("token", TOKEN), ("lang", lang), ("action", action)):
            self.assertEqual(fields[key]["type"], "hidden")
            self.assertEqual(fields[key]["value"], value)
        confirm = fields["confirm"]
        self.assertEqual(confirm["type"], "checkbox")
        self.assertEqual(confirm["value"], "yes")
        self.assertIn("required", confirm)
        self.assertNotIn("checked", confirm)
        self.assertIn(f'id="{confirm["aria-describedby"]}"', html)
        self.assertEqual(len(form["buttons"]), 1)
        self.assertEqual(form["buttons"][0]["type"], "submit")
        self.assertEqual("data-schedule-policy" in form["buttons"][0], policy)
        self.assertEqual("data-schedule-pause" in form["buttons"][0], action in ("schedule-pause", "schedule-hold"))

    def test_schedule_attempt_choice_only_for_large_selected_profile_at_creation(self):
        profiles = [dict(id="big", label="Large", target="A", limitBytes=(64 << 20) + 1),
                    dict(id="small", label="Small", target="B", limitBytes=64 << 20)]
        for lang in ("ru", "en"):
            for selected in ("big", "small", "", "missing"):
                html = page(lang, "ABSENT", profiles=profiles, selected=selected, authority=SERVICE)
                large = selected == "big"
                self.assertEqual(html.count('name="attemptMinutes"'), 3 if large else 0)
                self.check_form(html, lang, "schedule-create", 1440, attempt=large)
                self.check_form(html, lang, "schedule-delegate", 1440, attempt=large)

    def test_existing_schedule_attempt_limit_is_read_only(self):
        profile = dict(id="mounted", label="Large", target="A", limitBytes=100 << 30)
        held = delegation(hold=True, policyReviewAvailable=True)
        for lang, label in (("ru", "Лимит времени на одну попытку в минутах"),
                            ("en", "Time limit per attempt in minutes")):
            for phase, options in (("PAUSED", {}), ("READY", {}), ("RUNNING", {}), ("RETRY_WAIT", {}),
                                   ("READY", delegation()), ("PAUSED", held),
                                   ("BLOCKED", dict(held, policyReview=policy_preview()))):
                html = page(lang, phase, profiles=[profile], selected="mounted", attemptMinutes=1440, **options)
                self.assertIn(f"<dt>{label}</dt><dd>1440</dd>", html)
                self.assertNotIn('name="attemptMinutes"', html)
            self.assertNotIn(label, page(lang, "PAUSED", profiles=[profile], selected="mounted"))

    def test_manual_without_schedule_module(self):
        for lang in ("ru", "en"):
            for source, action in (("READY", "capture"), ("COMPLETE", "capture"), ("FAILED", "resume")):
                html = page(lang, source=source)
                self.assertNotIn('id="schedule"', html)
                self.assertEqual(Forms(html).actions(), [action])

    def test_create_off_by_default_keeps_manual_start(self):
        for lang, title, detail in (("ru", "Расписание резервного копирования", "Расписание будет выключено"),
                                    ("en", "Backup schedule", "The schedule will be off")):
            for source in ("READY", "COMPLETE"):
                html = page(lang, "ABSENT", source)
                self.assertIn(f'<h2 id="schedule">{title}</h2>', html)
                self.assertIn(detail, html)
                self.assertCountEqual(Forms(html).actions(), ["capture", "schedule-create"])
                self.check_form(html, lang, "schedule-create", 1440)

    def test_paused_requires_separate_enable_and_explains_pending_job(self):
        for lang, normal, pending in (("ru", "через указанный интервал", "повторит попытку завершить текущее задание"),
                                      ("en", "one interval after", "retry the current job")):
            for resume in (False, True):
                html = page(lang, "PAUSED", "FAILED" if resume else "COMPLETE", pending=resume)
                self.assertEqual(Forms(html).actions(), ["schedule-enable"])
                self.check_form(html, lang, "schedule-enable", 90, start_now=not resume)
                self.assertIn(pending if resume else normal, html)
                self.assertNotIn(normal if resume else pending, html)
                if resume:
                    self.assertIn('id="schedule-effect" class="notice" role="alert"', html)
                self.assertNotIn("1970-", html)
                self.assertIn("Пока нет" if lang == "ru" else "None yet", html)

    def test_immediate_first_backup_requires_opt_in(self):
        for lang, label in (("ru", "Запросить первое копирование сразу после включения расписания."),
                            ("en", "Request the first backup as soon as the schedule is enabled.")):
            html = page(lang, "PAUSED")
            form, = Forms(html).forms
            option, = [field for field in form["inputs"] if field["name"] == "startNow"]
            self.assertEqual(option["type"], "checkbox")
            self.assertEqual(option["value"], "yes")
            self.assertNotIn("required", option)
            self.assertNotIn("checked", option)
            self.assertNotIn("disabled", option)
            self.assertEqual(option["aria-describedby"], "schedule-effect")
            self.assertIn(f'for="{option["id"]}"', html)
            self.assertIn(label, html)

    def test_no_immediate_start_for_pending_job_or_other_phases(self):
        for lang in ("ru", "en"):
            for phase in (None, "ABSENT", "READY", "RUNNING", "RETRY_WAIT", "BLOCKED"):
                with self.subTest(lang=lang, phase=phase):
                    self.assertNotIn('name="startNow"', page(lang, phase))
            self.assertNotIn('name="startNow"', page(lang, "PAUSED", pending=True))
            committed = page(lang, "PAUSED", reconciling=True)
            self.assertNotIn('name="startNow"', committed)
            self.assertIn("Копия уже записана" if lang == "ru" else "backup is already stored", committed)
            self.assertNotIn('name="startNow"', page(lang, "RUNNING", enabled=False))

    def test_active_only_pauses_and_shows_utc_times(self):
        for lang in ("ru", "en"):
            for phase in ("READY", "RUNNING", "RETRY_WAIT"):
                retry = phase == "RETRY_WAIT"
                html = page(lang, phase, "FAILED" if retry else "READY",
                            lastCompletedUnix=1704067200, nextUnix=1704067260,
                            retryUnix=1704067320 if retry else 0, attempts=2,
                            errorCode="IO_UNAVAILABLE" if retry else "")
                self.assertEqual(Forms(html).actions(), ["schedule-pause"])
                self.check_form(html, lang, "schedule-pause")
                self.assertIn('<time datetime="2024-01-01T00:00:00Z">2024-01-01 00:00:00 UTC</time>', html)
                self.assertIn("2024-01-01 00:01:00 UTC", html)
                self.assertEqual("2024-01-01 00:02:00 UTC" in html, retry)
                self.assertEqual("<code>IO_UNAVAILABLE</code>" in html, retry)

    def test_schedule_progress_localizes_live_counters_without_private_data(self):
        sample = dict(phase="CAPTURING", elapsedSeconds=73, observedUnix=1704067200,
                      completedFiles=2, totalFiles=5, currentFileBytes=17, currentFileSize=25,
                      path="/private/hidden", operation="c" * 64, canPause=True, pauseRequested=False)
        for lang, title, stage, count, read, duration in (
            ("ru", "Ход текущей попытки", "Обработка файлов", "2 из 5", "17 из 25", "73 с"),
            ("en", "Current attempt progress", "Processing files", "2 of 5", "17 of 25", "73 s"),
        ):
            for extra, action in (({}, "schedule-pause"), (delegation(), "schedule-hold")):
                html = page(lang, "RUNNING", progress=sample, **extra)
                self.assertEqual(Forms(html).actions(), [action])
                self.check_form(html, lang, action)
                for text in (title, stage, count, read, duration, "2024-01-01 00:00:00 UTC"):
                    self.assertIn(text, html)
                self.assertIn('<dt id="schedule-files">', html)
                self.assertIn('<dt id="schedule-bytes">', html)
                self.assertIn('<progress id="schedule-progress" aria-labelledby="schedule-files" '
                              'value="2" max="5">', html)
                self.assertIn('<progress id="schedule-read" aria-labelledby="schedule-bytes" '
                              'value="17" max="25">', html)
                for text in (sample["path"], sample["operation"], 'id="manual"', "pause-capture"):
                    self.assertNotIn(text, html)

    def test_schedule_progress_never_confirms_the_current_backup(self):
        sample = dict(phase="CAPTURING", elapsedSeconds=12, observedUnix=1704067200,
                      completedFiles=0, totalFiles=1, currentFileBytes=128 << 30, currentFileSize=128 << 30)
        for lang, pending, success, check, finished in (
            ("ru", "Приём ещё не подтверждён", "Приём резервной копии подтверждён",
             "проверить подтверждение приёмника", "Агент закончил обработку"),
            ("en", "Delivery is still unconfirmed", "The receiver confirmed receipt",
             "verify the receiver's receipt", "Agent finished processing"),
        ):
            html = page(lang, "RUNNING", source="COMPLETE", progress=sample, lastCompletedUnix=1704067100)
            self.assertIn(pending, html)
            self.assertIn('value="0" max="1"', html)
            self.assertNotIn(success, html)
            self.assertIn("2023-12-31 23:58:20 UTC", html)
            for phase in ("SEALED", "WAITING_COPIES", "ACKNOWLEDGING", "COMPLETE"):
                current = dict(sample, phase=phase, completedFiles=1)
                html = page(lang, "RUNNING", source="COMPLETE", progress=current)
                self.assertIn('value="1" max="1"', html)
                self.assertEqual(finished in html, phase == "COMPLETE")
                self.assertIn(check, html)
                self.assertNotIn(success, html)
                self.assertNotIn('id="schedule-read"', html)

    def test_schedule_progress_resets_between_attempts_and_during_readback(self):
        sample = dict(phase="CAPTURING", elapsedSeconds=17, observedUnix=1704067200,
                      completedFiles=4, totalFiles=5, currentFileBytes=13, currentFileSize=14)
        for lang, unknown in (("ru", "Неизвестно"), ("en", "Unknown")):
            for phase in ("ABSENT", "PAUSED", "READY", "RETRY_WAIT", "BLOCKED"):
                self.assertEqual(page(lang, phase, progress=sample), page(lang, phase))
            self.assertNotIn('id="schedule-attempt"', page(lang, "RUNNING"))
            for progress in ({}, None, dict(sample, phase="STARTING"), dict(sample, phase="VERIFYING")):
                html = page(lang, "RUNNING", progress=progress)
                self.assertIn('<dt id="schedule-files">', html)
                self.assertIn(f"<dd>{unknown}</dd>", html)
                self.assertNotIn("<progress", html)
                self.assertNotIn("2024-01-01", html)
            stopping = page(lang, "RUNNING", progress=sample, enabled=False)
            self.assertIn('value="4" max="5"', stopping)
            self.assertEqual(Forms(stopping).actions(), [])

    def test_schedule_progress_rejects_inconsistent_measurements(self):
        sample = dict(phase="CAPTURING", elapsedSeconds=2, observedUnix=1704067200,
                      completedFiles=3, totalFiles=4, currentFileBytes=12, currentFileSize=14)
        for changes in (dict(phase="<script>"), dict(phase=[]), dict(phase="PLANNED"), dict(phase="COMPLETE"),
                        dict(totalFiles=4097), dict(totalFiles=2), dict(completedFiles=True),
                        dict(observedUnix=None), dict(observedUnix=1 << 40)):
            html = page("en", "RUNNING", progress=dict(sample, **changes))
            self.assertNotIn("<progress", html)
            self.assertNotIn("<script>", html)
        for changes in (dict(currentFileBytes=15), dict(currentFileSize=None), dict(currentFileBytes=True),
                        dict(currentFileSize=(128 << 30) + 1), dict(completedFiles=4)):
            html = page("en", "RUNNING", progress=dict(sample, **changes))
            self.assertNotIn('id="schedule-read"', html)
            self.assertIn('id="schedule-progress"', html)

    def test_stopping_and_blocked_have_no_actions(self):
        for lang, stopping, blocked in (("ru", "Завершается остановка", "Сверьте расписание"),
                                        ("en", "Stopping", "Check the schedule")):
            html = page(lang, "RUNNING", enabled=False)
            self.assertIn(stopping, html)
            self.assertNotIn("<button", html)
            self.assertNotIn("<form", html)
            html = page(lang, "BLOCKED", "FAILED", errorCode="<script>", path="/private/hidden")
            self.assertIn(blocked, html)
            self.assertNotIn("<button", html)
            self.assertNotIn("<form", html)
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>", html)
            self.assertNotIn("/private/hidden", html)

    def test_delegate_is_separate_opt_in_with_local_minimum_and_pinned_service(self):
        for lang, label, scope in (("ru", "Минимальный интервал на источнике", "только для этого профиля"),
                                   ("en", "Local minimum interval", "for this profile only")):
            html = page(lang, "ABSENT", authority=SERVICE, delegated=False)
            self.assertCountEqual(Forms(html).actions(), ["capture", "schedule-create", "schedule-delegate"])
            self.check_form(html, lang, "schedule-create", 1440)
            self.check_form(html, lang, "schedule-delegate", 1440)
            self.assertIn(label, html)
            self.assertIn(scope, html)
            self.assertLess(html.index(SERVICE), html.index('aria-describedby="delegate-effect"'))
            self.assertLess(html.index(scope), html.index('aria-describedby="delegate-effect"'))
            self.assertNotIn('name="startNow"', html)
            for name in ("minutes", "range", "effect"):
                for prefix in ("schedule", "delegate"):
                    self.assertEqual(html.count(f'id="{prefix}-{name}"'), 1)
            custom = page(lang, "ABSENT", authority=SERVICE, intervalMinutes=120, minimumMinutes=15)
            self.check_form(custom, lang, "schedule-create", 120)
            self.check_form(custom, lang, "schedule-delegate", 15)

    def test_delegate_immediate_permission_is_explicit_and_never_preselected(self):
        for lang, title, allowed, disallowed, change in (
                ("ru", "Немедленный запуск по расписанию центра", "Разрешён", "Запрещён",
                 "Для запуска понадобится новая редакция из центра."),
                ("en", "Immediate start by the management service", "Allowed", "Disallowed",
                 "A new schedule revision from the service is required.")):
            for snapshot, value in (({}, disallowed), (dict(allowImmediate=False), disallowed),
                                    (dict(allowImmediate="yes"), disallowed), (dict(allowImmediate=True), allowed)):
                with self.subTest(lang=lang, snapshot=snapshot):
                    offer = page(lang, "ABSENT", authority=SERVICE, **snapshot)
                    self.check_form(offer, lang, "schedule-delegate", 1440)
                    self.assertIn(f"<p>{title} - {value}.</p>", offer)
                    self.assertEqual(offer.count('name="allowImmediate"'), 1)
                    for held in (False, True):
                        html = page(lang, "PAUSED", **delegation(hold=held, **snapshot))
                        self.assertIn(f"<dt>{title}</dt><dd>{value}</dd>", html)
                        self.assertIn(change, html)
                        self.check_form(html, lang, "schedule-release" if held else "schedule-hold")
                        self.assertEqual(html.count('name="allowImmediate"'), int(held))
            transfer = page(lang, "PAUSED", authority=SERVICE, adoptionAvailable=True, allowImmediate=True)
            self.assertIn("schedule-adopt", Forms(transfer).actions())
            self.assertNotIn('name="allowImmediate"', transfer)

    def test_delegation_requires_authority_and_absent_local_schedule(self):
        for lang in ("ru", "en"):
            for phase in ("ABSENT", "PAUSED", "READY", "RUNNING", "RETRY_WAIT", "BLOCKED"):
                extras = delegation()
                del extras["authority"]
                self.assertEqual(page(lang, phase, **extras), page(lang, phase))
                if phase != "ABSENT":
                    self.assertEqual(page(lang, phase, authority=SERVICE, delegated=False), page(lang, phase))
            for invalid in ("", "A" * 64, "f" * 63, '<script>alert(1)</script>'):
                html = page(lang, "ABSENT", authority=invalid)
                self.assertNotIn("schedule-delegate", html)
                self.assertNotIn("<script>", html)

    def test_delegated_schedule_has_one_local_hold_or_release_action(self):
        for lang in ("ru", "en"):
            for phase in ("ABSENT", "PAUSED", "READY", "RUNNING", "RETRY_WAIT", "BLOCKED"):
                for held in (True, False):
                    with self.subTest(lang=lang, phase=phase, held=held):
                        html = page(lang, phase, "FAILED" if phase == "PAUSED" else "READY",
                                    **delegation(hold=held, blocked=phase == "BLOCKED"))
                        action = "schedule-release" if held else "schedule-hold"
                        self.assertEqual(Forms(html).actions(), [action])
                        self.check_form(html, lang, action)
                        self.assertIn(SERVICE, html)
                        self.assertIn("<dd>60</dd>", html)
                        self.assertIn("<dd>7</dd>", html)
                        self.assertIn("2024-01-01 00:00:00 UTC", html)
                        if held:
                            self.assertIn("новую редакцию" if lang == "ru" else "new schedule", html)
                            self.assertIn("не запустит копирование" if lang == "ru" else "does not start a backup", html)
                        else:
                            self.assertIn("после перезапуска" if lang == "ru" else "across restarts", html)

    def test_delegation_offline_and_receipt_do_not_claim_a_backup(self):
        for lang, received, waiting, absent, offline, explanation in (
                ("ru", "Центр принял квитанцию установки", "Приём квитанции пока не подтверждён",
                 "Назначения пока нет", "Связи с центром нет", "Создание копии проверяется отдельно"),
                ("en", "Service acknowledged installation", "Receipt not yet acknowledged",
                 "No assignment yet", "The service is offline", "Check backup creation separately")):
            html = page(lang, "READY", **delegation())
            self.assertIn(received, html)
            self.assertIn(explanation, html)
            self.assertNotIn(offline, html)
            self.assertNotIn("Приём резервной копии подтверждён" if lang == "ru" else "confirmed receipt of the backup", html)
            html = page(lang, "PAUSED", **delegation(offline=True, acknowledged=False))
            self.assertIn(offline, html)
            self.assertIn(waiting, html)
            self.assertNotIn(received, html)
            self.assertIn('role="alert"', html)
            self.assertEqual(Forms(html).actions(), ["schedule-hold"])
            html = page(lang, "ABSENT", **delegation(assignmentRevision=0, assignmentUntilUnix=0, acknowledged=False))
            self.assertIn(absent, html)
            self.assertNotIn("1970-", html)
            self.assertNotIn(waiting, html)

    def test_observation_delivery_is_separate_from_installation_and_local_state(self):
        labels = {
            "NONE": ("Доставка пока не подтверждена", "No delivery confirmed yet"),
            "SENDING": ("Идёт отправка", "Sending"),
            "CURRENT": ("Центр принял сведения", "Service received the update"),
            "STALE": ("Доставленные сведения устарели", "Delivered information is stale"),
            "OFFLINE": ("При отправке не удалось связаться с центром", "Service unreachable during delivery"),
            "UNSUPPORTED": ("Сервис не поддерживает приём сведений", "Service does not support status updates"),
            "FAILED": ("Ошибка отправки или проверки ответа", "Delivery or response check failed"),
        }
        for i, lang in enumerate(("ru", "en")):
            receipt = ("Центр принял квитанцию установки", "Service acknowledged installation")[i]
            local = ("Включено", "Enabled")[i]
            when = ("Время последнего принятого наблюдения", "Last accepted observation time")[i]
            for state, messages in labels.items():
                with self.subTest(lang=lang, state=state):
                    stamp = 0 if state == "NONE" else 1704067140
                    html = page(lang, "READY", **delegation(observationState=state, observationUnix=stamp))
                    self.assertIn(messages[i], html)
                    self.assertIn(receipt, html)
                    self.assertIn(f'role="status">{local}</span>', html)
                    self.assertEqual(Forms(html).actions(), ["schedule-hold"])
                    self.assertEqual(when in html, bool(stamp))
                    self.assertEqual('<time datetime="2023-12-31T23:59:00Z">2023-12-31 23:59:00 UTC</time>' in html,
                                     bool(stamp))
                    self.assertNotIn("1970-", html)
                    self.assertNotIn(("Связи с центром нет", "The service is offline")[i], html)
                    if state != "CURRENT":
                        self.assertNotIn(labels["CURRENT"][i], html)
            held = page(lang, "PAUSED", **delegation(hold=True, acknowledged=False,
                                                     observationState="CURRENT", observationUnix=1704067140))
            self.assertIn(labels["CURRENT"][i], held)
            self.assertNotIn(receipt, held)
            self.assertIn(("Прежнюю квитанцию установки можно проверить в центре.",
                           "Check the service for the earlier installation receipt.")[i], held)
            self.assertNotIn(("Приём квитанции пока не подтверждён", "Receipt not yet acknowledged")[i], held)
            self.assertIn(("Локальная блокировка", "Local hold")[i], held)
            self.assertEqual(Forms(held).actions(), ["schedule-release"])

    def test_observation_delivery_handles_legacy_and_invalid_snapshots(self):
        for lang, title, unknown in (("ru", "Передача состояния расписания в центр", "Неизвестно"),
                                     ("en", "Schedule status delivery", "Unknown")):
            self.assertNotIn(title, page(lang, "READY", **delegation()))
            self.assertNotIn(title, page(lang, "READY", observationState="CURRENT", observationUnix=1704067140))
            for state, stamp in (("CURRENT", 0), ("STALE", True), ("CURRENT", 1 << 60),
                                 ("NONE", 1704067140), ("<script>", 0), ([], 0), ("FAILED", "/private")):
                html = page(lang, "READY", **delegation(observationState=state, observationUnix=stamp))
                self.assertIn(f"<dt>{title}</dt><dd>{unknown}</dd>", html)
                self.assertNotIn("<script>", html)
                self.assertNotIn("/private", html)
                self.assertNotIn("1970-", html)
                self.assertEqual(Forms(html).actions(), ["schedule-hold"])

    def test_policy_review_requires_separate_confirmation_on_hold(self):
        control = SimpleNamespace(refresh=lambda: False, revision=12, status="changed")
        for lang, label, effect in (("ru", "Проверить новую политику", "Изменить приёмник или права доступа здесь нельзя"),
                                    ("en", "Check new policy", "You cannot change the receiver or access rights here")):
            for phase in ("PAUSED", "BLOCKED"):
                status = delegation(hold=True, blocked=phase == "BLOCKED", policyReviewAvailable=True)
                html = PinnedControl.decorate(control, page(lang, phase, **status), lang)
                forms = Forms(html)
                self.assertEqual(forms.actions(), ["schedule-release", "schedule-review-policy"])
                self.assertIn("disabled", forms.forms[0]["buttons"][0])
                self.assertNotIn("disabled", forms.forms[1]["buttons"][0])
                self.check_form(html, lang, "schedule-review-policy")
                self.assertIn(label, html)
                self.assertIn(effect, html)
                self.assertNotIn('name="approval"', html)

    def test_policy_apply_shows_only_reviewed_fields_and_submits_approval(self):
        preview = policy_preview(privatePath="/private/<secret>")
        status = delegation(hold=True, policyReviewAvailable=True, policyReview=preview)
        control = SimpleNamespace(refresh=lambda: False, revision=12, status="changed")
        for lang, label, effect in (("ru", "Применить новую политику", "Расписание останется приостановленным"),
                                    ("en", "Apply new policy", "The schedule will remain paused")):
            html = PinnedControl.decorate(control, page(lang, "PAUSED", **status), lang)
            forms = Forms(html)
            self.assertEqual(forms.actions(), ["schedule-release", "schedule-apply-policy"])
            self.assertIn("disabled", forms.forms[0]["buttons"][0])
            self.assertNotIn("disabled", forms.forms[1]["buttons"][0])
            self.check_form(html, lang, "schedule-apply-policy", approval=preview["approval"])
            self.assertEqual(html.count(preview["approval"]), 1)
            for item in (label, effect, "2024-01-02 00:00:00 UTC", preview["previousDigest"],
                         preview["configurationDigest"], "<dd>12</dd>", "<dd>19</dd>", "<dd>9</dd>"):
                self.assertIn(item, html)
            for private in ("/private/", "secret", preview["operationId"], preview["orderDigest"]):
                self.assertNotIn(private, html)

    def test_policy_pending_hides_release_review_and_apply(self):
        for lang, message in (("ru", "Источник сверяет результат смены политики"),
                              ("en", "The source is checking the policy change")):
            for preview in (None, policy_preview()):
                status = delegation(hold=True, policyPending=True, policyReviewAvailable=True, policyReview=preview)
                html = page(lang, "BLOCKED", **status)
                self.assertIn(message, html)
                self.assertEqual(Forms(html).actions(), [])
                self.assertNotIn("data-schedule-policy", html)
                self.assertNotIn("c" * 64, html)

    def test_policy_review_rejects_stale_context_and_invalid_preview(self):
        status = delegation(hold=True, policyReviewAvailable=True, policyReview=policy_preview())
        for phase, changes in (("PAUSED", dict(policyReviewAvailable=False)), ("PAUSED", dict(hold=False)),
                               ("PAUSED", dict(delegated=False)), ("PAUSED", dict(authority="")),
                               ("PAUSED", dict(pending=True)), ("RUNNING", dict(enabled=False)), ("READY", {})):
            html = page("en", phase, **{**status, **changes})
            self.assertNotIn("data-schedule-policy", html)
            self.assertNotIn("c" * 64, html)
        for changes in (dict(approval='"><script>'), dict(previousDigest="<script>"), dict(configurationRevision=12),
                        dict(configurationDigest="a" * 64), dict(revision=7), dict(expiresUnix=True)):
            html = page("en", "PAUSED", **dict(status, policyReview=policy_preview(**changes)))
            self.assertIn("The policy review could not be verified", html)
            self.assertEqual(Forms(html).actions(), ["schedule-release"])
            self.assertNotIn('name="approval"', html)
            self.assertNotIn("<script>", html)

    def test_policy_mismatch_preserves_local_hold_and_escapes_service_id(self):
        control = SimpleNamespace(refresh=lambda: False, revision=3, status="changed")
        for lang in ("ru", "en"):
            for held in (True, False):
                html = page(lang, "BLOCKED", **delegation(hold=held, blocked=True, authority="<script>"))
                self.assertIn("&lt;script&gt;", html)
                self.assertNotIn("<script>", html)
                form, = Forms(PinnedControl.decorate(control, html, lang)).forms
                self.assertEqual("disabled" in form["buttons"][0], held)
            html = page(lang, "ABSENT", authority=SERVICE)
            for form in Forms(PinnedControl.decorate(control, html, lang)).forms:
                self.assertIn("disabled", form["buttons"][0])

    def test_policy_mismatch_disables_all_but_pause(self):
        control = SimpleNamespace(refresh=lambda: False, revision=3, status="changed")
        for phase in ("ABSENT", "PAUSED", "READY", "RUNNING", "RETRY_WAIT"):
            html = PinnedControl.decorate(control, page("ru", phase), "ru")
            for form in Forms(html).forms:
                button, = form["buttons"]
                self.assertEqual("disabled" in button, phase in ("ABSENT", "PAUSED"))


if __name__ == "__main__":
    unittest.main()
