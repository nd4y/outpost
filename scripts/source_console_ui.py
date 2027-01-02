"""Local, server-rendered Outpost source controls."""

from datetime import datetime, timezone
from html import escape
import re


STYLE = """
:root {
  color-scheme: light dark;
  --bg: #f2f5f7; --paper: white; --ink: #132d40; --muted: #4a6374;
  --line: #d3dfe4; --accent: #006858; --on-accent: white; --tint: #e0f3ed;
  --warn: #7d390d; --warn-bg: #fff2db; --focus: #1a62cb;
  font: 100%/1.55 system-ui, sans-serif;
  background: var(--bg); color: var(--ink);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1b25; --paper: #152938; --ink: #eff8fc; --muted: #b7cbd7;
    --line: #385365; --accent: #86e8cf; --on-accent: #072622; --tint: #19443f;
    --warn: #ffda9d; --warn-bg: #462e1c; --focus: #8bc6ff;
  }
}
* { box-sizing: border-box }
body { margin: 0; overflow-wrap: anywhere }
main, header, footer { width: min(68rem, 93%); margin: auto }
header, .heading, nav, .brand, .title { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap }
header, .heading, .title { justify-content: space-between }
header { padding: .9rem 0; border-bottom: 1px solid var(--line) }
.brand { font-size: 1.3rem; font-weight: 750; letter-spacing: -.03em }
.brand::before { content: ""; width: 1.3rem; height: 1.3rem; border: .33rem double var(--accent); border-radius: .4rem }
a { color: var(--accent); text-underline-offset: .22em; font-weight: 600 }
a, button { display: inline-flex; min-height: 2.8rem; align-items: center; justify-content: center }
nav { gap: .15rem }
nav a { min-width: 2.8rem; border-radius: .5rem; text-decoration: none }
nav a[aria-current] { background: var(--tint) }
a:hover, button:hover { text-decoration: underline }
:focus-visible { outline: .2rem solid var(--focus); outline-offset: .2rem }
.heading { margin: 1.45rem 0 1.1rem }
h1, h2, p, dl, dd, ol { margin: 0 }
h1 { font-size: clamp(1.55rem, 4vw, 2.15rem); line-height: 1.16; letter-spacing: -.035em }
h2 { font-size: 1.15rem; line-height: 1.35 }
p, dt, footer { color: var(--muted) }
.grid { display: grid; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 1rem }
section { padding: clamp(1rem, 3vw, 1.55rem); background: var(--paper); border: 1px solid var(--line); border-radius: 1rem }
section > * + *, form > * + * { margin-top: 1rem }
.badge { font-size: .9rem; font-weight: 650; color: var(--accent); background: var(--tint); padding: .3rem .8rem; border-radius: 2rem }
.notice { padding: .85rem 1rem; border-radius: .5rem }
.notice, .warning { background: var(--warn-bg); color: var(--warn) }
label { display: block; font-weight: 600 }
select, button, .field { border-radius: .5rem; font: inherit; max-width: 100%; padding: .65rem .8rem }
select, .field { display: block; width: 100%; color: var(--ink); background: var(--paper); border: 1px solid var(--muted); margin-top: .4rem }
textarea.field { resize: vertical; font-family: ui-monospace, monospace }
#exclusions-help { font-size: .95rem; margin-top: .4rem }
#exclusions-help p + p { margin-top: .4rem }
.paths { margin: 0; padding-inline-start: 1.15rem }
.paths li { display: list-item; padding: .3rem 0 }
.paths code, .review bdi, .generation { white-space: pre-wrap }
.edit button { background: var(--paper); color: var(--accent); border-color: var(--accent) }
.confirm { display: flex; align-items: flex-start; gap: .75rem; font-weight: 450; padding: .6rem 0; cursor: pointer }
input[type="checkbox"] { flex: none; width: 1.25rem; height: 1.25rem; margin: .15rem 0 0; accent-color: var(--accent) }
button { background: var(--accent); color: var(--on-accent); font-weight: 700; border: 1px solid transparent; cursor: pointer }
dl > div { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); gap: .8rem; padding: .6rem 0 }
dd { font-weight: 600 }
dl > div + div, li + li { border-top: 1px solid var(--line) }
code { font: .9rem/1.5 ui-monospace, monospace; overflow-wrap: anywhere }
.generation { display: block; color: var(--ink); margin-top: .3rem }
#manual { margin-bottom: 0; font-size: 1.05rem }
#manual-progress, #manual-read, #schedule-progress, #schedule-read { display: block; width: 100%; accent-color: var(--accent) }
.history, .schedule { margin-top: 1rem }
.schedule .grid { align-items: start; gap: 1.5rem }
.schedule form { min-width: 0 }
.schedule h3 { margin: 0; font-size: 1.05rem }
.schedule .choices { grid-template-columns: repeat(auto-fit, minmax(min(100%, 22rem), 1fr)) }
.schedule .field { max-width: 14rem }
.schedule .hint { margin-top: .35rem; font-size: .95rem }
ol { padding: 0; list-style: none }
li { display: grid; grid-template-columns: 1fr 2fr 5fr; gap: .75rem; padding: .85rem 0; align-items: baseline }
li > * { min-width: 0 }
footer { padding: 1.35rem 0; font-size: .9rem }
@media (max-width: 48rem) {
  .grid, li { grid-template-columns: minmax(0, 1fr) }
  li { gap: .3rem }
  button { width: 100% }
}
@media (max-width: 23rem) {
  dl > div { grid-template-columns: minmax(0, 1fr); gap: .1rem }
}
"""


def _text(value):
    return escape(str(value), quote=True)


def _limit(profile, tr):
    if "limitBytes" not in profile:
        return tr("Неизвестно", "Unknown")
    return f"{_text(profile['limitBytes'])} {tr('Б', 'B')}"


def _export_kind(profile, tr):
    method = profile.get("exportMethod")
    if profile.get("standby", False) is not False or type(method) is not str or not re.fullmatch(r"[a-z0-9._-]{1,64}", method):
        return ""
    # Match capture.PreparedTrust. Only the native Btrfs method attests a filesystem view.
    if method == "btrfs-readonly-snapshot-v1":
        if profile.get("consistency") == "filesystem":
            return tr("Готовый экспорт файловой системы", "Prepared filesystem export")
    elif profile.get("consistency") == "application":
        return tr("Готовый экспорт приложения", "Prepared application export")
    return ""


def _export_hint(tr):
    return tr("Для профилей готового экспорта агент копирует данные по подписанному производителем описанию. "
              "Панель не создаёт снимок.",
              "For prepared exports, the agent copies the data listed in the producer-signed manifest. "
              "The console does not create a snapshot.")


def _standby_profile(profile):
    return profile.get("standby") is True and "exportMethod" not in profile and "consistency" not in profile


def _standby_hint(tr):
    return tr("Для профиля с резервным приёмником требуется одна копия. До этапа ACTIVE агент может "
              "выбрать другой приёмник. Для продолжения цепочки на нём должно быть в точности предыдущее "
              "полное поколение. С этапа ACTIVE перенос невозможен. При повторе задание остаётся у того же приёмника.",
              "A profile with a standby receiver requires one copy. Before ACTIVE, the agent can select "
              "the other receiver. To continue a backup chain, that receiver must have the exact previous "
              "complete generation. From ACTIVE onward, the job cannot move. Retries use the same receiver.")


def _receiver_label(profile, tr):
    if _standby_profile(profile):
        return tr("Основной или резервный приёмник", "Primary or standby receiver")
    if profile.get("standby", False) is not False:
        return tr("Неизвестно", "Unknown")
    return _text(profile["target"])


def _valid_generation(view):
    return (type(view["sequence"]) is int and 0 < view["sequence"] < (1 << 64)
            and type(view["generation"]) is str and re.fullmatch("[0-9a-f]{64}", view["generation"]) is not None)


def _standby_receiver(view, tr):
    receipt = view.get("standbyReceipt")
    if (not _valid_generation(view) or type(receipt) is not dict or set(receipt) != {"role", "generation", "sequence"}
            or type(receipt["role"]) is not str or receipt["role"] not in ("primary", "standby")
            or type(receipt["sequence"]) is not int or receipt["sequence"] != view["sequence"]
            or type(receipt["generation"]) is not str or receipt["generation"] != view["generation"]):
        return ""
    role = receipt["role"]
    holder = (tr("Основной приёмник", "Primary receiver") if role == "primary"
              else tr("Резервный приёмник", "Standby receiver"))
    return f"""
  <section id="standby-receiver" data-receiver-role="{role}" data-generation="{receipt["generation"]}"
           class="history" aria-labelledby="standby-title">
    <h2 id="standby-title">{tr("Кто подтвердил приём поколения", "Confirmed receiver for generation")} #{receipt["sequence"]}</h2>
    <p>{holder}</p>
  </section>"""


def _attempt_label(tr):
    return tr("Лимит времени на одну попытку в минутах", "Time limit per attempt in minutes")


def _attempt_input(action, tr):
    field = f"{action}-attempt"
    hint = tr("Введите целое число от 10 до 1440. Попытка может завершиться раньше. "
              "Лимит не продлевает срок действия полномочий.",
              "Enter a whole number from 10 to 1440. The attempt may end sooner. "
              "This limit does not extend authorization.")
    return f"""
    <label for="{field}">{_attempt_label(tr)}</label>
    <input class="field" id="{field}" name="attemptMinutes" type="number" inputmode="numeric"
           min="10" max="1440" step="1" value="10" aria-describedby="{field}-hint" required>
    <p class="hint" id="{field}-hint">{hint}</p>"""


def _attempt_row(status, tr):
    if "attemptMinutes" not in status:
        return ""
    minutes = status["attemptMinutes"]
    value = str(minutes) if type(minutes) is int and 10 <= minutes <= 1440 else tr("Неизвестно", "Unknown")
    return f"<div><dt>{_attempt_label(tr)}</dt><dd>{value}</dd></div>"


def _exclusions(paths, tr):
    if not paths:
        return tr("Нет. Включено всё дерево источника.", "None. The entire source tree is included.")
    items = "".join(f"<li><bdi><code>{_text(path)}</code></bdi></li>" for path in paths)
    return f'<ul class="paths">{items}</ul>'


def _exclusion_effect(tr, view):
    if "maxEntries" in view:
        return tr("Исключённый каталог пропускается со всем содержимым. Исключение одной жёсткой ссылки "
                  "исключает файл под всеми его именами. При обходе действует выбранный лимит записей.",
                  "Excluding a directory omits its contents. Excluding one hard link omits the file under "
                  "all its names. The selected entry limit applies to the scan.")
    return tr("Каталог исключается из копии вместе со всем содержимым. Если исключить одну жёсткую ссылку, "
              "файл не попадёт в копию ни под одним именем. При сканировании действует лимит в 128 записей, "
              "включая исключённые.",
              "Excluding a directory omits all its contents from the backup. Excluding one hard link omits the file under "
              "all its names. The scan limit is 128 entries, including excluded entries.")


def _controls(view, token, lang, tr, *, attempt_choice=False, prepared=False, standby=False):
    phase = view["phase"]
    fields = ""
    if phase == "UNCONFIGURED":
        if not view["profiles"]:
            return f'<p class="notice" role="alert">{tr("Нет доступных профилей.", "No profiles available.")}</p>'
        action = "configure"
        options = []
        hints = {}
        for profile in view["profiles"]:
            selected = " selected" if profile["id"] == view["selected"] else ""
            kind = _export_kind(profile, tr)
            extra = ""
            if kind:
                extra = f' · {kind} · {_text(profile["exportMethod"])}'
                hints["export-hint"] = _export_hint(tr)
            elif _standby_profile(profile):
                hints["standby-hint"] = _standby_hint(tr)
            options.append(
                f'<option value="{_text(profile["id"])}"{selected}>'
                f'{_text(profile["label"])} · {_receiver_label(profile, tr)} · {_limit(profile, tr)}{extra}</option>'
            )
        described = f' aria-describedby="{" ".join(hints)}"' if hints else ""
        hint = "".join(f'<p id="{name}">{text}</p>' for name, text in hints.items())
        fields = f"""
<label for="profile">{tr("Профиль, приёмник и лимит", "Profile, receiver and limit")}</label>
<select id="profile" name="profile" required{described}>
  <option value="">{tr("Выберите профиль", "Choose a profile")}</option>
  {''.join(options)}
</select>{hint}"""
        confirm = tr("Подтверждаю выбор профиля и приёмника.", "I confirm the profile and receiver.")
        if "standby-hint" in hints:
            confirm = tr("Подтверждаю профиль и его правила выбора приёмника.",
                         "I confirm the profile and its receiver selection rules.")
        submit = tr("Настроить источник", "Configure source")
    elif phase in ("READY", "COMPLETE"):
        action = "capture"
        confirm = tr("Подтверждаю отправку новой копии на указанный приёмник.",
                     "I confirm sending a new backup to the listed receiver.")
        if standby:
            confirm = tr("Подтверждаю отправку одной копии на основной или резервный приёмник.",
                         "I confirm sending one copy to the primary or standby receiver.")
        submit = tr("Создать резервную копию", "Start backup")
    elif phase == "FAILED" and view["message"] == "RESUME":
        action = "resume"
        confirm = tr("Подтверждаю продолжение прерванного задания.", "I confirm resuming the interrupted job.")
        submit = tr("Продолжить задание", "Resume job")
    elif phase == "BLOCKED" and view.get("canRecheck") is True:
        action = "check-capture"
        if prepared or standby:
            confirm = tr("Перечитать состояние источника без запуска копирования. Операция могла ещё не начаться.",
                         "Read the source status again without starting a backup. The operation may not have started.")
        else:
            confirm = tr("Проверить сохранённую операцию без запуска копирования.",
                         "Check the saved operation without starting a backup.")
        submit = tr("Повторить сверку", "Recheck result")
    else:
        return ""
    local = ' data-manual-check' if action == "check-capture" else ""
    if attempt_choice and action in ("capture", "resume"):
        fields = _attempt_input(action, tr)
    return f"""
<form method="post" action="/action">
  <input type="hidden" name="token" value="{_text(token)}">
  <input type="hidden" name="lang" value="{lang}">
  <input type="hidden" name="action" value="{action}">
  {fields}
  <label class="confirm"><input type="checkbox" name="confirm" value="yes" required>{confirm}</label>
  <button type="submit"{local}>{submit}</button>
</form>"""


def _schedule_time(seconds, tr):
    if seconds == 0:
        return tr("Пока нет", "None yet")
    try:
        stamp = datetime.fromtimestamp(seconds, timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return tr("Неизвестно", "Unknown")
    return f'<time datetime="{stamp:%Y-%m-%dT%H:%M:%SZ}">{stamp:%Y-%m-%d %H:%M:%S} UTC</time>'


def _prepared_export(view, profile, tr):
    data = view.get("prepared")
    if (type(data) is not dict or set(data) != {"method", "producerSequence", "snapshotUnix",
                                                "completedUnix", "attestation"}
            or data["attestation"] != "producer-signed" or type(data["method"]) is not str
            or data["method"] != profile["exportMethod"] or not _valid_generation(view)):
        return ""
    number, snapshot, completed = data["producerSequence"], data["snapshotUnix"], data["completedUnix"]
    if (not all(type(n) is int for n in (number, snapshot, completed))
            or not 0 < number < (1 << 64) or not 0 < snapshot <= completed <= datetime.now(timezone.utc).timestamp()):
        return ""
    return f"""
  <section id="prepared-export" class="history" aria-labelledby="prepared-title"
           data-export-sequence="{number}" data-snapshot-unix="{snapshot}">
    <h2 id="prepared-title">{tr("Экспорт с подписью производителя", "Producer-signed export")}</h2>
    <dl>
      <div><dt>{tr("Метод", "Method")}</dt><dd><code>{_text(data["method"])}</code></dd></div>
      <div><dt>{tr("Номер экспорта", "Export number")}</dt><dd>{number}</dd></div>
      <div><dt>{tr("Время снимка", "Snapshot time")}</dt><dd>{_schedule_time(snapshot, tr)}</dd></div>
      <div><dt>{tr("Экспорт завершён", "Export completed")}</dt><dd>{_schedule_time(completed, tr)}</dd></div>
    </dl>
  </section>"""


def _immediate_schedule_permission(schedule, tr):
    label = tr("Немедленный запуск по расписанию центра", "Immediate start by the management service")
    value = (tr("Разрешён", "Allowed") if schedule.get("allowImmediate", False) is True
             else tr("Запрещён", "Disallowed"))
    return label, value


def _schedule_form(schedule, token, lang, tr, *, delegate=False, attempt_choice=False, prepared=False):
    phase = schedule["phase"]
    interval = ""
    start_now = ""
    immediate = ""
    warning = ""
    prefix = "delegate" if delegate else "schedule"
    heading = ""
    if delegate:
        action = "schedule-delegate"
        permission, value = _immediate_schedule_permission(schedule, tr)
        heading = f"""
    <h3 id="delegate">{tr("Управление из центра", "Management service")}</h3>
    <p>{tr("Сверьте идентификатор сервиса с панелью управления.",
           "Match this service ID to the one in the dashboard.")}
      <code class="generation">{_text(schedule["authority"])}</code></p>
    <p>{permission} - {value}.</p>"""
        detail = tr("Сервис сможет включать и приостанавливать копирование только для этого профиля. "
                    "Он не сможет сократить интервал ниже вашего минимума, изменить каталог, приёмник, "
                    "ключи или хранилище либо выполнять команды. Ручной запуск станет недоступен. "
                    "Обычное расписание запускает первое копирование через один интервал после включения.",
                    "This service may enable or pause backups for this profile only. "
                    "It cannot shorten the interval below your minimum, change the folder, receiver, "
                    "keys or storage, or run commands. Manual start will be unavailable. "
                    "With the ordinary schedule, the first backup waits one interval after activation.")
        confirm = tr("Разрешаю указанному сервису управлять расписанием с этим минимальным интервалом.",
                     "I allow this service to manage the schedule with this minimum interval.")
        submit = tr("Разрешить управление расписанием", "Allow schedule management")
    elif _delegated(schedule):
        if schedule["hold"]:
            action = "schedule-release"
            detail = tr("Локальная блокировка включена. После её снятия источник будет ждать новую редакцию "
                        "расписания из центра. Снятие блокировки само по себе не запустит копирование.",
                        "The local hold is active. After release, the source will wait for a new schedule "
                        "revision from the service. Releasing the hold does not start a backup.")
            confirm = tr("Подтверждаю снятие локальной блокировки.", "I confirm releasing the local hold.")
            submit = tr("Снять локальную блокировку", "Release local hold")
        else:
            action = "schedule-hold"
            detail = tr("Локальная блокировка приостанавливает копирование на источнике. "
                        "Она сохранится после перезапуска и при получении нового расписания.",
                        "A local hold pauses backups on this source. It stays in effect across restarts "
                        "and new schedules from the service.")
            confirm = tr("Подтверждаю локальную блокировку копирования.", "I confirm placing a local hold on backups.")
            submit = tr("Заблокировать копирование на источнике", "Place local hold")
    elif phase == "ABSENT":
        action = "schedule-create"
        detail = tr("Расписание будет выключено. Включите его отдельно, когда будете готовы. "
                    "После создания расписания ручной запуск станет недоступен.",
                    "The schedule will be off until you enable it. "
                    "Creating a schedule removes the manual start option.")
        confirm = tr("Создать расписание без запуска копирования.", "Create the schedule without starting a backup.")
        submit = tr("Создать расписание", "Create schedule")
    elif phase == "PAUSED":
        action = "schedule-enable"
        if schedule.get("reconciling"):
            warning = ' class="notice" role="alert"'
            detail = tr("Копия уже записана. После включения агент сначала сверит её с расписанием.",
                        "The backup is already stored. On enable, the agent will reconcile it first.")
        elif schedule["pending"]:
            warning = ' class="notice" role="alert"'
            detail = tr("После включения агент сразу повторит попытку завершить текущее задание. "
                        "Он не будет ждать окончания интервала.",
                        "When enabled, the agent will retry the current job immediately, "
                        "without waiting for the interval.")
        else:
            if prepared:
                detail = tr("По умолчанию агент проверит наличие нового экспорта через указанный интервал после включения.",
                            "By default, the agent will check for a new export one interval after you enable the schedule.")
                request = tr("Проверить наличие нового экспорта сразу после включения расписания.",
                             "Check for a new export as soon as the schedule is enabled.")
            else:
                detail = tr("По умолчанию первое копирование начнётся через указанный интервал после включения.",
                            "By default, the first backup will start one interval after you enable the schedule.")
                request = tr("Запросить первое копирование сразу после включения расписания.",
                             "Request the first backup as soon as the schedule is enabled.")
            start_now = f"""
    <label class="confirm" for="schedule-start-now">
      <input type="checkbox" id="schedule-start-now" name="startNow" value="yes" aria-describedby="schedule-effect">
      {request}
    </label>"""
        confirm = tr("Разрешаю копирование по расписанию.", "I approve scheduled backups.")
        submit = tr("Включить расписание", "Enable schedule")
    else:
        action = "schedule-pause"
        detail = tr("Приостановка прервёт текущее копирование, если оно идёт. "
                    "При следующем включении агент продолжит незавершённое задание.",
                    "Pausing interrupts a backup in progress. The agent will resume the unfinished job "
                    "when you enable the schedule again.")
        confirm = tr("Подтверждаю приостановку расписания.", "I confirm pausing the schedule.")
        submit = tr("Приостановить расписание", "Pause schedule")
    # A policy mismatch blocks start buttons but must leave pause available.
    pause = ' data-schedule-pause' if action in ("schedule-pause", "schedule-hold") else ""
    if action in ("schedule-create", "schedule-enable", "schedule-delegate"):
        minutes = schedule.get("minimumMinutes" if delegate else "intervalMinutes") or 1440
        label = (tr("Минимальный интервал на источнике в минутах", "Local minimum interval in minutes")
                 if delegate else tr("Интервал в минутах", "Interval in minutes"))
        interval = f"""
    <label for="{prefix}-minutes">{label}</label>
    <input class="field" id="{prefix}-minutes" name="intervalMinutes" type="number" inputmode="numeric"
           min="15" max="525600" step="1" value="{_text(minutes)}" aria-describedby="{prefix}-range" required>
    <p class="hint" id="{prefix}-range">{tr("Целое число от 15 до 525600. В сутках 1440 минут.",
                                          "Enter a whole number from 15 to 525600. One day is 1440 minutes.")}</p>"""
    if attempt_choice and action in ("schedule-create", "schedule-delegate"):
        interval += _attempt_input(action, tr)
    if action in ("schedule-delegate", "schedule-release"):
        immediate = f"""
    <label class="confirm" for="{prefix}-allow-immediate">
      <input type="checkbox" id="{prefix}-allow-immediate" name="allowImmediate" value="yes"
             aria-describedby="{prefix}-allow-immediate-help">
      {tr("Разрешаю центру запросить первое копирование сразу после применения нового расписания.",
          "Allow the service to request the first backup as soon as the source applies a new schedule.")}
    </label>
    <p class="hint" id="{prefix}-allow-immediate-help">
      {tr("Без этой отметки агент отклонит новое назначение с немедленным запуском. "
          "При обычном включении первое копирование начнётся через один интервал. Минимальный интервал сохраняется.",
          "Leave this unchecked to refuse new assignments requesting an immediate start. "
          "Ordinary enable requests start the first backup after one interval. The local minimum still applies.")}
    </p>"""
    return f"""
  <form method="post" action="/action" aria-labelledby="{prefix}" autocomplete="off">
    {heading}
    <input type="hidden" name="token" value="{_text(token)}">
    <input type="hidden" name="lang" value="{lang}">
    <input type="hidden" name="action" value="{action}">
    <p id="{prefix}-effect"{warning}>{detail}</p>
    {interval}
    {start_now}
    {immediate}
    <label class="confirm">
      <input type="checkbox" name="confirm" value="yes" aria-describedby="{prefix}-effect" required>
      {confirm}
    </label>
    <button type="submit"{pause}>{submit}</button>
  </form>"""


def _schedule_adoption_form(schedule, token, lang, tr):
    title = tr("Передать управление центру", "Transfer control to the management service")
    service = tr("Сверьте идентификатор с сервисом, которому хотите передать расписание этого профиля.",
                 "Match this ID to the management service you want to use for this profile.")
    minutes = _text(schedule["intervalMinutes"])
    effect = tr(f"История копирования и лимит времени на одну попытку сохранятся. "
                f"Текущий интервал ({minutes} мин.) станет минимумом для центра. "
                "Передача установит локальную блокировку и отключит включение расписания на источнике. "
                "Чтобы возобновить копирование, сначала снимите локальную блокировку, "
                "затем включите расписание новой редакцией в центре.",
                f"Backup history and the time limit per attempt will be preserved. "
                f"The current interval ({minutes} min) becomes the service's minimum. "
                "Transfer places a local hold and disables enabling the schedule from this source. "
                "To resume backups, release the local hold first, then enable the schedule "
                "through a new revision from the management service.")
    confirm = tr("Подтверждаю передачу расписания указанному сервису.",
                 "I confirm transferring the schedule to this management service.")
    return f"""
  <form method="post" action="/action" aria-labelledby="schedule-adopt" autocomplete="off">
    <h3 id="schedule-adopt">{title}</h3>
    <p id="schedule-adopt-service">{service} <code class="generation">{_text(schedule["authority"])}</code></p>
    <p id="schedule-adopt-effect">{effect}</p>
    <input type="hidden" name="token" value="{_text(token)}">
    <input type="hidden" name="lang" value="{lang}">
    <input type="hidden" name="action" value="schedule-adopt">
    <label class="confirm" for="schedule-adopt-confirm">
      <input type="checkbox" id="schedule-adopt-confirm" name="confirm" value="yes"
             aria-describedby="schedule-adopt-service schedule-adopt-effect" required>
      {confirm}
    </label>
    <button type="submit">{title}</button>
  </form>"""


def _delegated(schedule):
    return bool(schedule.get("authority") and schedule.get("delegated"))


def _observation_status(schedule, stats, tr):
    if "observationState" not in schedule:
        return
    labels = {
        "NONE": tr("Доставка пока не подтверждена", "No delivery confirmed yet"),
        "SENDING": tr("Идёт отправка", "Sending"),
        "CURRENT": tr("Центр принял сведения", "Service received the update"),
        "STALE": tr("Доставленные сведения устарели", "Delivered information is stale"),
        "OFFLINE": tr("При отправке не удалось связаться с центром", "Service unreachable during delivery"),
        "UNSUPPORTED": tr("Сервис не поддерживает приём сведений", "Service does not support status updates"),
        "FAILED": tr("Ошибка отправки или проверки ответа", "Delivery or response check failed"),
    }
    state, stamp = schedule["observationState"], schedule.get("observationUnix")
    if (type(state) is not str or state not in labels or type(stamp) is not int
            or not 0 <= stamp <= datetime.now(timezone.utc).timestamp()
            or state in ("CURRENT", "STALE") and not stamp
            or state == "NONE" and stamp):
        state, stamp = None, 0
    message = labels.get(state, tr("Неизвестно", "Unknown"))
    if state in ("STALE", "OFFLINE", "UNSUPPORTED", "FAILED"):
        message = f'<span class="warning">{message}</span>'
    stats.append((tr("Передача состояния расписания в центр", "Schedule status delivery"), message))
    if stamp:
        stats.append((tr("Время последнего принятого наблюдения", "Last accepted observation time"),
                      _schedule_time(stamp, tr)))


def _delegation_status(schedule, stats, tr):
    revision = schedule["assignmentRevision"]
    if not revision:
        receipt = tr("Назначения пока нет", "No assignment yet")
    elif schedule["acknowledged"]:
        receipt = tr("Центр принял квитанцию установки", "Service acknowledged installation")
    elif schedule["hold"]:
        receipt = tr("На источнике действует блокировка. Прежнюю квитанцию установки можно проверить в центре.",
                     "The source is on hold. Check the service for the earlier installation receipt.")
    else:
        receipt = tr("Приём квитанции пока не подтверждён", "Receipt not yet acknowledged")
    stats.extend([
        (tr("Управление расписанием", "Schedule management"), tr("Из центра", "Management service")),
        (tr("Идентификатор сервиса", "Service ID"), f'<code>{_text(schedule["authority"])}</code>'),
        (tr("Минимальный интервал на источнике в минутах", "Local minimum interval in minutes"),
         _text(schedule["minimumMinutes"])),
        _immediate_schedule_permission(schedule, tr),
        (tr("Редакция из центра", "Assigned revision"), _text(revision) if revision else tr("Пока нет", "None yet")),
        (tr("Назначение действует до", "Assignment expires"), _schedule_time(schedule["assignmentUntilUnix"], tr)),
        (tr("Квитанция установки", "Installation receipt"), receipt),
    ])
    adopted_revision = schedule.get("adoptedRevision")
    adopted_floor = schedule.get("adoptedFloor")
    if type(adopted_revision) is int and adopted_revision >= 1:
        stats.append((tr("Локальная редакция до передачи", "Local revision before transfer"), _text(adopted_revision)))
        if type(adopted_floor) is int and adopted_floor >= 0:
            floor = _text(adopted_floor) if adopted_floor else tr("Пока нет", "None yet")
            stats.append((tr("Последняя редакция центра при передаче", "Last service revision seen at transfer"), floor))
    _observation_status(schedule, stats, tr)
    notes = []
    if schedule["offline"]:
        notes.append(tr("Связи с центром нет. Прежнее расписание может действовать до истечения срока назначения. "
                        "Запрос на паузу из центра может задержаться до восстановления связи.",
                        "The service is offline. The previous schedule may run until the assignment expires. "
                        "A pause from the service may be delayed until reconnection."))
    if schedule["blocked"] or schedule["phase"] == "BLOCKED":
        notes.append(tr("Сверьте политику, расписание и состояние источника перед продолжением.",
                        "Check the policy, schedule and source status before continuing."))
    warning = f'<p class="notice" role="alert">{" ".join(notes)}</p>' if notes else ""
    meaning = tr("Квитанция подтверждает только установку расписания. Создание копии проверяется отдельно.",
                 "The receipt confirms schedule installation only. Check backup creation separately.")
    change = tr("Чтобы изменить разрешение на немедленный запуск, включите локальную блокировку и снимите её "
                "с нужным разрешением. Для запуска понадобится новая редакция из центра.",
                "To change permission for an immediate start, place a local hold and then release it "
                "with the desired permission. A new schedule revision from the service is required.")
    return f'{warning}<p>{meaning}</p><p>{change}</p>'


def _policy_change_form(schedule, token, lang, tr):
    review = schedule.get("policyReview")
    details = approval = ""
    if review is None:
        action = "schedule-review-policy"
        title = tr("Проверка новой политики", "Review the new policy")
        detail = tr("Источник запросит из центра политику и приостановленное назначение для проверки. "
                    "На этом шаге они не устанавливаются.",
                    "The source will request the policy and a paused assignment from the service for review. "
                    "This step does not install them.")
        confirm = tr("Подтверждаю запрос политики для проверки.", "I confirm requesting the policy for review.")
        submit = tr("Проверить новую политику", "Check new policy")
    else:
        fingerprints = ("previousDigest", "configurationDigest", "approval")
        revisions = ("previousRevision", "configurationRevision", "revision")
        if not (type(review) is dict and review.get("format") == "outpost-source-policy-review-1"
                and all(type(review.get(k)) is str and re.fullmatch("[0-9a-f]{64}", review[k]) for k in fingerprints)
                and all(type(review.get(k)) is int and 0 < review[k] < (1 << 53) for k in revisions)
                and review["previousRevision"] < review["configurationRevision"]
                and review["previousDigest"] != review["configurationDigest"]
                and review["revision"] > schedule["assignmentRevision"]
                and type(review.get("expiresUnix")) is int and 0 < review["expiresUnix"] <= 253402300799):
            warning = tr("Не удалось проверить сведения о смене политики. Обновите страницу.",
                         "The policy review could not be verified. Refresh the page.")
            return f'<p class="notice" role="alert">{warning}</p>'
        action = "schedule-apply-policy"
        title = tr("Смена политики", "Change policy")
        detail = tr("Перед установкой сверьте обе редакции и отпечатки с владельцем.",
                    "Check both revisions and fingerprints with the owner before installation.")
        confirm = tr("Подтверждаю установку этой политики и приостановленного назначения.",
                     "I confirm installing this policy and the paused assignment.")
        submit = tr("Применить новую политику", "Apply new policy")
        rows = [
            (tr("Текущая редакция политики", "Current policy revision"), _text(review["previousRevision"])),
            (tr("Текущий отпечаток SHA-256", "Current SHA-256 fingerprint"),
             f'<code>{_text(review["previousDigest"])}</code>'),
            (tr("Новая редакция политики", "New policy revision"), _text(review["configurationRevision"])),
            (tr("Новый отпечаток SHA-256", "New SHA-256 fingerprint"),
             f'<code>{_text(review["configurationDigest"])}</code>'),
            (tr("Редакция приостановленного назначения", "Paused assignment revision"), _text(review["revision"])),
            (tr("Новое назначение действует до", "New assignment expires"), _schedule_time(review["expiresUnix"], tr)),
        ]
        details = "<dl>" + "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in rows) + "</dl>"
        approval = f'<input type="hidden" name="approval" value="{_text(review["approval"])}">'
    effect = tr("Расписание останется приостановленным. Изменить приёмник или права доступа здесь нельзя.",
                "The schedule will remain paused. You cannot change the receiver or access rights here.")
    return f"""
  <form method="post" action="/action" aria-labelledby="schedule-policy" autocomplete="off">
    <h3 id="schedule-policy">{title}</h3>
    <input type="hidden" name="token" value="{_text(token)}">
    <input type="hidden" name="lang" value="{_text(lang)}">
    <input type="hidden" name="action" value="{action}">
    {approval}
    {details}
    <p id="schedule-policy-effect">{detail} {effect}</p>
    <label class="confirm">
      <input type="checkbox" name="confirm" value="yes" aria-describedby="schedule-policy-effect" required>
      {confirm}
    </label>
    <button type="submit" data-schedule-policy>{submit}</button>
  </form>"""


def _schedule_card(schedule, token, lang, tr, *, attempt_choice=False, prepared=False, prepared_retry=False):
    labels = {
        "ABSENT": tr("Не создано", "Not created"),
        "PAUSED": tr("Приостановлено", "Paused"),
        "READY": tr("Включено", "Enabled"),
        "RUNNING": tr("Идёт копирование", "Backup in progress"),
        "RETRY_WAIT": tr("Ожидание повтора", "Waiting to retry"),
        "BLOCKED": tr("Заблокировано", "Blocked"),
    }
    phase = schedule["phase"]
    delegated = _delegated(schedule)
    held = delegated and schedule["hold"]
    stopping = phase == "RUNNING" and not schedule["enabled"]
    if stopping:
        labels[phase] = tr("Завершается остановка", "Stopping")
    elif phase not in labels or schedule["enabled"] != (phase in ("READY", "RUNNING", "RETRY_WAIT")):
        phase = "BLOCKED"
    if held and phase != "RUNNING":
        labels[phase] = tr("Локальная блокировка", "Local hold")
    elif delegated and phase == "ABSENT":
        labels[phase] = tr("Ожидание расписания", "Waiting for a schedule")
    badge = "badge warning" if held or phase in ("BLOCKED", "RETRY_WAIT") else "badge"
    stats = []
    if phase != "ABSENT":
        if schedule["intervalMinutes"]:
            stats.append((tr("Интервал в минутах", "Interval in minutes"), _text(schedule["intervalMinutes"])))
        stats.append((tr("Последнее завершённое копирование", "Last completed backup"),
                      _schedule_time(schedule["lastCompletedUnix"], tr)))
        if phase in ("READY", "RUNNING", "RETRY_WAIT") and not stopping and not held:
            stats.append((tr("Запуск по расписанию", "Scheduled start"),
                          _schedule_time(schedule["nextUnix"], tr)))
            if phase == "RETRY_WAIT" or schedule["retryUnix"]:
                stats.append((tr("Следующая попытка", "Next retry"), _schedule_time(schedule["retryUnix"], tr)))
        stats.extend([
            (tr("Число попыток", "Attempts"), _text(schedule["attempts"])),
            (tr("Редакция расписания", "Schedule revision"), _text(schedule["revision"])),
        ])
    if schedule["errorCode"]:
        stats.append((tr("Код ошибки", "Error code"), f'<code>{_text(schedule["errorCode"])}</code>'))
        if schedule["errorCode"] == "REQUIRED_FILE_METADATA":
            stats.append((tr("Экспорт", "Export"), tr(
                "Копия не завершена. Обязательные метаданные файла недоступны или изменились.",
                "Backup incomplete. Required file metadata is unavailable or has changed.")))
    info = _delegation_status(schedule, stats, tr) if delegated else ""
    rows = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in stats)
    if phase != "ABSENT" or delegated:
        rows += _attempt_row(schedule, tr)
    if held and schedule.get("policyPending"):
        detail = tr("Источник сверяет результат смены политики. Обновите страницу перед продолжением.",
                    "The source is checking the policy change. Refresh the page before continuing.")
        controls = f'<p class="notice" role="status">{detail}</p>'
    elif delegated:
        controls = _schedule_form(schedule, token, lang, tr)
    elif phase == "BLOCKED":
        text = tr("Сверьте расписание и состояние источника перед продолжением.",
                  "Check the schedule against the source status before continuing.")
        controls = f'<p class="notice" role="alert">{text}</p>'
    elif stopping:
        text = tr("Дождитесь остановки задания и обновите состояние. Затем расписание можно будет включить снова.",
                  "Wait for the job to stop and refresh the status. You can then enable the schedule again.")
        controls = f'<p>{text}</p>'
    else:
        controls = _schedule_form(schedule, token, lang, tr, attempt_choice=attempt_choice, prepared=prepared)
        if phase == "ABSENT" and re.fullmatch("[0-9a-f]{64}", str(schedule.get("authority", ""))):
            local = tr("Локальное расписание", "Local schedule")
            remote = _schedule_form(schedule, token, lang, tr, delegate=True, attempt_choice=attempt_choice)
            controls = f'<div class="grid choices"><div><h3>{local}</h3>{controls}</div>{remote}</div>'
    authority = schedule.get("authority")
    if (phase == "PAUSED" and schedule.get("adoptionAvailable") is True
            and not any(schedule.get(k) for k in ("pending", "reconciling", "enabled", "delegated", "errorCode"))
            and type(authority) is str and re.fullmatch("[0-9a-f]{64}", authority)):
        local = tr("Локальное расписание", "Local schedule")
        adoption = _schedule_adoption_form(schedule, token, lang, tr)
        content = f'<dl>{rows}</dl><div class="grid choices"><div><h3>{local}</h3>{controls}</div>{adoption}</div>'
    else:
        content = f'<div class="grid"><dl>{rows}</dl>{controls}</div>' if rows else controls
    if phase == "RUNNING" and "progress" in schedule:
        progress = schedule["progress"]
        content += _capture_measurements(progress if type(progress) is dict else {}, tr, scheduled=True)
    if (held and schedule.get("policyReviewAvailable") is True and not schedule.get("policyPending")
            and schedule["phase"] in ("PAUSED", "BLOCKED") and not schedule["enabled"] and not schedule["pending"]):
        content += _policy_change_form(schedule, token, lang, tr)
    if prepared:
        hint = tr("Экспорт готовит сам производитель. Расписание резервного копирования его не запускает.",
                  "The producer prepares exports independently. The backup schedule does not start the producer.")
        info += f"<p>{hint}</p>"
    if prepared_retry:
        outcome = tr("Производитель не выпустил новый подтверждённый экспорт. Новая резервная копия не создана.",
                     "The producer has not published a new verified export. No new backup was created.")
        info += f'<p class="notice" role="status">{outcome}</p>'
    return f"""
  <section class="schedule" aria-labelledby="schedule">
    <div class="title">
      <h2 id="schedule">{tr("Расписание резервного копирования", "Backup schedule")}</h2>
      <span class="{badge}" role="status">{labels[phase]}</span>
    </div>
    {info}
    {content}
  </section>"""


def _capture_measurements(sample, tr, *, scheduled=False):
    stages = {
        "STARTING": tr("Подготовка к запуску", "Starting"),
        "PLANNED": tr("План составлен", "Plan ready"),
        "CAPTURING": tr("Обработка файлов", "Processing files"),
        "SEALED": tr("Каталог поколения сформирован", "Generation catalog sealed"),
        "WAITING_COPIES": tr("Ожидание копий", "Waiting for copies"),
        "CHECKPOINTED": tr("Контрольная точка сохранена", "Checkpoint saved"),
        "RELEASING": tr("Завершение работы с источником", "Releasing the source"),
        "RELEASED": tr("Источник освобождён", "Source released"),
        "ACKNOWLEDGING": tr("Сверка с приёмником", "Confirming receipt with the receiver"),
        "COMPLETE": tr("Агент закончил обработку", "Agent finished processing"),
        "VERIFYING": tr("Проверка результата", "Verifying the result"),
    }
    unknown = tr("Неизвестно", "Unknown")
    prefix = "schedule" if scheduled else "manual"
    title = tr("Ход текущей попытки", "Current attempt progress") if scheduled else tr("Ручное копирование", "Manual backup")
    phase = sample.get("phase")
    stage = stages.get(phase, unknown) if type(phase) is str else unknown
    elapsed = sample.get("elapsedSeconds")
    duration = f"{elapsed} {tr('с', 's')}" if type(elapsed) is int and elapsed >= 0 else unknown
    observed = sample.get("observedUnix")
    done, total = sample.get("completedFiles"), sample.get("totalFiles")
    read, size = sample.get("currentFileBytes"), sample.get("currentFileSize")
    if scheduled:
        # A new attempt or a readback must never display a previous sample.
        if not (type(phase) is str and phase in stages and phase not in ("STARTING", "VERIFYING")
                and type(observed) is int and 0 < observed <= datetime.now(timezone.utc).timestamp()
                and type(done) is int and type(total) is int and 1 <= total <= 4096 and 0 <= done <= total
                and (phase == "CAPTURING" or done == (0 if phase == "PLANNED" else total))):
            done = total = observed = None
        if done is None or done == total:
            read = size = None
    stamp = _schedule_time(observed, tr) if type(observed) is int and observed > 0 else unknown
    entries = unknown
    if type(done) is int and type(total) is int and 0 <= done <= total:
        entries = tr(f"{done} из {total}", f"{done} of {total}")
        if total:
            entries += (f'<progress id="{prefix}-progress" aria-labelledby="{prefix}-files" '
                        f'value="{done}" max="{total}"></progress>')
    elif type(done) is int and done >= 0 and total is None:
        entries = str(done)
    elif type(total) is int and total > 0 and done is None:
        entries = tr(f"Неизвестно (по плану {total})", f"Unknown ({total} planned)")

    current = ""
    if (phase == "CAPTURING" and type(read) is int and type(size) is int
            and 0 < read <= size <= 128 << 30):
        label = tr("Прочитано байтов из текущего файла", "Bytes read from the current file")
        count = tr(f"{read} из {size}", f"{read} of {size}")
        note = ""
        if read == size:
            note = tr("Файл прочитан. Приём ещё не подтверждён.",
                      "The entire file has been read. Delivery is still unconfirmed.")
        current = (f'<div><dt id="{prefix}-bytes">{label}</dt><dd>{count}'
                   f'<progress id="{prefix}-read" aria-labelledby="{prefix}-bytes" '
                   f'value="{read}" max="{size}"></progress>{note}</dd></div>')

    heading = "schedule-attempt" if scheduled else "manual"
    return f"""
      <h3 id="{heading}">{title}</h3>
      <dl>
        <div><dt>{tr("Этап", "Stage")}</dt><dd>{stage}</dd></div>
        <div><dt>{tr("Прошло времени", "Elapsed time")}</dt><dd>{duration}</dd></div>
        {_attempt_row(sample, tr) if not scheduled else ""}
        <div><dt id="{prefix}-files">{tr("Обработано записей", "Entries processed")}</dt><dd>{entries}</dd></div>
        {current}
        <div><dt>{tr("Последний замер", "Last measurement")}</dt><dd>{stamp}</dd></div>
      </dl>
      <p>{tr("Счётчик включает каталоги. Жёсткие ссылки на один файл считаются одной записью.",
             "The count includes directories. Hard links to the same file count as one entry.")}</p>"""


def _manual_progress(manual, token, lang, tr):
    outcome = tr("Пока идёт сверка, задание может завершиться.",
                 "The job may finish while the result is being checked.")
    if manual.get("pauseRequested") is True:
        controls = f'<p class="notice" role="status">{tr("Пауза запрошена.", "Pause requested.")} {outcome}</p>'
    elif manual.get("canPause") is True and manual.get("pauseRequested") is False:
        # Like schedule pause, this local stop must remain available when a
        # policy mismatch prevents the console from starting a new backup.
        controls = f"""
      <form method="post" action="/action" aria-labelledby="manual" autocomplete="off">
        <input type="hidden" name="token" value="{_text(token)}">
        <input type="hidden" name="lang" value="{lang}">
        <input type="hidden" name="action" value="pause-capture">
        <p id="manual-effect">{tr("Пауза касается только этого ручного копирования.",
                                  "Pausing affects only this manual backup.")} {outcome}</p>
        <label class="confirm">
          <input type="checkbox" name="confirm" value="yes" aria-describedby="manual-effect" required>
          {tr("Подтверждаю приостановку этого задания.", "I confirm pausing this job.")}
        </label>
        <button type="submit" data-manual-pause>{tr("Приостановить копирование", "Pause backup")}</button>
      </form>"""
    else:
        controls = f'<p>{tr("На этом этапе пауза недоступна.", "Pausing is unavailable at this stage.")}</p>'
    return _capture_measurements(manual, tr) + controls


def _expired_page(view, lang, tr):
    """Render only the selected source's local evidence, without passing a form token."""
    status = view["expiredStatus"]
    options = {
        "IDLE": ("RENEW_AUTHORITY", tr("Заданий нет", "No pending job")),
        "COMPLETE": ("RENEW_AUTHORITY", tr("Последнее задание завершено", "Last job completed")),
        "PREPARING": ("RETIRE_UNSTARTED", tr("Задание осталось на этапе подготовки", "Job left in preparation")),
        "ACTIVE": ("RECONCILE_RECEIVER", tr("Результат задания требует сверки", "Job outcome needs reconciliation")),
    }
    matches = [p for p in view["profiles"] if p["id"] == view["selected"]]
    if type(status) is not dict:
        status = {}
    phase = status.get("phase")
    sequence = status.get("sequence")
    expires = status.get("expiresUnix")

    def digest(key):
        return type(status.get(key)) is str and re.fullmatch("[0-9a-f]{64}", status[key])

    if not (view["selected"] and len(matches) == 1 and status.get("format") == "outpost-source-expired-status-1"
            and digest("profile") and digest("authorityDigest")
            and type(phase) is str and phase in options and status.get("action") == options[phase][0]
            and type(expires) is int and 0 < expires <= datetime.now(timezone.utc).timestamp()
            and type(sequence) is int and 0 <= sequence < (1 << 64)
            and (phase != "IDLE" or sequence == 0) and (phase != "COMPLETE" or sequence > 0)
            and (phase not in ("PREPARING", "ACTIVE") or sequence < (1 << 64) - 1)
            and (digest("generation") if sequence else "generation" not in status)):
        title = tr("Состояние источника неизвестно", "Source status unknown")
        notice = tr("Только чтение. Попросите владельца проверить профиль и локальный журнал.",
                    "Read only. Ask the owner to check the profile and local journal.")
        return _page(view, lang, tr, title, f'<h1>{title}</h1><p class="notice" role="alert">{notice}</p>')

    action, description = options[phase]
    if action == "RENEW_AUTHORITY":
        step = tr("До следующего копирования попросите владельца обновить разрешение на приёмнике, затем на источнике.",
                  "Before the next backup, ask the owner to renew authorization on the receiver, then on the source.")
    elif action == "RETIRE_UNSTARTED":
        step = tr("Попросите владельца проверить и подписать снятие этого незапущенного задания. "
                  "После снятия обновите разрешение перед новым копированием.",
                  "Ask the owner to review and sign the retirement of this unstarted job. "
                  "After retirement, renew authorization before starting a new backup.")
    else:
        step = tr("Не повторяйте задание. Попросите владельца разрешить сверку этой операции с приёмником. "
                  "Сохраните журнал и дождитесь результата сверки.",
                  "Do not retry the job. Ask the owner to authorize reconciliation of this operation with the receiver. "
                  "Keep the journal and wait for reconciliation to finish.")
    title = tr("Срок разрешения источника истёк", "Source authorization expired")
    profile, = matches
    latest = tr("В локальном журнале нет завершённых поколений.", "No completed generation in the local journal.")
    if sequence:
        latest = f'#{sequence}<code class="generation">{_text(status["generation"])}</code>'
    rows = [
        (tr("Профиль", "Profile"), f'<bdi>{_text(profile["label"])}</bdi>'),
        (tr("Приёмник", "Receiver"), f'<bdi>{_text(profile["target"])}</bdi>'),
        (tr("Срок истёк", "Expired at"), _schedule_time(expires, tr)),
        (tr("Состояние в журнале источника", "Source journal state"), f"{description} <code>{phase}</code>"),
        (tr("Последнее завершённое поколение по журналу источника", "Last completed generation in the source journal"),
         latest),
    ]
    details = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in rows)
    body = f"""
  <div class="heading"><h1 id="expired-title">{title}</h1></div>
  <section id="expired-source" aria-labelledby="expired-title" data-phase="{phase}" data-action="{action}">
    <p class="notice" role="status">{tr("Только чтение. Запуск и продолжение копирования заблокированы.",
                                       "Read only. Starting and resuming backups are blocked.")}</p>
    <dl>{details}</dl>
    <p>{tr("Текущее состояние приёмника не проверялось.",
           "The receiver's current state has not been checked.")}</p>
    <h2>{tr("Что делать дальше", "Next step")}</h2>
    <p>{step}</p>
    <p>{tr("Владелец может восстановить локальную полную копию автономно с помощью комплекта восстановления.",
           "The owner can restore a complete local copy offline using the recovery kit.")}</p>
  </section>"""
    return _page(view, lang, tr, title, body)


def _renewal_time(seconds, tr):
    # A signed grant can outlive datetime's calendar range. Preserve the exact instant.
    rendered = _schedule_time(seconds, tr)
    if rendered == tr("Неизвестно", "Unknown"):
        return tr(f"Время Unix в секундах (UTC) {seconds}", f"Unix time in seconds (UTC) {seconds}")
    return rendered


def _valid_renewal_mode(review, profile, now):
    extra = {"previousPolicy", "policy", "policyRevision", "policyExpiresUnix", "schedule"}
    if review.get("format") == "outpost-source-renewal-review-1":
        return extra.isdisjoint(review)
    if review.get("format") != "outpost-source-schedule-renewal-review-1":
        return False

    # A review contains the exact signed local configuration, not the live
    # status projection. A disabled delegated or relay schedule is ineligible.
    fields = {"format", "profile", "anchorDigest", "currentDigest", "currentRevision", "currentExpiresUnix",
              "candidateDigest", "candidateRevision", "candidateNotBefore", "candidateExpiresUnix", "phase",
              "sequence", "applied", "approval"} | extra
    if review["sequence"]:
        fields.add("generation")
    if set(review) != fields:
        return False
    from source_console_agent import validate_schedule_config
    try:
        config = validate_schedule_config(review["schedule"])
    except (KeyError, TypeError, ValueError):
        return False
    limit = profile.get("limitBytes")
    return (config["enabled"] is False and "assignmentService" not in config
            and (config["attemptSeconds"] == 600 or type(limit) is int and limit > 64 << 20)
            and all(type(review[k]) is str and re.fullmatch("[0-9a-f]{64}", review[k])
                    for k in ("previousPolicy", "policy"))
            and review["previousPolicy"] != review["policy"]
            and type(review["policyRevision"]) is int
            and review["candidateRevision"] <= review["policyRevision"] < (1 << 53)
            and type(review["policyExpiresUnix"]) is int
            and now < review["policyExpiresUnix"] <= review["candidateExpiresUnix"])


def _renewal_page(view, token, lang, tr):
    """Keep the review separate from every capture, schedule and setup control."""
    review = view["renewal"]
    matches = [p for p in view["profiles"] if p["id"] == view["selected"]]
    if type(review) is not dict:
        review = {}
    phase = review.get("phase")
    sequence = review.get("sequence")
    now = datetime.now(timezone.utc).timestamp()

    def digest(value):
        return type(value) is str and re.fullmatch("[0-9a-f]{64}", value)

    if not ("expiredStatus" not in view and view["selected"] and len(matches) == 1 and digest(token)
            and review.get("applied") is False
            and all(digest(review.get(k)) for k in ("profile", "anchorDigest", "currentDigest",
                                                    "candidateDigest", "approval"))
            and review["candidateDigest"] not in (review["anchorDigest"], review["currentDigest"])
            and type(sequence) is int and 0 <= sequence < (1 << 64)
            and ((phase == "IDLE" and sequence == 0 and "generation" not in review)
                 or (phase == "COMPLETE" and sequence > 0 and digest(review.get("generation"))))
            and type(review.get("currentRevision")) is int and type(review.get("candidateRevision")) is int
            and 0 < review["currentRevision"] < review["candidateRevision"] < (1 << 64)
            and all(type(review.get(k)) is int for k in ("currentExpiresUnix", "candidateNotBefore",
                                                        "candidateExpiresUnix"))
            and 0 < review["currentExpiresUnix"] < review["candidateExpiresUnix"] <= (1 << 40)
            and 0 < review["candidateNotBefore"] <= now < review["candidateExpiresUnix"]
            and _valid_renewal_mode(review, matches[0], now)):
        title = tr("Продление недоступно", "Renewal unavailable")
        notice = tr("Не удалось проверить предложение. Сверьте профиль и разрешение с владельцем.",
                    "The proposal could not be verified. Check the profile and authorization with the owner.")
        return _page(view, lang, tr, title, f'<h1>{title}</h1><p id="renewal-unavailable" role="alert">{notice}</p>')

    profile, = matches
    title = tr("Продление разрешения источника", "Renew source authorization")
    rows = [
        (tr("Профиль", "Profile"), f'<bdi>{_text(profile["label"])}</bdi>'),
        (tr("Приёмник", "Receiver"), f'<bdi>{_text(profile["target"])}</bdi>'),
        (tr("Прежняя редакция", "Previous revision"), str(review["currentRevision"])),
        (tr("Конец прежнего срока", "Previous expiry"), _renewal_time(review["currentExpiresUnix"], tr)),
        (tr("Предложенная редакция", "Proposed revision"), str(review["candidateRevision"])),
        (tr("Начало нового срока", "Proposed start"), _renewal_time(review["candidateNotBefore"], tr)),
        (tr("Конец нового срока", "Proposed expiry"), _renewal_time(review["candidateExpiresUnix"], tr)),
        (tr("SHA-256 подписанного предложения", "Signed proposal SHA-256"),
         f'<code id="renewal-digest">{_text(review["candidateDigest"])}</code>'),
        (tr("Последний номер в журнале источника", "Last sequence in the source journal"), str(sequence)),
    ]
    if sequence:
        rows.append((tr("Последнее завершённое поколение", "Last completed generation"),
                     f'<code>{_text(review["generation"])}</code>'))
    if "schedule" in review:
        config = review["schedule"]
        rows.extend([
            (tr("Локальное расписание", "Local schedule"),
             f'<span id="renewal-schedule" data-phase="PAUSED">{tr("Приостановлено", "Paused")}</span>'),
            (tr("Интервал в минутах", "Interval in minutes"), str(config["intervalSeconds"] // 60)),
            (tr("SHA-256 прежней политики", "Previous policy SHA-256"),
             f'<code id="renewal-previous-policy">{_text(review["previousPolicy"])}</code>'),
            (tr("SHA-256 новой политики", "New policy SHA-256"),
             f'<code id="renewal-policy">{_text(review["policy"])}</code>'),
            (tr("Редакция новой политики", "New policy revision"),
             f'<span id="renewal-policy-revision">{review["policyRevision"]}</span>'),
            (tr("Срок новой политики истекает", "New policy expires"),
             f'<span id="renewal-policy-expires">{_renewal_time(review["policyExpiresUnix"], tr)}</span>'),
        ])
        scope = tr("Расписание останется на паузе. Права, лимиты и интервал не изменятся. "
                   "Копирование автоматически не начнётся. После проверки новой политики включите расписание отдельно.",
                   "The schedule will remain paused. Permissions, limits and the interval stay the same. "
                   "No backup will start automatically. After verification, enable the schedule separately.")
        check = tr("Сначала владелец должен обновить разрешение на приёмнике и опубликовать новую политику. "
                   "Сверьте с ним отпечатки разрешения и обеих политик.",
                   "The owner must first update the receiver authorization and publish the new policy. "
                   "Check the authorization and both policy fingerprints with the owner.")
        confirm = tr("Владелец уже обновил приёмник. "
                     "Подтверждаю замену разрешения и политики на источнике.",
                     "I confirm that the owner has already updated the receiver. "
                     "I agree to replace the authorization and policy on the source.")
    else:
        scope = tr("Новое разрешение позволит продолжить ручное копирование для этого профиля и приёмника. "
                   "Сохранение меняет только разрешение на источнике. Права и лимиты останутся прежними. "
                   "Копирование автоматически не начнётся.",
                   "The new authorization allows manual backups for this profile and receiver. "
                   "Saving changes only the authorization on the source. Permissions and limits stay the same. "
                   "No backup will start automatically.")
        check = tr("Сначала владелец должен установить это разрешение на приёмнике. "
                   "Сверьте с ним отпечаток подписанного предложения. Панель не подключается к приёмнику.",
                   "The owner must install this authorization on the receiver first. "
                   "Check the signed proposal fingerprint with the owner. This page does not contact the receiver.")
        confirm = tr("Подтверждаю, что владелец уже установил это разрешение на указанном приёмнике.",
                     "I confirm that the owner has already installed this authorization on the listed receiver.")
    if "previousTransition" in view:
        if "schedule" not in review or view["previousTransition"] not in ("installed", "unchanged"):
            raise ValueError("invalid prior renewal")
        if view["previousTransition"] == "installed":
            message = tr("Агент успел записать предыдущее продление. Срок этой политики уже истёк.",
                         "The agent installed the previous renewal. That policy has expired.")
        else:
            message = tr("Агент не применил предыдущее продление до истечения его срока.",
                         "The previous renewal expired before the agent applied it.")
        check = message + tr(" Для новой пары требуется отдельное подтверждение. ",
                             " The new pair needs separate confirmation. ") + check
    details = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in rows)
    body = f"""
  <div class="heading"><h1 id="renewal-title">{title}</h1></div>
  <section id="renewal-review" aria-labelledby="renewal-title" data-phase="{phase}">
    <p id="renewal-scope">{scope}</p>
    <dl>{details}</dl>
    <p id="renewal-check" class="notice">{check}</p>
    <form id="renewal-form" method="post" action="/action" aria-labelledby="renewal-title" autocomplete="off">
      <input type="hidden" name="token" value="{_text(token)}">
      <input type="hidden" name="action" value="renewal-apply">
      <input type="hidden" name="approval" value="{_text(review["approval"])}">
      <input type="hidden" name="lang" value="{lang}">
      <label class="confirm" for="receiver-ready">
        <input type="checkbox" id="receiver-ready" name="receiverReady" value="yes"
               aria-describedby="renewal-check renewal-scope" required>
        {confirm}
      </label>
      <button id="renewal-apply" type="submit">{tr("Сохранить на источнике", "Save on source")}</button>
    </form>
  </section>"""
    return _page(view, lang, tr, title, body)


def _renewed_notice(info, tr):
    if not (type(info) is dict and type(info.get("revision")) is int and 0 < info["revision"] < (1 << 64)
            and type(info.get("expiresUnix")) is int and 0 < info["expiresUnix"] <= (1 << 40)):
        return ""
    revision = info["revision"]
    message = tr(f"На источнике установлено разрешение редакции {revision}. Срок истекает",
                 f"Authorization revision {revision} is installed on the source. It expires on")
    return f'<p id="renewed-source" role="status">{message} {_renewal_time(info["expiresUnix"], tr)}</p>'


def render(view, token, lang) -> str:
    """Render a snapshot. Only an explicit, confirmed POST requests a change."""
    lang = "ru" if lang == "ru" else "en"

    def tr(ru, en):
        return ru if lang == "ru" else en

    if "renewal" in view:
        return _renewal_page(view, token, lang, tr)
    if "expiredStatus" in view:
        return _expired_page(view, lang, tr)

    phases = {
        "UNCONFIGURED": tr("Не настроено", "Not configured"),
        "READY": tr("Готово к запуску", "Ready"),
        "RUNNING": tr("Выполняется", "Running"),
        "COMPLETE": tr("Завершено", "Complete"),
        "BLOCKED": tr("Заблокировано", "Blocked"),
        "FAILED": tr("Ошибка", "Failed"),
    }
    messages = {
        "RESUME": tr("Задание прервано. Проверьте параметры и подтвердите продолжение.",
                     "The job was interrupted. Check the settings and confirm to resume."),
        "CHECK_SOURCE": tr("Требуется ручная сверка состояния источника и приёмника.",
                           "Check the source and receiver status manually before continuing."),
        "BUSY": tr("Источник занят. Обновите состояние позже.", "Source busy. Refresh the status later."),
        "PLAN_CHANGED": tr("План изменился. Обновите страницу и заново проверьте параметры.",
                           "The plan changed. Refresh and review the settings again."),
    }
    phase = view["phase"]
    message = view["message"]
    manual = view.get("manual") if phase == "RUNNING" else None
    schedule = view.get("schedule") if manual is None else None
    running_schedule = schedule is not None and schedule["phase"] == "RUNNING"
    if running_schedule and phase in ("READY", "COMPLETE"):
        # The source head can still describe the last confirmed generation.
        phase = "RUNNING"
    matches = [p for p in view["profiles"] if p["id"] == view["selected"]]
    profile = matches[0] if matches else None
    selected = bool(view["selected"]) and len(matches) == 1
    kind = _export_kind(profile, tr) if selected else ""
    local_prepared = (bool(kind) and len(view["profiles"]) == 1 and schedule is not None
                      and not schedule.get("authority") and not schedule.get("delegated"))
    prepared_retry = (local_prepared and schedule["phase"] == "RETRY_WAIT" and schedule["enabled"] is True
                      and schedule["errorCode"] == "EXPORT_NOT_ADVANCED")
    scheduled = schedule is not None and (schedule["phase"] != "ABSENT" or schedule["enabled"] or _delegated(schedule))
    prepared = (_prepared_export(view, profile, tr)
                if kind and (phase == "COMPLETE" or (local_prepared and view["phase"] == "COMPLETE")) else "")
    standby = selected and _standby_profile(profile)
    receiver = _standby_receiver(view, tr) if standby and phase == "COMPLETE" else ""
    if standby and phase in ("READY", "COMPLETE"):
        previous = (tr("Проверена только прежняя копия.", "Only the previous backup was checked.")
                    if phase == "COMPLETE" else tr("Проверено только прежнее состояние источника.",
                                                   "Only the previous source state was checked."))
        messages["RECEIVER_HEAD_CONFIRMED"] = previous + " " + tr(
            "Новая передача не запускалась. Для новой копии отдельно подтвердите запуск.",
            "No new transfer was started. Confirm a new backup separately.")
    if kind and phase in ("READY", "COMPLETE"):
        messages["EXPORT_HEAD_CONFIRMED"] = tr(
            "Панель перечитала прежнее состояние. Новая передача не запускалась.",
            "The console read the previous state again. No new transfer was started.")
        if not scheduled:
            messages["EXPORT_HEAD_CONFIRMED"] += " " + tr(
                "Проверьте подготовленный экспорт и отдельно подтвердите запуск.",
                "Check the prepared export and confirm a new backup separately.")
    if kind and phase == "COMPLETE":
        messages["EXPORT_NOT_ADVANCED"] = tr(
            "Более нового экспорта нет. Новое поколение не создано. Даты снимка и завершения экспорта не изменились.",
            "No newer export is available. No new generation was created. The snapshot and export completion times are unchanged.")
    if scheduled:
        messages["RESUME"] = tr("Проверьте незавершённое задание в расписании.",
                                "Check the unfinished job in the schedule.")
    warning = phase not in phases or phase in ("BLOCKED", "FAILED")
    badge = "badge warning" if warning else "badge"
    notice = ""
    if message or warning:
        detail = messages.get(message, tr("Проверьте состояние источника.", "Check the source status."))
        code = f' <code>{_text(message)}</code>' if message else ""
        notice = f'<p class="notice" role="alert">{detail}{code}</p>'

    if manual is not None or running_schedule:
        status = tr("Даже после обработки всех записей нужно проверить подтверждение приёмника. "
                    "Обновите состояние и дождитесь итогового результата.",
                    "After all entries are processed, the console still needs to verify the receiver's receipt. "
                    "Refresh the status for the final result.")
    elif prepared_retry:
        if phase == "COMPLETE" and _valid_generation(view):
            phases["COMPLETE"] = tr("Предыдущая копия подтверждена", "Previous backup confirmed")
            status = tr("Показано последнее подтверждённое поколение.",
                        "The last confirmed generation is shown.")
        else:
            if phase in ("READY", "COMPLETE"):
                phases[phase] = tr("Ожидание нового экспорта", "Waiting for a new export")
            status = tr("Время следующей попытки указано в расписании.", "See the schedule for the next retry time.")
    elif kind and phase == "COMPLETE" and message == "EXPORT_NOT_ADVANCED":
        status = tr("Показано последнее подтверждённое поколение. Дождитесь следующего экспорта.",
                    "The last confirmed generation is shown. Wait for the next export.")
    elif phase == "COMPLETE" and ((kind and message == "EXPORT_HEAD_CONFIRMED")
                                  or (standby and message == "RECEIVER_HEAD_CONFIRMED")):
        status = tr("Показано последнее подтверждённое поколение.", "The last confirmed generation is shown.")
    elif phase == "COMPLETE":
        status = tr("Приём резервной копии подтверждён.", "The receiver confirmed receipt of the backup.")
    else:
        status = tr("Приём подтверждается только после завершения задания.",
                    "Receipt is only confirmed when the job is complete.")
        if phase == "UNCONFIGURED":
            status = tr("Настройте источник. Копирование запускается отдельно.",
                        "Configure the source first. Starting a backup is a separate step.") + " " + status
        elif phase == "RUNNING":
            status += " " + tr("Чтобы проверить результат, обновите состояние.",
                               "Refresh the status to check the result.")

    generation = ""
    if (view["sequence"] or view["generation"]) and (not standby or _valid_generation(view)):
        name = tr("Последнее завершённое поколение", "Last completed generation")
        generation = f'<p>{name} #{_text(view["sequence"])}'
        if view["generation"]:
            generation += f'<code class="generation">{_text(view["generation"])}</code>'
        generation += "</p>"

    limit = profile.get("limitBytes") if profile and view["selected"] else None
    attempt_choice = type(limit) is int and limit > (64 << 20)
    settings = []
    if profile:
        settings.extend([
            (tr("Профиль", "Profile"), _text(profile["label"])),
            (tr("Приёмник", "Receiver"), _receiver_label(profile, tr)),
            (tr("Лимит", "Limit"), _limit(profile, tr)),
        ])
        if kind:
            settings.append((kind, f'<code>{_text(profile["exportMethod"])}</code>'))
            if profile.get("requiredMetadata") is True:
                settings.append((tr("Метаданные файлов", "File metadata"), tr(
                    "Обязательны. При потере атрибута или расхождении с подписанным экспортом копия останется незавершённой.",
                    "Required. The backup stays incomplete if an attribute is lost or metadata differs from the signed export.")))
        elif profile.get("standby", False) is not False:
            rules = profile.get("exclusions", ())
            if isinstance(rules, (list, tuple)):
                settings.append((tr("Число исключений", "Exclusion count"), len(rules)))
        elif "exportMethod" not in profile and profile.get("consistency", "best-effort") == "best-effort":
            settings.append((tr("Исключения", "Exclusions"), _exclusions(profile.get("exclusions"), tr)))
    placement = tr("Одна обязательная копия", "One required copy") if standby else tr("1 доверенный приёмник", "1 trusted receiver")
    settings.extend([
        (tr("Запуск", "Trigger"), tr("По расписанию", "Scheduled") if scheduled else tr("Вручную", "Manual")),
        (tr("Путь источника", "Source path"), tr("Только чтение", "Read only")),
        (tr("Размещение", "Placement"), placement),
        (tr("Облако", "Cloud storage"), tr("Не используется", "Not used")),
    ])
    rows = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in settings)
    entries = "".join(
        f'<li><strong>#{_text(item["sequence"])}</strong><span>{_text(item["when"])}</span>'
        f'<code>{_text(item["generation"])}</code></li>' for item in view["history"]
    )
    history = f'<ol role="list">{entries}</ol>' if entries else (
        f'<p>{tr("История пока пуста.", "No history yet.")}</p>'
    )
    title = tr("Резервное копирование", "Source backup")
    controls = "" if scheduled or manual is not None else _controls(
        view, token, lang, tr, attempt_choice=attempt_choice, prepared=bool(kind), standby=standby)
    hint = f'<p>{_export_hint(tr)}</p>' if kind else ""
    if standby:
        hint = f'<p>{_standby_hint(tr)}</p>'
    body = f"""
  <div class="heading">
    <h1>{title}</h1>
    <a href="/?lang={lang}">{tr("Обновить состояние", "Refresh status")}</a>
  </div>
  <div class="grid">
    <section aria-labelledby="source">
      <div class="title">
        <h2 id="source">{tr("Локальный источник", "Local source")}</h2>
        <span class="{badge}" role="status">{phases.get(phase, tr("Неизвестно", "Unknown"))}</span>
      </div>
      {_renewed_notice(view.get("renewed"), tr)}
      {notice}
      <p>{status}</p>
      {generation}
      {_manual_progress(manual, token, lang, tr) if manual is not None else ""}
      {controls}
    </section>
    <section aria-labelledby="settings">
      <h2 id="settings">{tr("Параметры", "Settings")}</h2>
      <dl>{rows}</dl>{hint}
    </section>
  </div>{prepared}{receiver}
  {_schedule_card(schedule, token, lang, tr, attempt_choice=attempt_choice, prepared=local_prepared,
                  prepared_retry=prepared_retry) if schedule is not None else ""}
  <section class="history" aria-labelledby="history">
    <h2 id="history">{tr("История поколений", "Generation history")}</h2>
    {history}
  </section>"""
    return _page(view, lang, tr, title, body)


def render_setup(view, token, lang) -> str:
    """Offer only the source and receiver approved for this installation."""
    lang = "ru" if lang == "ru" else "en"

    def tr(ru, en):
        return ru if lang == "ru" else en

    tree = _text(view["tree"])
    receiver = _text(view["receiver"])
    target = _text(view["target"])
    entries_label = tr("Лимит записей при обходе", "Scan entry limit")
    limits_note = ""
    if "maxEntries" in view:
        limits_note = f"""
      <p id="limits-note">{tr("При обходе учитываются файлы, папки и ссылки, включая исключённые пути. "
                              "Выбранные лимиты не гарантируют, что на приёмнике хватит места.",
                              "The scan counts files, directories and links, including excluded paths. "
                              "The selected limits do not guarantee enough space on the receiver.")}</p>"""
    access = f"""
    <section aria-labelledby="access">
      <h2 id="access">{tr("Параметры доступа", "Access details")}</h2>
      <p>{tr("Источник доступен только для чтения.", "The source is read-only.")}
         <code class="generation">{tree}</code></p>
      <p>{tr("Адрес приёмника", "Receiver address")}<code class="generation">{target}</code></p>
      <p id="receiver-id">{tr("Идентификатор приёмника", "Receiver ID")}<code class="generation">{receiver}</code></p>
      <p>{tr("Доступ до", "Access expires")} <bdi>{_text(view["expires"])}</bdi></p>{limits_note}
      <h2>{tr("После создания профиля", "After creating the profile")}</h2>
      <p>{tr("Выберите профиль и активируйте его. Затем запустите копирование отдельно.",
             "Select and activate the profile. Then start the backup separately.")}</p>
      <p>{tr("Расписание и облачные хранилища не используются.", "No schedule or cloud storage is used.")}</p>
    </section>"""
    hidden = f"""
        <input type="hidden" name="token" value="{_text(token)}">
        <input type="hidden" name="lang" value="{lang}">"""
    review = view.get("review")
    if review is not None:
        title = tr("Проверка параметров", "Review settings")
        entry_review = ""
        if "maxEntries" in view:
            entry_review = f"""
        <div><dt>{entries_label}</dt><dd>{_text(review["entryLimit"])}</dd></div>"""
        body = f"""
  <div class="heading">
    <h1>{title}</h1>
    <span class="badge">{tr("Профиль ещё не создан", "Profile not yet created")}</span>
  </div>
  <div class="grid review">
    <section aria-labelledby="job">
      <h2 id="job">{tr("Задание резервного копирования", "Backup job")}</h2>
      <dl>
        <div><dt>{tr("Имя задания", "Job name")}</dt><dd><bdi>{_text(review["label"])}</bdi></dd></div>
        <div><dt>{tr("Имя приёмника", "Receiver name")}</dt><dd><bdi>{_text(review["targetLabel"])}</bdi></dd></div>
        <div><dt>{tr("Лимит", "Limit")}</dt><dd>{_text(review["limit"])} {tr("МиБ", "MiB")}</dd></div>{entry_review}
        <div><dt>{tr("Исключения", "Exclusions")}</dt><dd>{_exclusions(review["exclusions"], tr)}</dd></div>
      </dl>
      <p>{_exclusion_effect(tr, view)}</p>
      <p>{tr("Проверьте написание и регистр. Мастер не ищет пути на диске. Правила действуют и для будущих файлов.",
             "Check the spelling and case. The wizard does not search the disk. Rules apply to future files too.")}</p>
    </section>
    {access}
  </div>
  <section class="history" aria-labelledby="confirm-title">
    <h2 id="confirm-title">{tr("Подтверждение", "Confirmation")}</h2>
    <p id="setup-effect">{tr("Создание профиля не запускает копирование.",
                             "Creating the profile does not start a backup.")}</p>
    <form method="post" action="/setup" autocomplete="off" class="edit">
      {hidden}
      <input type="hidden" name="action" value="edit">
      <button type="submit">{tr("Изменить параметры", "Edit settings")}</button>
    </form>
    <form method="post" action="/setup" autocomplete="off">
      {hidden}
      <input type="hidden" name="action" value="apply">
      <label class="confirm"><input type="checkbox" name="confirm" value="yes" required aria-describedby="setup-effect">
        {tr("Параметры и исключения верны. Создать профиль с уже выданным разрешением для выбранного приёмника.",
            "I reviewed the settings and exclusions. Create the profile with the existing grant for this receiver.")}
      </label>
      <button type="submit">{tr("Создать профиль", "Create profile")}</button>
    </form>
  </section>"""
        return _page(view, lang, tr, title, body)

    title = tr("Первичная настройка", "Initial setup")
    editing = view.get("editing") or {}
    selected = " selected" if editing else ""
    maximum = _text(view["maxMiB"])
    default = _text(editing.get("limit", min(64, view["maxMiB"])))
    entry_input = ""
    if "maxEntries" in view:
        entries = _text(editing.get("entryLimit", min(128, view["maxEntries"])))
        ceiling = _text(view["maxEntries"])
        entry_input = f"""
        <label for="entryLimit">{entries_label} (1 - {ceiling})</label>
        <input class="field" id="entryLimit" name="entryLimit" type="number" min="1" max="{ceiling}" step="1"
               value="{entries}" required aria-describedby="limits-note">"""
    exclusions = _text("\n".join(editing.get("exclusions", [])))
    body = f"""
  <div class="heading">
    <h1>{title}</h1>
    <span class="badge">{tr("Ручной запуск", "Manual backup")}</span>
  </div>
  <div class="grid">
    <section aria-labelledby="job">
      <h2 id="job">{tr("Задание резервного копирования", "Backup job")}</h2>
      <p>{tr("Выберите разрешённые источник и приёмник. Перед созданием профиля вы сможете проверить параметры.",
             "Choose the approved source and receiver. You can review the settings before creating the profile.")}</p>
      <form method="post" action="/setup" autocomplete="off">
        {hidden}
        <label for="label">{tr("Имя задания", "Job name")}</label>
        <input class="field" id="label" name="label" type="text" maxlength="80" value="{_text(editing.get('label', ''))}" required>
        <label for="tree">{tr("Путь источника", "Source path")}</label>
        <select id="tree" name="tree" required>
          <option value="">{tr("Выберите источник", "Choose a source")}</option>
          <option value="{tree}"{selected}>{tree}</option>
        </select>
        <label for="exclusions">{tr("Исключения (необязательно)", "Exclusions (optional)")}</label>
        <textarea class="field" id="exclusions" name="exclusions" rows="5" aria-describedby="exclusions-help"
                  spellcheck="false" autocapitalize="off" autocorrect="off" wrap="soft">{exclusions}</textarea>
        <div id="exclusions-help">
          <p>{tr("Укажите по одному точному пути относительно выбранного источника в каждой строке. "
                 "Разделяйте части пути знаком /. Регистр важен. Шаблоны не поддерживаются. "
                 "Оставьте поле пустым, чтобы включить всё дерево источника.",
                 "Enter one exact path per line, relative to the selected source. Separate path components with /. "
                 "Paths are case-sensitive. Wildcards are not supported. Leave this blank to include the entire source tree.")}</p>
          <p>{tr("До 32 правил. Каждый путь занимает до 1024 байт UTF-8. Общий лимит с переводами строк - 4096 байт.",
                 "Use up to 32 rules. Each path can use up to 1024 UTF-8 bytes. The total limit is 4096 bytes including line breaks.")}</p>
          <p>{_exclusion_effect(tr, view)}</p>
        </div>
        <label for="receiver">{tr("Доверенный приёмник", "Trusted receiver")}</label>
        <select id="receiver" name="receiver" required aria-describedby="receiver-id">
          <option value="">{tr("Выберите приёмник", "Choose a receiver")}</option>
          <option value="{receiver}"{selected}>{target}</option>
        </select>
        <label for="targetLabel">{tr("Имя приёмника", "Receiver name")}</label>
        <input class="field" id="targetLabel" name="targetLabel" type="text" maxlength="80" value="{_text(editing.get('targetLabel', ''))}" required>
        <label for="limit">{tr("Лимит, МиБ", "Limit in MiB")} (1 - {maximum})</label>
        <input class="field" id="limit" name="limit" type="number" min="1" max="{maximum}" step="1" value="{default}" required>{entry_input}
        <label class="confirm"><input type="checkbox" name="confirm" value="yes" required>
          {tr("Подтверждаю выбор источника и приёмника для проверки.",
              "I confirm the selected source and receiver for review.")}
        </label>
        <button type="submit">{tr("Проверить параметры", "Review settings")}</button>
      </form>
    </section>
    {access}
  </div>"""
    return _page(view, lang, tr, title, body)


def _page(view, lang, tr, title, body):
    return f"""<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="same-origin">
  <title>{title} · Outpost</title>
  <style>{STYLE}</style>
</head>
<body>
<header>
  <div class="brand">Outpost</div>
  <nav aria-label="{tr('Язык', 'Language')}">
    <a lang="ru" href="/?lang=ru" aria-label="Русский"{tr(' aria-current="page"', '')}>RU</a>
    <a lang="en" href="/?lang=en" aria-label="English"{tr('', ' aria-current="page"')}>EN</a>
  </nav>
</header>
<main>{body}
</main>
<footer>{tr("Редакция", "Revision")} <code>{_text(view["revision"])}</code></footer>
</body>
</html>
"""
