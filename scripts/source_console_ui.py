"""Local, server-rendered Outpost source controls."""

from html import escape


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
.confirm { display: flex; align-items: flex-start; gap: .75rem; font-weight: 450; padding: .6rem 0; cursor: pointer }
input[type="checkbox"] { flex: none; width: 1.25rem; height: 1.25rem; margin: .15rem 0 0; accent-color: var(--accent) }
button { background: var(--accent); color: var(--on-accent); font-weight: 700; border: 1px solid transparent; cursor: pointer }
dl > div { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); gap: .8rem; padding: .6rem 0 }
dd { font-weight: 600 }
dl > div + div, li + li { border-top: 1px solid var(--line) }
code { font: .9rem/1.5 ui-monospace, monospace; overflow-wrap: anywhere }
.generation { display: block; color: var(--ink); margin-top: .3rem }
.history { margin-top: 1rem }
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
    return f"{_text(profile['limitBytes'])} {tr('Б', 'B')}"


def _controls(view, token, lang, tr):
    phase = view["phase"]
    fields = ""
    if phase == "UNCONFIGURED":
        if not view["profiles"]:
            return f'<p class="notice" role="alert">{tr("Нет доступных профилей.", "No profiles available.")}</p>'
        action = "configure"
        options = []
        for profile in view["profiles"]:
            selected = " selected" if profile["id"] == view["selected"] else ""
            options.append(
                f'<option value="{_text(profile["id"])}"{selected}>'
                f'{_text(profile["label"])} · {_text(profile["target"])} · {_limit(profile, tr)}</option>'
            )
        fields = f"""
<label for="profile">{tr("Профиль, приёмник и лимит", "Profile, receiver and limit")}</label>
<select id="profile" name="profile" required>
  <option value="">{tr("Выберите профиль", "Choose a profile")}</option>
  {''.join(options)}
</select>"""
        confirm = tr("Подтверждаю выбор профиля и приёмника.", "I confirm the profile and receiver.")
        submit = tr("Настроить источник", "Configure source")
    elif phase in ("READY", "COMPLETE"):
        action = "capture"
        confirm = tr("Подтверждаю отправку новой копии на указанный приёмник.",
                     "I confirm sending a new backup to the listed receiver.")
        submit = tr("Создать резервную копию", "Start backup")
    elif phase == "FAILED" and view["message"] == "RESUME":
        action = "resume"
        confirm = tr("Подтверждаю продолжение прерванного задания.", "I confirm resuming the interrupted job.")
        submit = tr("Продолжить задание", "Resume job")
    else:
        return ""
    return f"""
<form method="post" action="/action">
  <input type="hidden" name="token" value="{_text(token)}">
  <input type="hidden" name="lang" value="{lang}">
  <input type="hidden" name="action" value="{action}">
  {fields}
  <label class="confirm"><input type="checkbox" name="confirm" value="yes" required>{confirm}</label>
  <button type="submit">{submit}</button>
</form>"""


def render(view, token, lang) -> str:
    """Render a snapshot. Only an explicit, confirmed POST requests a change."""
    lang = "ru" if lang == "ru" else "en"

    def tr(ru, en):
        return ru if lang == "ru" else en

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
    warning = phase not in phases or phase in ("BLOCKED", "FAILED")
    badge = "badge warning" if warning else "badge"
    notice = ""
    if message or warning:
        detail = messages.get(message, tr("Проверьте состояние источника.", "Check the source status."))
        code = f' <code>{_text(message)}</code>' if message else ""
        notice = f'<p class="notice" role="alert">{detail}{code}</p>'

    if phase == "COMPLETE":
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
    if view["sequence"] or view["generation"]:
        name = tr("Последнее завершённое поколение", "Last completed generation")
        generation = f'<p>{name} #{_text(view["sequence"])}'
        if view["generation"]:
            generation += f'<code class="generation">{_text(view["generation"])}</code>'
        generation += "</p>"

    profile = next((p for p in view["profiles"] if p["id"] == view["selected"]), None)
    settings = []
    if profile:
        settings.extend([
            (tr("Профиль", "Profile"), _text(profile["label"])),
            (tr("Приёмник", "Receiver"), _text(profile["target"])),
            (tr("Лимит", "Limit"), _limit(profile, tr)),
        ])
    settings.extend([
        (tr("Запуск", "Trigger"), tr("Вручную", "Manual")),
        (tr("Путь источника", "Source path"), tr("Только чтение", "Read only")),
        (tr("Размещение", "Placement"), tr("1 доверенный приёмник", "1 trusted receiver")),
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
      {notice}
      <p>{status}</p>
      {generation}
      {_controls(view, token, lang, tr)}
    </section>
    <section aria-labelledby="settings">
      <h2 id="settings">{tr("Параметры", "Settings")}</h2>
      <dl>{rows}</dl>
    </section>
  </div>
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

    title = tr("Первичная настройка", "Initial setup")
    tree = _text(view["tree"])
    receiver = _text(view["receiver"])
    target = _text(view["target"])
    maximum = _text(view["maxMiB"])
    default = _text(min(64, view["maxMiB"]))
    body = f"""
  <div class="heading">
    <h1>{title}</h1>
    <span class="badge">{tr("Ручной запуск", "Manual backup")}</span>
  </div>
  <div class="grid">
    <section aria-labelledby="job">
      <h2 id="job">{tr("Задание резервного копирования", "Backup job")}</h2>
      <p>{tr("Выберите разрешённые источник и приёмник. Все поля обязательны.",
             "Choose the approved source and receiver. All fields are required.")}</p>
      <form method="post" action="/setup" autocomplete="off">
        <input type="hidden" name="token" value="{_text(token)}">
        <input type="hidden" name="lang" value="{lang}">
        <label for="label">{tr("Имя задания", "Job name")}</label>
        <input class="field" id="label" name="label" type="text" maxlength="80" required>
        <label for="tree">{tr("Путь источника", "Source path")}</label>
        <select id="tree" name="tree" required>
          <option value="">{tr("Выберите источник", "Choose a source")}</option>
          <option value="{tree}">{tree}</option>
        </select>
        <label for="receiver">{tr("Доверенный приёмник", "Trusted receiver")}</label>
        <select id="receiver" name="receiver" required aria-describedby="receiver-id">
          <option value="">{tr("Выберите приёмник", "Choose a receiver")}</option>
          <option value="{receiver}">{target}</option>
        </select>
        <label for="targetLabel">{tr("Имя приёмника", "Receiver name")}</label>
        <input class="field" id="targetLabel" name="targetLabel" type="text" maxlength="80" required>
        <label for="limit">{tr("Лимит, МиБ", "Limit in MiB")} (1 - {maximum})</label>
        <input class="field" id="limit" name="limit" type="number" min="1" max="{maximum}" step="1" value="{default}" required>
        <label class="confirm"><input type="checkbox" name="confirm" value="yes" required>
          {tr("Подтверждаю создание профиля и записи доступа для выбранного приёмника.",
              "I confirm creating a profile and an access grant for this receiver.")}
        </label>
        <button type="submit">{tr("Создать профиль", "Create profile")}</button>
      </form>
    </section>
    <section aria-labelledby="access">
      <h2 id="access">{tr("Параметры доступа", "Access details")}</h2>
      <p>{tr("Источник доступен только для чтения.", "The source is read-only.")}
         <code class="generation">{tree}</code></p>
      <p>{tr("Адрес приёмника", "Receiver address")}<code class="generation">{target}</code></p>
      <p id="receiver-id">{tr("Идентификатор приёмника", "Receiver ID")}<code class="generation">{receiver}</code></p>
      <p>{tr("Доступ до", "Access expires")} <bdi>{_text(view["expires"])}</bdi></p>
      <h2>{tr("После создания профиля", "After creating the profile")}</h2>
      <p>{tr("На следующем экране выберите профиль и активируйте его. Копирование начнётся только после отдельного запуска.",
             "Select and activate the profile on the next screen. Copying starts only when you start a backup separately.")}</p>
      <p>{tr("Расписание и облачные хранилища не используются.", "No schedule or cloud storage is used.")}</p>
    </section>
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
