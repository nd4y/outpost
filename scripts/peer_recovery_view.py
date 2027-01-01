"""Local, script-free view for owner recovery from a peer or external storage."""

from datetime import datetime, timezone
from html import escape
import re
import unicodedata


ID = re.compile(r"[a-f0-9]{64}")
PAGE_SIZE = 20
MAX_FILE = 128 << 30
TITLES = {
    "READY": ("Получить список версий", "Get the version list"),
    "LISTING": ("Получение списка", "Reading the list"),
    "LISTED": ("Выберите одну версию", "Choose one version"),
    "REVIEW": ("Проверьте выбранную версию", "Review the selected version"),
    "RESTORING": ("Восстановление версии", "Restoring the version"),
    "STOPPED": ("Чтение остановлено", "Read stopped"),
    "VERIFIED": ("Восстановление проверено", "Restore verified"),
    "RELEASING": ("Снятие удержания", "Releasing the hold"),
    "FAILED": ("Операция завершилась ошибкой", "Operation failed"),
    "UNCONFIRMED": ("Результат не подтверждён", "Outcome unconfirmed"),
}
KINDS = {
    "file": ("Файл", "File"),
    "directory": ("Каталог", "Directory"),
    "symlink": ("Символическая ссылка", "Symbolic link"),
}
STYLE = """
*{box-sizing:border-box}
body{margin:0;color:#142d37;background:#f1f5f6;font:1rem/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
header,main{max-width:52rem;margin:auto;padding:1rem}
header,nav,.bar{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem}
header,.bar{justify-content:space-between}
header strong{letter-spacing:.04em}
main{padding-top:0}
section,article,.notice{background:white;border:1px solid #b5c8cd;border-radius:.7rem;padding:1rem;margin:1rem 0}
.notice{color:#523200;background:#fff3d4;border-inline-start:5px solid #915900}
h1,h2,h3,p,dl,ul{margin:0 0 .75rem}
h1{font-size:clamp(1.5rem,5vw,2rem);line-height:1.25}
h2{font-size:1.18rem}h3{font-size:1.05rem}
ul{padding-inline-start:1.25rem}
dl{display:grid;grid-template-columns:minmax(0,1fr);gap:.15rem .75rem}
dt{color:#395764;font-weight:600}dd{margin:0 0 .5rem;min-width:0}
code,bdi{font:1rem/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
a{display:inline-block;color:#064e74;text-underline-offset:.2em;padding-block:.5rem}
button,select{max-width:100%;min-height:2.75rem;padding:.55rem .8rem;font:inherit;border:1px solid #46616c;border-radius:.4rem}
select{display:block;width:100%;background:white;color:inherit}
button{color:white;background:#075e56;font-weight:650;cursor:pointer;white-space:normal;overflow-wrap:anywhere}
button:hover{background:#06423e}
progress{display:block;width:100%;max-width:100%;height:1.3rem;accent-color:#075e56}
label{display:block;margin:.75rem 0;font-weight:550}
input[type=checkbox]{width:1.4rem;height:1.4rem;vertical-align:middle;accent-color:#075e56}
:focus-visible{outline:3px solid #b22f00;outline-offset:3px}
@media(min-width:40rem){dl{grid-template-columns:11rem minmax(0,1fr)}section,article{padding:1.3rem}}
"""


def require(ok):
    if not ok:
        raise ValueError("invalid private recovery view")


def identifier(value):
    require(type(value) is str and ID.fullmatch(value))
    return value


def number(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def invisible(c):
    return unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") or (c != " " and c.isspace())


def display_name(name):
    # Quote literal names and expose formatting characters, including bidi
    # overrides. Raw backslashes cannot occur in a valid recovery name.
    def visible(c):
        if invisible(c):
            return ("\\u%04x" if ord(c) <= 0xffff else "\\U%08x") % ord(c)
        return '\\"' if c == '"' else c

    text = "".join(visible(c) for c in name)
    return f'<bdi dir="ltr">"{escape(text)}"</bdi>'


def check_entry(entry):
    require(type(entry) is dict and set(entry) == {"file", "version", "kind", "size", "names"})
    identifier(entry["file"])
    identifier(entry["version"])
    kind, names = entry["kind"], entry["names"]
    require(type(kind) is str and kind in KINDS)
    size = number(entry["size"], 0, MAX_FILE)
    require(type(names) is list and 1 <= len(names) <= 256)
    if kind != "file":
        require(len(names) == 1 and (size == 0 if kind == "directory" else 1 <= size <= 4095))
    for name in names:
        require(type(name) is str and 0 < len(name) <= 4095 and "\\" not in name and "\0" not in name)
        require(len(name.encode()) <= 4095 and all(
            part not in ("", ".", "..") and len(part.encode()) <= 255 for part in name.split("/")))
    require(len(names) == len(set(names)))


def page(lang, model, token):
    """Render a bounded snapshot. Only the local controller authorizes actions."""
    require(lang in ("ru", "en") and type(model) is dict)

    def tr(ru, en):
        return ru if lang == "ru" else en

    def form(action, fields, label, *, version=None, consent=None):
        require(not pending or action == "release")
        key = model["controlToken"] if action in ("pause", "resume") else token
        hidden = (f'<input type="hidden" name="token" value="{identifier(key)}">'
                  f'<input type="hidden" name="action" value="{action}">')
        if version is not None:
            hidden += f'<input type="hidden" name="version" value="{identifier(version)}">'
        if consent:
            fields += f'<label><input type="checkbox" name="confirm" value="yes" required> {consent}</label>'
        marker = f' id="{action}-read"' if action in ("stop", "pause", "resume") else ""
        return (f'<form{marker} method="post" action="/setup?lang={lang}" autocomplete="off">'
                f'{hidden}{fields}<button type="submit">{label}</button></form>')

    def controls(progress):
        paused = progress["paused"]
        command = progress["transition"]
        require(type(paused) is bool and command in ("", "resume" if paused else "pause"))
        if command:
            if command == "pause":
                marker = "read-pausing"
                detail = tr("Пауза возможна перед следующим блоком. Чтение может завершиться раньше.",
                            "The read can pause before the next block. It may finish first.")
            else:
                marker = "read-resuming"
                detail = tr("Ждём продолжения текущего чтения.", "Waiting for this read to continue.")
            if progress.get("sent") is True:
                notice = tr("Запрос передан. Ждём подтверждения.", "Request sent. Waiting for confirmation.")
                notice = f'<span id="read-command-sent">{notice}</span>'
            else:
                notice = tr("Запрос ожидает отправки.", "Waiting to send the request.")
            return f'<p id="{marker}" role="status">{notice} {detail}</p>'
        if "controlToken" not in model:
            return ""
        if paused:
            notice = tr("Чтение приостановлено. Временные данные и текущая операция сохранены. "
                        "Срок доступа продолжает идти. Продолжите чтение до его истечения.",
                        "Reading paused. Staged data and the current operation are retained. "
                        "Access can still expire. Resume before the deadline.")
            return (f'<p id="read-paused" role="status" class="notice">{notice}</p>'
                    + form("resume", "", tr("Продолжить чтение", "Resume reading")))
        notice = tr("Пауза действует со следующего блока в этом процессе. Срок доступа не увеличится.",
                    "Pause takes effect before the next block in this process. It does not extend access.")
        return f'<p>{notice}</p>' + form("pause", "", tr("Приостановить чтение", "Pause reading"))

    def reason():
        return (f'<label>{tr("Причина операции", "Reason for this operation")}'
                '<select name="reason" required>'
                f'<option value="" disabled selected>{tr("Выберите причину", "Choose a reason")}</option>'
                f'<option value="OPERATOR_REQUEST">{tr("Запрос оператора", "Operator request")}</option>'
                f'<option value="RECOVERY_DRILL">{tr("Проверка восстановления", "Recovery drill")}</option>'
                f'<option value="INCIDENT_RESPONSE">{tr("Устранение последствий инцидента", "Incident response")}</option>'
                '</select></label>')

    def details(rows):
        return "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"

    def entry_info(item, full):
        names = item["names"]
        shown = names if full else names[:1]
        rows = [(tr("Версия", "Version"), f'<code>{item["version"]}</code>'),
                (tr("Размер в байтах", "Size in bytes"), item["size"])]
        label = tr("Все имена", "All names") if full else tr("Первое имя", "First name")
        items = "".join(f"<li>{display_name(name)}</li>" for name in shown)
        return f'<p>{label} · {len(names)} {tr("всего", "total")}</p><ul>{items}</ul>' + details(rows)

    phase, pending = model.get("phase"), model.get("cleanupPending")
    require(type(phase) is str and phase in TITLES and type(pending) is bool)
    destination = model.get("destination")
    require(type(destination) is str and 0 < len(destination) <= 128 and destination.strip()
            and not any(c in "/\\" or invisible(c) for c in destination))
    title = tr(*TITLES[phase])
    external = "storageKind" in model
    source = "<section>"
    if external:
        storage = model["storageKind"]
        require(type(storage) is str and storage in ("s3", "webdav"))
        require("peer" not in model and "tenant" not in model and not pending and phase != "RELEASING")
        source = f'<section id="external-source" data-storage-kind="{storage}">'
        scope = [(tr("Идентификатор хранилища", "Storage ID"), "target"),
                 (tr("Домен", "Domain"), "domain"), (tr("Поколение", "Generation"), "generation")]
    else:
        scope = [(tr("Поколение", "Generation"), "generation"), (tr("Держатель", "Holder"), "peer"),
                 (tr("Домен", "Domain"), "domain"), (tr("Организация", "Tenant"), "tenant")]
    rows = [(label, f"<code>{identifier(model.get(key))}</code>") for label, key in scope]
    if external:
        kind = tr("S3-совместимое", "S3-compatible") if storage == "s3" else "WebDAV"
        rows.insert(0, (tr("Внешнее хранилище", "External storage"), kind))
    rows.append((tr("Назначение", "Destination"), f"<bdi>{escape(destination)}</bdi>"))
    body = [f'{source}<h2>{tr("Источник и назначение", "Source and destination")}</h2>{details(rows)}</section>']
    step = phase
    if phase == "STOPPED":
        listing = {"entries", "page", "pages", "listed"}
        require(not pending and (listing.isdisjoint(model) or listing <= model.keys()))
        if "entries" in model:
            step = "LISTED"
            retry = tr("Выберите версию и подтвердите восстановление заново.",
                       "Choose a version and confirm the restore again.")
        else:
            step = "READY"
            retry = tr("Чтобы получить список, подтвердите чтение метаданных заново.",
                       "To get the list, confirm reading the metadata again.")
        notice = tr("Остановка подтверждена. Остановка не удаляет исходную копию. "
                    "Повторное чтение начнётся с начала.",
                    "The stop is confirmed. Stopping does not delete the original backup. "
                    "A new read will start from the beginning.")
        body.append(f'<p id="read-stopped" role="status" class="notice">{notice} {retry}</p>')
    if external and step in ("READY", "REVIEW"):
        cost = tr("Поставщик может взимать плату за запросы и передачу данных. Проверьте свой тариф.",
                  "Your provider may charge for requests and data transfer. Check your pricing plan.")
        body.append(f'<p class="notice" id="external-cost">{cost}</p>')
    busy = phase in ("LISTING", "RESTORING", "RELEASING")
    progress = model.get("progress") if phase in ("LISTING", "RESTORING") else None
    if progress is not None:
        require(type(progress) is dict and type(progress.get("stopping")) is bool and not pending)
    if progress and progress["stopping"]:
        message = tr("Запрос на остановку отправлен. Чтение могло завершиться раньше. "
                     "Дождитесь сверки результата и обновите состояние.",
                     "Stop requested. The read may have finished first. "
                     "Wait for the result to be checked, then refresh the status.")
        body.append(f'<p id="read-stopping" role="status">{message}</p>')
    elif busy:
        body.append(tr("<p>Итог пока неизвестен. Обновите состояние, не отправляя форму повторно.</p>",
                       "<p>The outcome is still unknown. Refresh the status without resubmitting the form.</p>"))
        if progress:
            checked, total = progress.get("checked"), progress.get("total")
            if (phase == "RESTORING" and type(checked) is int and type(total) is int
                    and 1 <= total <= 524288 and 0 <= checked <= total):
                label = tr(f"Проверено блоков {checked} из {total}", f"Blocks verified {checked} of {total}")
                note = tr("Блоки проверены и записаны во временный каталог. "
                          "Даже при полном счётчике дождитесь подтверждения восстановления.",
                          "These blocks were verified and written to a temporary directory. "
                          "Even when all blocks are checked, wait for the restore to be confirmed.")
                body.append(f'<label for="restore-progress">{label}</label>'
                            f'<progress id="restore-progress" value="{checked}" max="{total}" '
                            f'aria-describedby="restore-progress-note">{checked} / {total}</progress>'
                            f'<p id="restore-progress-note">{note}</p>')
                if "control" in progress and checked < total:
                    body.append(controls(progress))
            consent = tr("Подтверждаю остановку текущего чтения. Оно может завершиться до остановки.",
                         "I confirm stopping this read. It may finish before the stop takes effect.")
            body.append(form("stop", "", tr("Остановить чтение", "Stop reading"), consent=consent))
    elif step == "READY" and external:
        body.append(tr("<p>Для выбора версии прочитайте метаданные одного поколения из внешнего хранилища. "
                       "Ключ и список имён остаются у владельца. Восстановление потребует отдельного подтверждения.</p>",
                       "<p>Read metadata for one generation from external storage to choose a version. "
                       "The key and list of names stay with the owner. Restoring requires separate confirmation.</p>"))
        body.append(form("list", reason(), tr("Получить список", "Get list"),
                         consent=tr("Разрешаю прочитать метаданные указанного поколения из этого хранилища.",
                                    "I authorize reading metadata for this generation from this storage.")))
    elif step == "READY":
        body.append(tr("<p>Получите у держателя метаданные одного поколения. Ключ и список имён остаются у владельца. "
                       "Выбор версии будет доступен после получения списка.</p>",
                       "<p>Read metadata for one generation from the holder. The key and list of names stay with the owner. "
                       "You can choose a version after the list arrives.</p>"))
        if not pending:
            body.append(form("list", reason(), tr("Получить список", "Get list"),
                             consent=tr("Подтверждаю держателя и поколение.", "I confirm the holder and generation.")))
    elif step == "LISTED":
        total = number(model.get("listed"), 1, 4096)
        pages = (total + PAGE_SIZE - 1) // PAGE_SIZE
        number(model.get("pages"), pages, pages)
        current = number(model.get("page"), 0, pages - 1)
        entries = model.get("entries")
        require(type(entries) is list and len(entries) == min(PAGE_SIZE, total - current * PAGE_SIZE))
        for item in entries:
            check_entry(item)
        for key in ("file", "version"):
            require(len({item[key] for item in entries}) == len(entries))
        body.append(tr("<p>Проверены только метаданные. Доступность содержимого ещё не подтверждена. "
                       "Перед восстановлением проверьте все имена выбранной версии.</p>",
                       "<p>Only metadata has been checked. File content availability is unconfirmed. "
                       "Review all names of the selected version before restoring.</p>"))
        body.append(tr(f"<h2>Записей {total} · Страница {current + 1} из {pages}</h2>",
                       f"<h2>{total} entries · Page {current + 1} of {pages}</h2>"))
        if not pending and pages > 1:
            options = "".join(f'<option value="{i}"{" selected" if i == current else ""}>{i + 1}</option>'
                              for i in range(pages))
            control = f'<label>{tr("Страница", "Page")}<select name="page">{options}</select></label>'
            body.append(form("page", control, tr("Перейти", "Go to page")))
        for index, item in enumerate(entries, current * PAGE_SIZE + 1):
            body.append(f'<article><h3>{index} · {tr(*KINDS[item["kind"]])}</h3>{entry_info(item, False)}')
            if not pending:
                body.append(form("choose", "", tr(f"Проверить запись {index}", f"Review entry {index}"),
                                 version=item["version"]))
            body.append("</article>")
    elif phase in ("REVIEW", "VERIFIED"):
        item = model.get("entry")
        check_entry(item)
        body.append(f'<section><h2>{tr(*KINDS[item["kind"]])}</h2>{entry_info(item, True)}</section>')
        if phase == "REVIEW" and not pending:
            body.append(tr("<p>Проверьте назначение и каждое имя. Будет создан новый каталог. "
                           "Существующие файлы останутся без изменений.</p>",
                           "<p>Check the destination and every name. A new directory will be created. "
                           "Existing files will stay unchanged.</p>"))
            consent = tr("Подтверждаю версию и назначение. Все имена одной версии, включая жёсткие ссылки "
                         "на один файл, будут восстановлены вместе.",
                         "I confirm the version and destination. All names of this version, including hard links "
                         "to the same file, will be restored together.")
            body.append(form("restore", reason(), tr("Восстановить версию", "Restore version"),
                             version=item["version"], consent=consent))
        elif phase == "VERIFIED":
            stamp = number(model.get("verifiedUnix"), 1, 253402300799)
            utc = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            body.append(details([
                (tr("Время проверки", "Verified at"), f'<time datetime="{utc}">{utc[:-1].replace("T", " ")} UTC</time>'),
                (tr("Восстановлено байтов", "Bytes restored"), number(model.get("restoredBytes"), 0, MAX_FILE)),
                (tr("Операция аудита", "Audit operation"), f'<code>{identifier(model.get("operation"))}</code>'),
            ]))
    else:
        body.append(tr("<p>Не повторяйте восстановление. Сначала проверьте локальный журнал и назначение.</p>",
                       "<p>Do not repeat the restore. Check the local audit log and destination first.</p>"))

    if pending and not busy:
        body.append(tr('<aside class="notice"><h2>Удержание ещё не снято</h2>'
                       '<p>Подтверждения от держателя нет. Новое чтение заблокировано.</p>',
                       '<aside class="notice"><h2>Hold release is unconfirmed</h2>'
                       '<p>The holder has not confirmed release. New reads are blocked.</p>'))
        body.append(form("release", "", tr("Снять удержание", "Release hold"),
                         consent=tr("Только снять удержание, без повторного чтения или восстановления.",
                                    "Only release the hold, without reading or restoring again.")))
        body.append("</aside>")
    link = tr("Отменить выбор", "Cancel selection") if phase == "REVIEW" else tr("Обновить состояние", "Refresh status")
    return f"""<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Outpost</title><style>{STYLE}</style></head>
<body><header><strong>Outpost · {tr("Локальное восстановление", "Local recovery")}</strong>
<nav aria-label="{tr("Язык", "Language")}"><a lang="ru" href="/setup?lang=ru">Русский</a>
<a lang="en" href="/setup?lang=en">English</a></nav></header>
<main data-phase="{phase}"><div class="bar"><h1>{title}</h1><a href="/setup?lang={lang}">{link}</a></div>
{"".join(body)}</main></body></html>""".encode()
