#!/usr/bin/env python3
"""Stage two private report profiles from a confirmed, published receiver pair."""
import argparse
import hashlib
import hmac
from html import escape
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import tempfile
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import management_setup as setup
import management_socket as web


KEY = secrets.token_bytes(32)
ID = re.compile("[0-9a-f]{64}")
NAMES = ("collector.json", "worker-report.json")


class LocalManagement(HTTPConnection):
    """Read through the existing owner's Unix gateway. No outbound TCP."""
    def __init__(self, directory, port):
        super().__init__("127.0.0.1", port, timeout=6)
        self.directory = directory

    def connect(self):
        web.directory(self.directory)
        path = self.directory / "management.sock"
        info = path.lstat()
        web.require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(path))
        web.require(os.path.samestat(info, path.lstat()))


def read_gateway(directory, port, method, path, body=b""):
    web.require(method == "GET" and not body and web.API.fullmatch(path))
    conn = LocalManagement(directory, port)
    try:
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Connection": "close"})
        with conn.getresponse() as response:
            web.require(response.status in (200, 404) and response.headers.get_all("Content-Type") == [web.JSON])
            data = response.read(web.MAX_REPLY + 1)
            web.require(0 < len(data) <= web.MAX_REPLY)
            return response.status, data
    finally:
        conn.close()


def preview(inbox, output, identity, private, receiver, request):
    web.directory(inbox)
    web.directory(output)
    for path in (private, receiver):
        web.require(path.is_absolute() and ".." not in path.parts and path != Path("/"))
    source, node, policy, raw = setup.plan(inbox)
    domain = node["domains"][0]["domain"]
    web.require(ID.fullmatch(identity) and ID.fullmatch(domain)
                and identity not in (source["node"], node["node"]))
    endpoint = next(n["endpoint"] for n in policy["nodes"] if n["id"] == node["node"])
    url = urlsplit(endpoint)
    web.require(url.scheme == "https" and url.hostname and url.path in ("", "/")
                and url.username is None and url.password is None and url.port != 0
                and not any(s in endpoint for s in ("?", "#", "\\"))
                and all(32 < ord(c) < 127 for c in endpoint))
    who = setup.send(request, "GET", "/api/v1/session")
    tenant = node["tenant"]
    web.require(who["format"] == "outpost-management-session-1" and ID.fullmatch(who["actor"])
                and who["actor"] != identity and isinstance(who["roles"], list) and "owner" in who["roles"]
                and {"tenant": tenant, "domain": domain} in who["scopes"])
    # The policy can stay unchanged through enrollment renewal or revocation.
    # A complete page covers the registry's maximum of 128 enrollments.
    page = setup.send(request, "GET", f"/api/v1/tenants/{tenant}/nodes?limit=128")
    web.require(page["format"] == "outpost-management-nodes-1" and not page.get("nextCursor")
                and isinstance(page["items"], list))
    matching = [item for item in page["items"] if item["node"] == node["node"]]
    web.require(len(matching) == 1)
    live = matching[0]
    web.require(live["tenant"] == tenant and live["class"] == node["class"]
                and live["domains"] == [domain] and live["revoked"] is False
                and type(live["enrollmentRevision"]) is int and live["enrollmentRevision"] == node["revision"]
                and type(live["reportSequence"]) is int and live["reportSequence"] == 0
                and live["reportState"] == "MISSING")
    current = setup.send(request, "GET", f"/api/v1/tenants/{tenant}/nodes/{node['node']}/configuration")
    web.require(current["node"] == node["node"] and current["revision"] == policy["revision"]
                and current["digest"] == setup.digest(raw[2]))
    # A new collector has its own queue. Never reset a node/domain sequence
    # already observed through push or a different collector identity.
    route = f"/api/v1/tenants/{tenant}/nodes/{node['node']}/domains/{domain}/report"
    status, data = request("GET", route)
    web.require(status == 404 and json.loads(data)["code"] == "UNAVAILABLE")
    values = (who["actor"], identity, str(private), str(receiver), str(output), *map(setup.digest, raw))
    token = hmac.new(KEY, json.dumps(values).encode(), hashlib.sha256).hexdigest()
    return token, tenant, node["node"], domain, endpoint


def profiles(tenant, node, domain, endpoint, identity, private, receiver, interval):
    collector = dict(format="outpost-report-pull-client-1", tenant=tenant, node=node, domain=domain,
                     endpoint=endpoint, identity=identity, intervalSeconds=interval,
                     certificateFile=str(private / "collector.crt"), privateKeyFile=str(private / "collector.key"),
                     caFile=str(private / "ca.crt"))
    # Pull does not dial this reserved, non-routable placeholder. A push
    # schedule cannot be activated by this wizard.
    worker = dict(format="outpost-report-profile-1", endpoint="https://collector.invalid",
                  domain=domain, identity=identity, enrollmentFile=str(receiver / "receiver.json"),
                  schedule=dict(format="outpost-report-dispatch-1", revision=1, enabled=False,
                                intervalSeconds=interval, retrySeconds=10, attemptSeconds=5))
    return [json.dumps(p, separators=(",", ":"), sort_keys=True).encode() for p in (collector, worker)]


def stage(output, documents):
    # Preflight the pair. Each file is installed without replacement. A retry
    # after interruption may complete only an identical pair.
    pending = []
    for name, data in zip(NAMES, documents):
        path = output / name
        try:
            web.require(setup.read(path, 65536) == data)
        except FileNotFoundError:
            pending.append((path, data))
    for path, data in pending:
        with tempfile.NamedTemporaryFile(dir=output, delete=False) as handle:
            temp = Path(handle.name)
            try:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
                os.link(temp, path)
            finally:
                temp.unlink()
    fd = os.open(output, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    for name, data in zip(NAMES, documents):
        web.require(setup.read(output / name, 65536) == data)


def handle(method, body, lang, inbox, output, identity, private, receiver, request):
    def tr(ru, en):
        return ru if lang == "ru" else en

    def page(status, content):
        title = tr("Получение отчётов", "Receiver reports")
        html = f"""<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} - Outpost</title>
<style>body{{margin:0 auto;padding:2rem 1rem;max-width:44rem;font:1rem/1.5 system-ui;color:#17283f}}
code{{display:block;overflow-wrap:anywhere;padding:.6rem;background:#edf3f7}}label{{display:block;margin:1.2rem 0}}
button,input{{font:inherit;padding:.45rem}}button{{background:#154680;color:white;border:0;padding:.6rem 1rem}}
:focus-visible{{outline:3px solid #aa4200;outline-offset:3px}}</style>
<main><nav>Outpost · <a href="/setup?lang=ru">Русский</a> · <a href="/setup?lang=en">English</a></nav>
<h1>{title}</h1>{content}</main></html>"""
        return status, html.encode()

    if lang not in ("en", "ru"):
        return 400, b""
    try:
        token, tenant, node, domain, endpoint = preview(inbox, output, identity, private, receiver, request)
        if method == "POST":
            form = parse_qs(body.decode("ascii"), strict_parsing=True, keep_blank_values=True, max_num_fields=3)
            if (set(form) != {"token", "confirm", "interval"} or form["confirm"] != ["yes"]
                    or len(form["token"]) != 1 or not hmac.compare_digest(token, form["token"][0])
                    or len(form["interval"]) != 1 or not re.fullmatch("[1-9][0-9]{1,4}", form["interval"][0])
                    or not 30 <= int(form["interval"][0]) <= 86400):
                return page(403, tr("Обновите страницу и сверьте параметры.", "Refresh and check the settings."))
            documents = profiles(tenant, node, domain, endpoint, identity, private, receiver, int(form["interval"][0]))
            stage(output, documents)
            rows = "".join(f"<code>{name} {setup.digest(raw)}</code>" for name, raw in zip(NAMES, documents))
            return page(200, f"""<h2>{tr("Оба профиля готовы", "Both profiles are ready")}</h2>
<p>{tr("Установите профили и запросите первый отчёт в разделе «Копии». Расписание выключено.",
       "Install both profiles and request the first report under Copies. Polling is off.")}</p>
<h3>SHA-256</h3>{rows}""")
        web.require(method == "GET" and not body)
        rows = [(tr("Организация", "Tenant"), tenant), (tr("Домен", "Domain"), domain),
                (tr("Приёмник", "Receiver"), node), (tr("Адрес из политики", "Policy endpoint"), endpoint),
                (tr("Сертификат сборщика", "Collector identity"), identity)]
        summary = "".join(f"<dt>{label}</dt><dd><code>{escape(value)}</code></dd>" for label, value in rows)
        return page(200, f"""<p>{tr("Сервис управления будет запрашивать подписанный отчёт через действующий порт приёмника.",
                                    "Management will request a signed report on the current receiver port.")}</p>
<dl>{summary}</dl>
<form action="/setup?lang={lang}" method="post"><input type="hidden" name="token" value="{token}">
<label>{tr("Интервал в секундах", "Interval in seconds")}
<input name="interval" type="number" min="30" max="86400" value="60" required></label>
<p>{tr("Автоматический сбор включается отдельно. Задания резервного копирования не изменятся.",
       "Enable polling separately. Backup jobs will remain unchanged.")}</p>
<label><input required name="confirm" type="checkbox" value="yes">
{tr("Подтверждаю приёмник и сертификат сборщика.", "I approve the receiver and collector identity.")}</label>
<button>{tr("Создать оба профиля", "Create both profiles")}</button></form>""")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RecursionError):
        return page(409, tr("Проверьте права владельца, допуск приёмника, историю отчётов, политику и ранее созданные файлы.",
                            "Check owner access, receiver enrollment, report history, policy and any previously staged files."))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("directory", "web-directory", "inbox", "output", "private", "receiver"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("port", "web-port"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--identity", required=True)
    args = parser.parse_args()
    web.require(1024 <= args.port <= 65535 and 1024 <= args.web_port <= 65535 and args.port != args.web_port)
    os.umask(0o077)
    for directory in (args.directory, args.web_directory, args.output, args.inbox):
        web.directory(directory)
    web.require(len({args.directory, args.web_directory, args.output, args.inbox}) == 4)

    def request(method, path, body=b""):
        return read_gateway(args.web_directory, args.web_port, method, path, body)

    def render(method, body, lang):
        return handle(method, body, lang, args.inbox, args.output, args.identity,
                      args.private, args.receiver, request)

    with web.listener(args.directory) as server:
        server.host = f"127.0.0.1:{args.port}"
        server.inbox, server.setup_only = args.inbox, render
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("report setup unavailable")
