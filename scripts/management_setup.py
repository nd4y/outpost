"""One-time owner UI for a locally staged, signed source/receiver pair."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
from html import escape
from urllib.parse import parse_qs

KEY = secrets.token_bytes(32)


def check(ok):
    if not ok:
        raise ValueError("invalid setup")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        s = os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1
              and stat.S_IMODE(s.st_mode) in (0o400, 0o600) and 0 < s.st_size <= limit)
        data = f.read(limit + 1)
        check(len(data) == s.st_size)
        return data


def plan(inbox):
    raw = [read(inbox / (name + ".json"), size) for name, size in
           (("source", 65536), ("receiver", 65536), ("policy", 4 << 20))]
    src, dst, policy = map(json.loads, raw)
    for doc in (src, dst):
        check(doc["format"] == "outpost-management-enrollment-1" and doc["class"] == "trusted"
              and doc["revoked"] is False and len(doc["domains"]) == 1)
        for key in ("node", "tenant"):
            check(re.fullmatch("[a-f0-9]{64}", doc[key]))
    check(src["tenant"] == dst["tenant"] and src["node"] != dst["node"]
          and src["domains"] == dst["domains"])
    check(policy["format"] == "outpost-control-1" and policy["node"] == dst["node"]
          and len(policy["nodes"]) == 2 and len(policy["domains"]) == 1)
    check({d["id"] for d in policy["nodes"] if d["class"] == "trusted"} == {src["node"], dst["node"]})
    domain = src["domains"][0]
    check(all(policy["domains"][0]["trust"][k] == domain[k] for k in ("domain", "repository", "epoch")))
    grants = policy["ingress"]
    check(len(grants) == 1 and grants[0]["source"] == src["node"] and grants[0]["ingress"] == dst["node"]
          and grants[0]["tenant"] == src["tenant"] and grants[0]["trust"] == policy["domains"][0]["trust"])
    for doc in (src, dst, policy, grants[0]):
        check(doc["revision"] == 1 and doc["notBefore"] <= time.time() < doc["expiresUnix"]
              and doc["signature"])
    return src, dst, policy, raw


def send(request, method, path, body=b""):
    status, data = request(method, path, body)
    if status == 404 and method == "GET":
        check(json.loads(data)["code"] == "UNAVAILABLE")
        return None
    check(status == 200)
    return json.loads(data)


def submit(request, root, node, raw, preview=False):
    fingerprint = digest(raw)
    op = digest(b"outpost-setup-v1/" + raw)
    receipt = send(request, "GET", root + "/operations/" + op)
    if receipt is None:
        kind, reason = ("configuration", "POLICY_CHANGE") if preview else ("enrollment", "INITIAL_ENROLLMENT")
        path = root + "/nodes/" + node + "/" + kind
        body = json.dumps(dict(reason=reason, operationId=op, expectedRevision=0,
                               document=base64.b64encode(raw).decode())).encode()
        if preview:
            p = send(request, "POST", path + "/preview", body)
            check(p["node"] == node and p["currentRevision"] == 0
                  and p["candidateRevision"] == 1 and p["candidateDigest"] == fingerprint)
            # Bind the mutation to the exact candidate verified above.
            body = json.dumps({**json.loads(body), "previewDigest": fingerprint}).encode()
        receipt = send(request, "PUT", path, body)
    check(receipt["state"] == "COMPLETE" and receipt["operationId"] == op
          and receipt["resultDigest"] == fingerprint)


def handle(method, body, lang, inbox, request):
    def tr(ru, en):
        return ru if lang == "ru" else en

    def page(status, content):
        return status, f"""<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Outpost</title>
<style>body{{margin:5vh auto;padding:0 20px;max-width:48rem;font:16px/1.5 system-ui;color:#172734}}
code{{display:block;overflow-wrap:anywhere}}section{{padding:14px;background:#eff5f8;margin:12px 0}}
button{{padding:12px 18px;font:inherit;background:#005b56;color:white;border:0;border-radius:6px}}
a{{color:#075b73}}</style><main><a href="/">Outpost / {tr("Панель управления","Dashboard")}</a>
 · <a href="/setup?lang=ru">Русский</a> · <a href="/setup?lang=en">English</a>
<h1>{tr("Подключение двух нод","Connect two nodes")}</h1>{content}</main></html>"""

    try:
        src, dst, policy, raw = plan(inbox)
        token = hmac.new(KEY, "".join(map(digest, raw)).encode(), "sha256").hexdigest()
        if method == "POST":
            form = parse_qs(body.decode("ascii"), strict_parsing=True, keep_blank_values=True, max_num_fields=2)
            if set(form) != {"token", "confirm"} or len(form["token"]) != 1 or form["confirm"] != ["yes"] or not hmac.compare_digest(form["token"][0], token):
                return page(403, tr("Обновите страницу.", "Reload this page."))
            root = "/api/v1/tenants/" + src["tenant"]
            submit(request, root, src["node"], raw[0])
            submit(request, root, dst["node"], raw[1])
            submit(request, root, dst["node"], raw[2], True)
            current = send(request, "GET", root + "/nodes/" + dst["node"] + "/configuration")
            check(current["node"] == dst["node"] and current["revision"] == 1 and current["digest"] == digest(raw[2]))
            return page(200, tr("Обе ноды зарегистрированы. Конфигурация 1 опубликована и сверена.",
                                "Both nodes enrolled. Configuration 1 published and verified."))
        check(method == "GET")
        domain = src["domains"][0]
        rows = [(tr("Организация", "Tenant"), src["tenant"]), (tr("Домен", "Domain"), domain["domain"]),
                (tr("Репозиторий", "Repository"), domain["repository"]),
                (tr("Источник", "Source"), src["node"]), (tr("Приёмник", "Receiver"), dst["node"]),
                (tr("Адрес приёмника", "Receiver address"), next(n.get("endpoint", "") for n in policy["nodes"] if n["id"] == dst["node"]))]
        summary = "".join(f"<section>{label}<code>{escape(value)}</code></section>" for label, value in rows)
        hashes = "".join(f"<code>{name} {digest(data)}</code>" for name, data in zip(("source", "receiver", "policy"), raw))
        return page(200, summary + f"""<details><summary>SHA-256</summary>{hashes}</details>
<p>{tr("Три отдельных действия. При сбое успешные шаги сохраняются. Повтор сверит квитанции.",
       "Three separate operations. Completed steps persist on error. Retry checks their receipts.")}</p>
<form action="/setup?lang={lang}" method="post"><input type="hidden" name="token" value="{token}">
<label><input required name="confirm" type="checkbox" value="yes">
{tr("Подтверждаю обе доверенные ноды и подписанную конфигурацию 1.",
    "I approve both trusted nodes and signed configuration 1.")}</label>
<p><button>{tr("Зарегистрировать и опубликовать", "Enroll and publish")}</button></p></form>""")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RecursionError):
        return page(409, tr("Проверьте документы и квитанции в панели управления. Подтверждены только завершённые действия.",
                            "Check documents and receipts on the dashboard. Only completed steps are confirmed."))
