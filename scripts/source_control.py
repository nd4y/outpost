"""Read-only comparison with an operator-pinned receiver configuration."""
from html import escape
import http.client
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlsplit

from source_console_agent import absolute, decode, identifier, integer, private, read, require


PRIVATE = Path("/private")
POLICY = Path("/policy.json")
LIMIT = 1 << 20  # Same limit as the local console inventory.


def origin(value):
    require(value.isascii() and all(32 < ord(c) < 127 for c in value))
    url = urlsplit(value)
    require(url.scheme == "https" and url.hostname and value == "https://" + url.netloc
            and url.username is None and not url.netloc.endswith(":") and url.port != 0
            and re.fullmatch(r"[a-z0-9.:-]+", url.hostname))
    return url.hostname, url.port or 443


class PinnedControl:
    def __init__(self, endpoint, directory, persist):
        self.host, self.port = origin(endpoint)
        self.marker = directory / "control-status.json"
        self.persist = persist
        self.pin = read(absolute(POLICY), LIMIT)
        policy = decode(self.pin)
        self.authority = read(absolute(PRIVATE / "authority.json"), 16 << 10)
        grant = decode(self.authority)
        self.receiver = identifier(grant["ingress"])
        require(policy["node"] == self.receiver and policy["ingress"] == [grant])
        self.revision = integer(policy["revision"])
        self.start = max(integer(policy["notBefore"]), integer(grant["notBefore"]))
        self.end = min(integer(policy["expiresUnix"]), integer(grant["expiresUnix"]))
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = self.tls.maximum_version = ssl.TLSVersion.TLSv1_3
        self.tls.hostname_checks_common_name = False
        for name in ("ca.crt", "source.crt", "source.key"):
            private(absolute(PRIVATE / name), LIMIT)
        self.tls.load_verify_locations(cafile=str(PRIVATE / "ca.crt"))
        self.tls.load_cert_chain(str(PRIVATE / "source.crt"), str(PRIVATE / "source.key"), password="")
        try:
            self.blocked = decode(read(self.marker, 256))["blocked"]
            require(type(self.blocked) is bool)
        except FileNotFoundError:
            self.blocked = False

    def bind(self, bootstrap):
        local = bootstrap["local"]
        require(bootstrap["authorityFile"] == str(PRIVATE / "authority.json")
                and local["certificateFile"] == str(PRIVATE / "source.crt")
                and local["privateKeyFile"] == str(PRIVATE / "source.key")
                and local["caFile"] == str(PRIVATE / "ca.crt")
                and bootstrap["profile"]["copyTargets"] == [self.receiver])

    def _pull(self):
        client = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=3)
        try:
            client.request("GET", "/v1/config/" + self.receiver, headers={"Accept": "application/json"})
            with client.getresponse() as reply:
                if reply.status in (502, 503, 504):
                    return "offline"
                if (reply.status != 200 or reply.getheader("Content-Type") != "application/json"
                        or reply.getheader("Content-Encoding") is not None):
                    return "rejected"
                # /v1/config returns out.Document verbatim, not a JSON wrapper.
                if reply.length is not None and reply.length != len(self.pin):
                    return "changed"
                return "match" if reply.read(len(self.pin) + 1) == self.pin else "changed"
        except ssl.SSLError:
            return "rejected"
        except OSError:
            return "offline"
        except http.client.HTTPException:
            return "rejected"
        finally:
            client.close()

    def refresh(self):
        try:
            require(read(absolute(POLICY), LIMIT) == self.pin
                    and read(absolute(PRIVATE / "authority.json"), 16 << 10) == self.authority)
            self.status = self._pull()
            require(self.start <= time.time() < self.end)
        except (ValueError, OSError):
            self.status = "invalid"
        # A known disagreement survives restart. An outage cannot clear it.
        blocked = self.blocked if self.status == "offline" else self.status != "match"
        if blocked != self.blocked:
            try:
                self.persist(self.marker, {"blocked": blocked})
            except (OSError, ValueError):
                self.status = "invalid"
                self.blocked = True
                return False
            self.blocked = blocked
        if self.blocked and self.status == "offline":
            self.status = "unconfirmed"
        return not self.blocked

    def decorate(self, body, lang):
        allowed = self.refresh()
        messages = {
            "match": ("Политика совпадает с локальной.", "The policy matches the local copy."),
            "offline": ("Центр недоступен. Действует локальная политика.",
                        "Control is offline. The local policy applies."),
            "changed": ("Политика изменилась. Сверьте её с владельцем.",
                        "The policy changed. Review it with the owner."),
            "unconfirmed": ("Центр недоступен. Дождитесь подтверждения политики.",
                            "Control is offline. Wait for a matching policy."),
            "rejected": ("Проверка отклонена. Проверьте доступ и сертификаты.",
                         "Policy check rejected. Check permissions and certificates."),
            "invalid": ("Проверьте локальные файлы и срок действия политики.",
                        "Check local files and policy validity dates."),
        }
        index = 1 if lang == "en" else 0
        title = ("Центр управления", "Management service")[index]
        revision = ("Локальная редакция политики", "Local policy revision")[index]
        detail = messages[self.status][index]
        if not allowed:
            detail += (" Запуск заблокирован.", " Backup is blocked.")[index]
            body = body.replace('<button type="submit">', '<button type="submit" disabled>')
        role = "status" if allowed else "alert"
        notice = (f'<p class="notice" role="{role}"><strong>{title}</strong> · {revision} '
                  f'<code>{escape(str(self.revision))}</code>. {escape(detail)}</p>')
        return body.replace("<main>", "<main>" + notice, 1)
