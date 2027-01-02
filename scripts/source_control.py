"""Pinned receiver policy and outbound transport for source assignments."""
import base64
import hashlib
from html import escape
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time
from urllib.parse import urlsplit

from source_console_agent import (_renewal_candidate, absolute, assignment_metadata, binary, decode, identifier,
                                  integer, observation_data, private, read, receiver_window, refusal_data, require)


PRIVATE = Path("/private")
POLICY = Path("/policy.json")
LIMIT = 1 << 20  # Same limit as the local console inventory.
DOCUMENT_LIMIT = 8192


class ObservationUnsupported(RuntimeError):
    """The pinned service does not expose the optional observation route."""


def schedule_document(value):
    # The Go verifier checks the signed bytes. Preserve their exact standard
    # base64 representation across the transport boundary.
    require(type(value) is str and 4 <= len(value) <= 10924)
    raw = base64.b64decode(value, validate=True)
    require(0 < len(raw) <= DOCUMENT_LIMIT and base64.b64encode(raw).decode("ascii") == value)
    return value


def bounded_body(reply, limit):
    require(reply.status == 200 and reply.getheader("Content-Type") == "application/json"
            and reply.getheader("Content-Encoding") is None)
    length = reply.length
    declared = reply.getheader("Content-Length")
    transfer = reply.getheader("Transfer-Encoding")
    require(transfer is None or transfer == "chunked" and declared is None and length is None)
    if declared is not None:
        require(re.fullmatch("[1-9][0-9]{0,6}", declared) and int(declared) == length)
    if length is not None:
        integer(length, 1, limit)
    raw = reply.read(limit + 1)
    require(0 < len(raw) <= limit and (length is None or length == len(raw)))
    return raw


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
        self.policy_path = absolute(POLICY)
        self.pin = self._original = read(self.policy_path, LIMIT)
        policy = decode(self.pin)
        self._renewal_path = None
        self.authority = self._anchor = read(absolute(PRIVATE / "authority.json"), 16 << 10)
        grant = decode(self.authority)
        self.receiver = identifier(grant["ingress"])
        require(policy["node"] == self.receiver and policy["ingress"] == [grant])
        self.revision = integer(policy["revision"])
        self.start, self.end = receiver_window(policy, grant)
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

    def _slot(self, path):
        root = self.marker.parent
        require(str(path) in (str(root / "policy-0.json"), str(root / "policy-1.json")))
        info = absolute(root).lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700)
        return read(absolute(path), LIMIT)

    def _local_pin(self):
        require(read(absolute(POLICY), LIMIT) == self._original
                and read(absolute(PRIVATE / "authority.json"), 16 << 10) == self._anchor)
        if self._renewal_path is not None:
            require(read(absolute(self._renewal_path), 16 << 10) == self.authority
                    and read(absolute(self.policy_path), LIMIT) == self.pin)
        else:
            active = self._original if self.policy_path == POLICY else self._slot(self.policy_path)
            require(active == self.pin)

    def _successor(self, raw, authority):
        policy, grant = decode(raw), decode(authority)
        require(policy["format"] in ("outpost-control-1", "outpost-control-2")
                and policy["node"] == self.receiver and policy["ingress"] == [grant]
                and len(policy["domains"]) == 1)
        binary(policy["signature"], 64)
        # A Go RawMessage preserves the grant bytes. JSON equality alone also
        # accepts different encodings and even true in place of the integer 1.
        parts = re.split(rb'"ingress"\s*:\s*\[\s*', raw, maxsplit=2)
        require(len(parts) == 2 and parts[1].startswith(authority))
        revision = integer(policy["revision"], self.revision + 1, (1 << 53) - 1)
        start, end = receiver_window(policy, grant)
        return revision, start, end, policy["expiresUnix"]

    def _renewal_pair(self, authority_path, policy_path, review, applied):
        # The Go review verifies both signatures and the previous policy. Keep
        # the installation files fixed even when their original window ended.
        require(self._renewal_path is None and self.policy_path == POLICY
                and isinstance(authority_path, Path) and isinstance(policy_path, Path)
                and isinstance(review, dict) and review["format"] == "outpost-source-schedule-renewal-review-1"
                and review["applied"] is applied)
        self._local_pin()
        reserved = {POLICY, PRIVATE / "authority.json", self.marker,
                    self.marker.parent / "policy-0.json", self.marker.parent / "policy-1.json"}
        require(authority_path != policy_path and not reserved.intersection((authority_path, policy_path)))
        authority = read(absolute(authority_path), 16 << 10)
        raw = read(absolute(policy_path), LIMIT)
        require(review["anchorDigest"] == hashlib.sha256(self._anchor).hexdigest()
                and review["candidateDigest"] == hashlib.sha256(authority).hexdigest()
                and review["policy"] == hashlib.sha256(raw).hexdigest())
        anchor = decode(self._anchor)
        grant = _renewal_candidate(authority, anchor)
        require(grant["format"] == "outpost-ingress-authority-1"
                and grant["profile"] == identifier(review["profile"])
                and grant["revision"] == integer(review["candidateRevision"])
                and grant["notBefore"] == integer(review["candidateNotBefore"])
                and grant["expiresUnix"] == integer(review["candidateExpiresUnix"], anchor["expiresUnix"] + 1))
        revision, start, end, expiry = self._successor(raw, authority)
        require(revision == integer(review["policyRevision"]) and expiry == integer(review["policyExpiresUnix"])
                and start <= time.time() < end)
        return authority, raw, revision, start, end

    def check_renewal(self, authority_path, policy_path, review) -> None:
        """Check the exact proposed pair online without changing either pin or the interlock."""
        try:
            proposal = self._renewal_pair(authority_path, policy_path, review, False)
            client = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=3)
            try:
                client.request("GET", "/v1/config/" + self.receiver, headers={"Accept": "application/json"})
                with client.getresponse() as reply:
                    received = bounded_body(reply, LIMIT)
            finally:
                client.close()
            require(self._renewal_pair(authority_path, policy_path, review, False) == proposal
                    and received == proposal[1])
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException):
            raise ValueError("invalid source schedule renewal") from None

    def select_renewal(self, authority_path, policy_path, review, *, restore=False) -> None:
        """Reopen only a locally applied pair. A fresh switch needs a matching refresh before offline use."""
        try:
            require(type(restore) is bool)
            pair = self._renewal_pair(authority_path, policy_path, review, True)
            if not restore:
                self.interlock()
                require(self._renewal_pair(authority_path, policy_path, review, True) == pair)
            self.authority, self.pin, self.revision, self.start, self.end = pair
            self._renewal_path, self.policy_path = authority_path, policy_path
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            raise ValueError("invalid applied schedule renewal") from None

    def interlock(self):
        self.blocked = True
        self.persist(self.marker, {"blocked": True})

    def select_reviewed(self, path, digest, restore=False) -> None:
        """Select only a slot already approved by the local schedule transaction."""
        try:
            require(self._renewal_path is None and type(restore) is bool
                    and (not restore or self.policy_path == POLICY or self.blocked))
            self._local_pin()
            raw = self._slot(path)
            require(hashlib.sha256(raw).hexdigest() == identifier(digest))
            revision, start, end, _ = self._successor(raw, self.authority)
            if not restore:
                require(start <= time.time() < end)
                self.interlock()
            self.pin, self.policy_path = raw, Path(path)
            self.revision, self.start, self.end = revision, start, end
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            raise ValueError("invalid reviewed receiver policy") from None

    def _schedule_path(self, grant):
        # A local renewal does not authorize dispatch or any signed response to it.
        require(self._renewal_path is None)
        tenant = identifier(grant["tenant"])
        domain = identifier(grant["trust"]["domain"])
        return f"/api/v1/tenants/{tenant}/nodes/{self.receiver}/domains/{domain}/source-schedule"

    def candidate(self) -> tuple[bytes, str]:
        """Read a proposed policy and paused order. Go verifies both signatures and the service pin."""
        try:
            self._local_pin()
            grant = decode(self.authority)
            require(integer(grant["notBefore"]) <= time.time() < integer(grant["expiresUnix"]))
            path = self._schedule_path(grant)
            client = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=3)
            try:
                client.request("GET", "/v1/config/" + self.receiver, headers={"Accept": "application/json"})
                with client.getresponse() as reply:
                    raw = bounded_body(reply, LIMIT)
                _, start, end, _ = self._successor(raw, self.authority)
                self._local_pin()
                require(start <= time.time() < end)
                client.request("GET", path + "/assignment", headers={"Accept": "application/json"})
                with client.getresponse() as reply:
                    envelope = decode(bounded_body(reply, 16 << 10))
            finally:
                client.close()
            require(set(envelope) == {"format", "document"}
                    and envelope["format"] == "outpost-source-assignment-delivery-1")
            document = schedule_document(envelope["document"])
            claimed = decode(base64.b64decode(document, validate=True))
            order, _ = assignment_metadata(document, claimed["service"], hashlib.sha256(raw).hexdigest())
            self._local_pin()
            require(order["enabled"] is False and order["node"] == self.receiver
                    and order["domain"] == grant["trust"]["domain"]
                    and all(order[key] == grant[key] for key in ("tenant", "source", "profile"))
                    and start <= order["issuedUnix"] <= time.time() < order["expiresUnix"] <= end)
            return raw, document
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException):
            raise ValueError("invalid receiver policy candidate") from None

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

    def _schedule_pin(self):
        # A local read failure must never be treated as a network outage.
        try:
            require(not self.blocked)
            self._local_pin()
            require(self.start <= time.time() < self.end)
            return self._schedule_path(decode(self.authority))
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            raise ValueError("invalid source schedule policy") from None

    def _schedule_exchange(self, method, suffix, limit, body=None):
        path = self._schedule_pin() + suffix
        headers = {"Accept": "application/json"}
        if body is not None:
            headers.update({"Content-Type": "application/json", "X-Outpost-Request": "1"})
        try:
            client = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=3)
            try:
                client.request(method, path, body=body, headers=headers)
                with client.getresponse() as reply:
                    if suffix == "/observation" and reply.status in (404, 405, 501):
                        raise ObservationUnsupported()
                    if reply.status in (502, 503, 504):
                        return None
                    return decode(bounded_body(reply, limit))
            finally:
                client.close()
        except (ssl.SSLError, ValueError, RecursionError):
            raise ValueError("invalid source schedule response") from None
        except OSError:
            return None
        except http.client.HTTPException:
            raise ValueError("invalid source schedule transport") from None
        finally:
            # Recheck the window and both local documents even on timeout.
            self._schedule_pin()

    def assignment(self) -> str | None:
        envelope = self._schedule_exchange("GET", "/assignment", 16 << 10)
        if envelope is None:
            return None
        require(set(envelope) == {"format", "document"}
                and envelope["format"] == "outpost-source-assignment-delivery-1")
        document = envelope["document"]
        return "" if document == "" else schedule_document(document)

    def refuse(self, document: str) -> dict | None:
        value = refusal_data(document, decode(self.authority))
        body = json.dumps(dict(format="outpost-source-assignment-refusal-upload-1", document=document),
                          separators=(",", ":")).encode("ascii")
        envelope = self._schedule_exchange("PUT", "/refusal", 4096, body)
        if envelope is None:
            return None
        require(set(envelope) == {"format", "orderDigest", "revision", "minimumMinutes"}
                and envelope["format"] == "outpost-source-assignment-refused-1"
                and envelope["orderDigest"] == value["orderDigest"]
                and integer(envelope["revision"]) == value["revision"]
                and integer(envelope["minimumMinutes"]) == value["minimumMinutes"])
        return envelope

    def acknowledge(self, document: str) -> dict | None:
        body = json.dumps({"format": "outpost-source-assignment-ack-1", "document": schedule_document(document)},
                          separators=(",", ":")).encode("ascii")
        envelope = self._schedule_exchange("PUT", "/receipt", 4096, body)
        if envelope is None:
            return None
        require(set(envelope) == {"format", "orderDigest", "revision", "localRevision"}
                and envelope["format"] == "outpost-source-assignment-acknowledged-1"
                and type(envelope["orderDigest"]) is str)
        identifier(envelope["orderDigest"])
        for field in ("revision", "localRevision"):
            integer(envelope[field], 1, (1 << 53) - 1)
        return envelope

    def observe_assignment(self, document):
        value = observation_data(document, decode(self.authority))
        body = json.dumps(dict(format="outpost-source-observation-upload-1", document=document),
                          separators=(",", ":")).encode("ascii")
        view = self._schedule_exchange("PUT", "/observation", 16 << 10, body)
        if view is None:
            return None
        scope = ("tenant", "node", "domain", "source", "profile", "orderDigest")
        require(set(view) == {"format", *scope, "configurationDigest", "revision", "state", "observation"}
                and view["format"] == "outpost-source-observation-view-1"
                and view["state"] in ("CURRENT", "STALE")
                and all(view[key] == value[key] for key in scope)
                and view["configurationDigest"] == hashlib.sha256(self.pin).hexdigest()
                and integer(view["revision"]) == value["revision"]
                and json.dumps(view["observation"], sort_keys=True) == json.dumps(value, sort_keys=True))
        return view["state"], value["observedUnix"]

    def refresh(self):
        try:
            self._local_pin()
            require(self.start <= time.time() < self.end)
            self.status = self._pull()
            self._local_pin()
            require(self.start <= time.time() < self.end)
        except (ValueError, OSError, RuntimeError):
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
