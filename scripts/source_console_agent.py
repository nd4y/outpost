"""Narrow Linux CLI adapter for direct, single-copy sources."""
import base64
import ctypes
import errno
from functools import wraps
import hashlib
from inspect import getattr_static
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit


def require(ok):
    if not ok:
        raise ValueError("invalid source state")


class ExpiredGrant(RuntimeError):
    """Only a structurally valid, pinned profile can enter expiry diagnostics."""


def guarded(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except ExpiredGrant:
            raise ExpiredGrant("source operation failed") from None
        except Exception:
            # Paths, document contents and CLI errors must stay out of responses.
            raise RuntimeError("source operation failed") from None
    return call


def integer(value, low=1, high=(1 << 64) - 1):
    require(type(value) is int and low <= value <= high)
    return value


def identifier(value):
    require(re.fullmatch("[0-9a-f]{64}", value))
    return value


def binary(value, size):
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == size and base64.b64encode(raw).decode() == value)
    return raw


def unique(items):
    result = dict(items)
    require(len(result) == len(items))
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict))
    return obj


PROGRESS_PHASES = ("PLANNED", "CAPTURING", "SEALED", "WAITING_COPIES", "CHECKPOINTED",
                   "RELEASING", "RELEASED", "ACKNOWLEDGING", "COMPLETE")


def progress_sample(data):
    require(0 < len(data) <= 256)
    value = decode(data)
    require(value.pop("format") == "outpost-source-progress-1")
    fields = {"phase", "completedFiles", "totalFiles", "observedUnix"}
    phase = value["phase"]
    require(phase in PROGRESS_PHASES)
    total = integer(value["totalFiles"], 1, 4096)
    done = integer(value["completedFiles"], 0, total)
    integer(value["observedUnix"], 1, int(time.time()))
    if phase == "PLANNED":
        require(done == 0)
    elif phase != "CAPTURING":
        require(done == total)
    if set(value) != fields:
        require(set(value) == fields | {"currentFileBytes", "currentFileSize"}
                and phase == "CAPTURING" and done < total)
        size = integer(value["currentFileSize"], 1, 128 << 30)
        integer(value["currentFileBytes"], 1, size)
    return value


def attempt_seconds(value, source_limit=None):
    require(integer(value, 600, 86400) % 60 == 0)
    if source_limit is not None:
        require(value == 600 or source_limit > 64 << 20)
    return value


def manual_window(progress, source_limit=None):
    # Only explicit local attributes opt in. Older observers use ten minutes.
    seconds = attempt_seconds(getattr_static(progress, "attempt_seconds", 600), source_limit)
    end = integer(getattr_static(progress, "deadline_unix", 0), 0, 1 << 40)
    require(not end or time.time() < end)
    return seconds, end


def observed_run(argv, progress):
    """Only this locally launched child may be stopped. Its samples never certify a backup."""
    start = time.monotonic()
    seconds, end = manual_window(progress)
    if end:
        seconds = min(seconds, end - time.time())
        require(seconds > 0)
    deadline = start + seconds
    return _observed_child(argv, progress.observe, deadline, stop=progress.stop, end=end)


def observed_pass(argv, progress, timeout, *, end=0):
    def observe(sample):
        try:
            progress(sample)
        except Exception:
            # A failed display update must not interrupt the scheduled operation.
            pass

    return _observed_child(argv, observe, time.monotonic() + timeout, end=end + 60 if end else 0)


def _observed_child(argv, observe, deadline, *, stop=None, end=0):
    raw = bytearray()
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with reader, writer, selectors.DefaultSelector() as events:
        reader.setblocking(False)
        events.register(reader, selectors.EVENT_READ)
        fd = writer.fileno()
        with subprocess.Popen([*argv, "--capture-progress-fd", str(fd)], pass_fds=(fd,), env={},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as child:
            writer.close()
            try:
                events.register(child.stdout, selectors.EVENT_READ)
                stopping = False
                eof = False
                while child.poll() is None or not eof:
                    now = time.monotonic()
                    if stop is not None and not stopping and stop.is_set() and child.poll() is None:
                        child.terminate()
                        stopping = True
                        deadline = min(deadline, now + 30)
                    if now >= deadline or (end and time.time() >= end):
                        raise TimeoutError
                    for key, _ in events.select(min(0.1, deadline - now)):
                        if key.fileobj is child.stdout:
                            block = os.read(child.stdout.fileno(), 65536)
                            require(len(raw) + len(block) <= 1 << 20)
                            if not block:
                                events.unregister(child.stdout)
                                eof = True
                            raw.extend(block)
                        else:
                            try:
                                sample = progress_sample(reader.recv(257))
                            except (BlockingIOError, ValueError, KeyError, TypeError):
                                # A missing or malformed sample cannot affect a running job.
                                continue
                            observe(sample)
                require(child.returncode == 0)
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait()
    return bytes(raw)


def absolute(value):
    path = Path(value)
    require(path.is_absolute() and str(path) == str(value) and path.resolve() == path)
    return path


def private(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and 0 < info.st_size <= limit)
    return info


def read(path, limit):
    info = private(path, limit)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())))
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size)
    return raw


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ValueError("unexpected source state")


def install_private(directory, export, destination, *, exists_ok=False):
    # The caller has synced the export. A single rename keeps nlink == 1 even if
    # interrupted immediately after publication. Unsupported systems fail closed.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    rename_noreplace = 1
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        source = os.fsencode(export.relative_to(directory))
        target = os.fsencode(destination.relative_to(directory))
        if rename(fd, source, fd, target, rename_noreplace) != 0:
            error = ctypes.get_errno()
            if error != errno.EEXIST or not exists_ok:
                raise OSError(error, "private file installation failed")
        # Also cover a retry after publication but before the directory sync.
        os.fsync(fd)
    finally:
        os.close(fd)


def validate_schedule_config(config):
    local = {"format", "revision", "enabled", "intervalSeconds", "retrySeconds", "attemptSeconds", "startUnix"}
    assignment = {"assignmentService", "assignmentPolicy", "assignmentDigest", "assignmentRevision",
                  "assignmentAppliedUnix", "assignmentUntilUnix"}
    managed = local | assignment
    require(type(config) is dict and set(config) in (local, managed, managed | {"assignmentStartNow"}))
    require(config["format"] == "outpost-source-schedule-1" and type(config["enabled"]) is bool)
    integer(config["revision"], 1, (1 << 53) - 1)
    require(integer(config["intervalSeconds"], 900, 31536000) % 60 == 0)
    integer(config["retrySeconds"], 60, 60)
    attempt_seconds(config["attemptSeconds"])
    integer(config["startUnix"], 1, 1 << 40)
    if "assignmentService" in config:
        for name in ("assignmentService", "assignmentPolicy", "assignmentDigest"):
            identifier(config[name])
        integer(config["assignmentRevision"], 1, (1 << 53) - 1)
        applied = integer(config["assignmentAppliedUnix"], 1, 1 << 40)
        integer(config["assignmentUntilUnix"], applied + 1, 1 << 40)
        if "assignmentStartNow" in config:
            require(config["assignmentStartNow"] is True and config["startUnix"] == applied)
        else:
            require(config["startUnix"] == applied + config["intervalSeconds"])
        require(config["revision"] > 1)
    return config


def schedule_timeout(config, grant, deadline_unix):
    seconds = attempt_seconds(config["attemptSeconds"])
    integer(deadline_unix, 0, 1 << 40)
    if not config["enabled"]:
        # A paused pass only reconciles an already committed head locally.
        require(deadline_unix == 0)
        return 60
    until = min(grant["expiresUnix"], config.get("assignmentUntilUnix", grant["expiresUnix"]))
    now = time.time()
    require(now < until)
    timeout = min(seconds, until - now) + 60
    if deadline_unix:
        # Account for the pinned policy even on a ten-minute pass. Carry
        # the absolute cutoff separately across CLI capability negotiation.
        require(now < deadline_unix)
        # Go ends I/O at the cutoff. Allow the same local result write
        # margin as a grant or managed assignment timeout.
        timeout = min(timeout, deadline_unix - now + 60)
    return timeout


def assignment_bytes(document):
    require(type(document) is str and 4 <= len(document) <= 10924)
    raw = base64.b64decode(document, validate=True)
    require(0 < len(raw) <= 8192 and base64.b64encode(raw).decode() == document)
    return raw


def assignment_metadata(document, service, policy):
    """Bound untrusted input before persisting a pending operation. Only Go can install it."""
    raw = assignment_bytes(document)
    value = decode(raw)
    fields = {"format", "service", "publicKey", "tenant", "node", "domain", "source",
              "profile", "configurationDigest", "operationId", "actor", "revision",
              "enabled", "intervalMinutes", "issuedUnix", "expiresUnix", "signature"}
    if value.get("format") == "outpost-source-assignment-2":
        require(set(value) == fields | {"startNow"}
                and value["enabled"] is True and value["startNow"] is True)
    else:
        require(set(value) == fields and value["format"] == "outpost-source-assignment-1")
    require(value["service"] == identifier(service)
            and value["configurationDigest"] == identifier(policy) and type(value["enabled"]) is bool)
    for name in ("tenant", "node", "domain", "source", "profile", "operationId", "actor"):
        identifier(value[name])
    integer(value["revision"], 1, (1 << 53) - 1)
    integer(value["intervalMinutes"], 15, 525600)
    integer(value["expiresUnix"], integer(value["issuedUnix"], 1, 1 << 40) + 1, 1 << 40)
    binary(value["publicKey"], 32)
    binary(value["signature"], 64)
    return value, hashlib.sha256(raw).hexdigest()


def bound_assignment(grant, document, service, policy, minimum_minutes, *, refusing=False):
    order, digest = assignment_metadata(document, service, policy)
    require(order["tenant"] == grant["tenant"] and order["source"] == grant["source"]
            and order["profile"] == grant["profile"] and order["node"] == grant["ingress"]
            and order["domain"] == grant["trust"]["domain"]
            and order["issuedUnix"] <= time.time() < order["expiresUnix"])
    below_limit = order["intervalMinutes"] < integer(minimum_minutes, 15, 525600)
    require(below_limit is refusing)
    return order, digest


def check_assignment(config, order, digest):
    require(config["assignmentService"] == order["service"]
            and config["assignmentPolicy"] == order["configurationDigest"]
            and config["assignmentDigest"] == digest and config["assignmentRevision"] == order["revision"]
            and config["enabled"] == order["enabled"] and config["intervalSeconds"] == order["intervalMinutes"] * 60
            and config.get("assignmentStartNow", False) is order.get("startNow", False)
            and order["issuedUnix"] <= config["assignmentAppliedUnix"] < order["expiresUnix"]
            and config["assignmentUntilUnix"] == order["expiresUnix"])


def check_installation(document, config, order=None):
    value = decode(assignment_bytes(document))
    keys = ("tenant", "node", "domain", "source", "profile", "operationId")
    require(set(value) == {"format", *keys, "revision", "orderDigest", "localRevision", "appliedUnix", "signature"})
    for key in keys:
        identifier(value[key])
        require(order is None or value[key] == order[key])
    binary(value["signature"], 64)
    require(value["format"] == "outpost-source-assignment-receipt-1"
            and value["orderDigest"] == config["assignmentDigest"]
            and integer(value["revision"]) == config["assignmentRevision"]
            and integer(value["localRevision"]) == config["revision"]
            and integer(value["appliedUnix"]) == config["assignmentAppliedUnix"])


def refusal_data(document, grant):
    """Allow only the signed, public response to cross the control channel."""
    value = decode(assignment_bytes(document))
    scope = dict(tenant=grant["tenant"], node=grant["ingress"], domain=grant["trust"]["domain"],
                 source=grant["source"], profile=grant["profile"])
    require(set(value) == {"format", *scope, "operationId", "revision", "orderDigest",
                           "reason", "minimumMinutes", "signature"}
            and value["format"] == "outpost-source-assignment-refusal-1"
            and value["reason"] == "INTERVAL_BELOW_LOCAL_MINIMUM"
            and all(value[key] == identifier(expected) for key, expected in scope.items()))
    identifier(value["operationId"])
    identifier(value["orderDigest"])
    integer(value["revision"], 1, (1 << 53) - 1)
    integer(value["minimumMinutes"], 16, 525600)
    binary(value["signature"], 64)
    return value


def observation_data(document, grant):
    """Only transport the compact, public fields produced by the local signer."""
    raw = assignment_bytes(document)
    value = decode(raw)
    fields = ("format tenant node domain source profile operationId revision orderDigest localRevision "
              "observedUnix updatedUnix enabled hold blocked phase nextUnix retryUnix lastSequence "
              "lastGeneration lastCompletedUnix attempts errorCode signature").split()
    optional = {"retryUnix", "lastGeneration", "lastCompletedUnix", "errorCode"}
    require(list(value) == [k for k in fields if k not in optional or k in value]
            and raw == json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")
            and value["format"] == "outpost-source-observation-1")
    for key, expected in (("tenant", grant["tenant"]), ("node", grant["ingress"]),
                          ("domain", grant["trust"]["domain"]), ("source", grant["source"]),
                          ("profile", grant["profile"])):
        require(value[key] == identifier(expected))
    identifier(value["operationId"])
    identifier(value["orderDigest"])
    for key in ("revision", "localRevision", "attempts", "lastSequence"):
        integer(value[key], 0 if key in ("attempts", "lastSequence") else 1, (1 << 53) - 1)
    for key in ("enabled", "hold", "blocked"):
        require(type(value[key]) is bool)
    require(not value["hold"] or not value["enabled"])
    observed = integer(value["observedUnix"], 1, int(time.time()))
    _schedule_fields(value, value["enabled"], observed)
    binary(value["signature"], 64)
    return value


def schedule_result(status, profile):
    required = {"format", "profile", "config", "phase", "nextUnix", "lastSequence", "attempts", "updatedUnix"}
    optional = {"retryUnix", "lastGeneration", "lastCompletedUnix", "operation", "passID", "errorCode"}
    require(required <= set(status) <= required | optional)
    require(status["format"] == "outpost-source-schedule-state-1" and status["profile"] == profile)
    config = validate_schedule_config(status["config"])
    _schedule_fields(status, config["enabled"], int(time.time()))
    return status


def _schedule_fields(status, enabled, latest):
    phase = status["phase"]
    require(phase in ("READY", "RUNNING", "RETRY_WAIT") if enabled else phase == "PAUSED")
    integer(status["nextUnix"], 1, 1 << 40)
    updated = integer(status["updatedUnix"], 1, latest)
    integer(status["attempts"], 0)
    if integer(status["lastSequence"], 0):
        identifier(status["lastGeneration"])
        integer(status["lastCompletedUnix"], 1, updated)
    else:
        require("lastGeneration" not in status and "lastCompletedUnix" not in status)
    if "operation" in status:
        identifier(status["operation"])
    if "passID" in status:
        identifier(status["passID"])
    if "retryUnix" in status:
        retry = integer(status["retryUnix"], 1, 1 << 40)
        managed = "orderDigest" in status or "assignmentRevision" in status.get("config", {})
        require(phase in ("RUNNING", "RETRY_WAIT")
                or managed and status["attempts"] > 0 and retry <= status["nextUnix"])
    if phase == "RETRY_WAIT":
        require("retryUnix" in status and status["errorCode"] in (
            "CANCELLED", "TIMEOUT", "COPY_THRESHOLD_PENDING", "AUTHORITY_UNAVAILABLE", "CAPACITY",
            "SOURCE_CHANGED", "IO_UNAVAILABLE", "SCHEDULE_CHANGED", "EXPORT_NOT_ADVANCED", "REQUIRED_FILE_METADATA"))
    else:
        require("errorCode" not in status)


def check_limits(limits):
    capacity = integer(limits["capacity"], 16 << 20, 1 << 60)
    require(integer(limits["reserve"], 1 << 20) + integer(limits["spool"], 4 << 20)
            + integer(limits["telemetry"], 65536) < capacity)


def receiver_window(policy, grant):
    """Match the domain's exclusive control deadline, including offline use."""
    domain_id = identifier(grant["trust"]["domain"])
    require(type(policy["domains"]) is list)
    domain, = [item for item in policy["domains"] if item["trust"]["domain"] == domain_id]
    require(domain["trust"] == grant["trust"])
    start = integer(policy["notBefore"], 1, 1 << 40)
    end = integer(policy["expiresUnix"], start + 1, 1 << 40)
    # Zero is the Go wire default. Reject non-integral and out-of-policy
    # deadlines before falling back to the node expiry.
    deadline = integer(domain.get("offlineUntilUnix", 0), 0, end) or end
    start = max(start, integer(grant["notBefore"], 1, 1 << 40))
    end = min(deadline, integer(grant["expiresUnix"], 1, 1 << 40))
    require(start < end)
    return start, end


def validate_exclusions(paths):
    """Validate literal source-relative prefixes without rewriting file names."""
    require(type(paths) is list and len(paths) <= 32)
    for path in paths:
        require(type(path) is str and 0 < len(path) <= 1024 and path.isprintable()
                and len(path.encode("utf-8")) <= 1024 and not any(c in path for c in "\\*?[]"))
        for segment in path.split("/"):
            require(segment not in ("", ".", "..") and segment == segment.strip()
                    and not re.match(r"[A-Za-z]:", segment))
    require(len("\n".join(paths).encode("utf-8")) <= 4096)
    ordered = sorted(paths)
    # A sibling such as "a-b" can sort between "a" and "a/b".
    for i, path in enumerate(ordered):
        require(not any(path == parent or path.startswith(parent + "/") for parent in ordered[:i]))
    return ordered


def parse_exclusions(text):
    """Accept textarea CRLF or LF and at most one optional final newline."""
    require(type(text) is str and len(text) <= 4096 + 33)
    if not text:
        return []
    lines = text.replace("\r\n", "\n").removesuffix("\n").split("\n")
    return validate_exclusions(lines)


def selection_rules(domain, paths):
    require(type(domain) is str)
    rules = [dict(prefix=".", domain=identifier(domain))]
    rules.extend(dict(prefix=path, deny=True) for path in validate_exclusions(paths))
    return rules


def check_grant(grant, local, profile):
    _check_grant_fields(grant, local, profile)
    require(grant["notBefore"] <= int(time.time()) < grant["expiresUnix"])


def _check_grant_fields(grant, local, profile, *, companion=None):
    # This profile carries an ingress identity, not a node class. The operator
    # verifies its trusted placement in the separately signed worker policy.
    require(grant["format"] == "outpost-ingress-authority-1" and grant["source"] == identifier(local["node"])
            and grant["profile"] == identifier(profile["id"]) and grant["source"] != identifier(grant["ingress"]))
    identifier(grant["tenant"])
    integer(grant["revision"])
    integer(grant["maxBytes"], 1, integer(grant["maxObjects"], 1, 32768) * (8 << 20))
    start = integer(grant["notBefore"])
    require(start < integer(grant["expiresUnix"], 1, 1 << 40))
    binary(grant["signature"], 64)
    trust = grant["trust"]
    integer(trust["epoch"])
    identifier(trust["repository"])
    require(len({binary(local["ownerPublicKey"], 32), binary(trust["writer"], 32),
                 binary(trust["maintenance"], 32)}) == 3)
    domain = identifier(trust["domain"])
    targets = profile["copyTargets"]
    require(integer(profile["minimumCopies"]) == 1)
    if companion is None:
        require(targets == [grant["ingress"]])
    else:
        pair = [grant["ingress"], identifier(companion)]
        require(pair[0] != pair[1] and (targets == pair or targets == pair[::-1]))
    selection = profile["selection"]
    integer(selection["entryLimit"], 1, 32768)
    require(set(selection) <= {"rules", "domains", "entryLimit", "labels"} and not selection.get("labels"))
    require(list(selection["domains"]) == [domain] and selection["domains"][domain] is True)
    rules = selection["rules"]
    require(type(rules) is list and 1 <= len(rules) <= 33 and all(type(item) is dict for item in rules))
    rule = rules[0]
    require(set(rule) <= {"prefix", "domain", "priority", "deny", "labels"}
            and rule.get("prefix") == "." and rule.get("domain") == domain and rule.get("deny", False) is False
            and not rule.get("labels") and rule.get("priority", 0) == 0)
    # Keep the older root-only encoding. Extra rules may only narrow its scope.
    if len(rules) > 1:
        require(all(item.get("deny") is True for item in rules[1:]))
        require(rules == selection_rules(domain, [item.get("prefix") for item in rules[1:]]))


def _renewal_candidate(raw, anchor):
    candidate = decode(raw)
    changing = {"revision", "notBefore", "expiresUnix", "signature"}
    fixed = {"format", "profile", "tenant", "source", "ingress", "maxBytes", "maxObjects", "trust"}
    require(set(candidate) == set(anchor) == changing | fixed
            and set(candidate["trust"]) == {"domain", "repository", "epoch", "writer", "maintenance"})
    # Match ingress.SameAuthorityScope without accepting True as the integer 1.
    def scope(grant):
        return json.dumps({key: grant[key] for key in fixed}, sort_keys=True, allow_nan=False)

    require(scope(candidate) == scope(anchor))
    integer(candidate["revision"], anchor["revision"] + 1)
    start = integer(candidate["notBefore"])
    require(start <= time.time() < integer(candidate["expiresUnix"], start + 1, 1 << 40))
    binary(candidate["signature"], 64)
    return candidate


def _check_renewal(result, anchor, anchor_digest, candidate, digest):
    fields = {"format", "profile", "anchorDigest", "currentDigest", "currentRevision", "currentExpiresUnix",
              "candidateDigest", "candidateRevision", "candidateNotBefore", "candidateExpiresUnix",
              "phase", "sequence", "applied"}
    require(result["format"] == "outpost-source-renewal-review-1" and result["profile"] == anchor["profile"]
            and result["anchorDigest"] == anchor_digest and result["candidateDigest"] == digest
            and integer(result["candidateRevision"]) == candidate["revision"]
            and integer(result["candidateNotBefore"]) == candidate["notBefore"]
            and integer(result["candidateExpiresUnix"]) == candidate["expiresUnix"]
            and type(result["applied"]) is bool)
    current = identifier(result["currentDigest"])
    revision = integer(result["currentRevision"], anchor["revision"], candidate["revision"])
    end = integer(result["currentExpiresUnix"], 1, 1 << 40)
    if revision == anchor["revision"]:
        require(current == anchor_digest and end == anchor["expiresUnix"])
    else:
        require(current != anchor_digest)
    sequence = integer(result["sequence"], 0)
    if sequence:
        fields.add("generation")
        identifier(result["generation"])
    if result["phase"] in ("PREPARING", "ACTIVE"):
        require(result["applied"] and sequence < (1 << 64) - 1)
    else:
        require(result["phase"] == ("COMPLETE" if sequence else "IDLE"))
    if result["applied"]:
        require(current == digest and revision == candidate["revision"] and end == candidate["expiresUnix"])
    else:
        fields.add("approval")
        identifier(result["approval"])
        require(current != digest and revision < candidate["revision"] and end < candidate["expiresUnix"])
    require(set(result) == fields)


def _applied_review(proposal):
    result = dict(proposal, applied=True, currentDigest=proposal["candidateDigest"],
                  currentRevision=proposal["candidateRevision"], currentExpiresUnix=proposal["candidateExpiresUnix"])
    del result["approval"]
    return result


class _ExportUnchanged(Exception):
    """Only raised for the exact prepared source-next refusal."""


def _prepared_method(config, source, runtime, checkpoints, private_files, limit):
    profile, prepared = config["profile"], config["prepared"]
    require(set(prepared) == {"trust", "manifestFile"} and len(profile["selection"]["rules"]) == 1)
    trust = prepared["trust"]
    method = trust["method"]
    require(re.fullmatch(r"[a-z0-9._-]{1,64}", method) and trust["profile"] == profile["id"]
            and trust["origin"] == profile["origin"])
    keys = {"method", "profile", "origin", "producer", "maxFiles", "maxBytes"}
    if "requiredFileXattrs" in trust:
        attrs = trust["requiredFileXattrs"]
        require(type(attrs) is list and 1 <= len(attrs) <= 64)
        for index, name in enumerate(attrs):
            require(type(name) is str and len(name) <= 255 and (not index or attrs[index - 1] < name)
                    and (name == "system.posix_acl_access" or re.fullmatch(r"user\.[a-zA-Z0-9._-]+", name)))
        keys.add("requiredFileXattrs")
    binary(trust["producer"], 32)
    integer(trust["maxFiles"], 1, 4096)
    integer(trust["maxBytes"], 1, limit)
    if method == "btrfs-readonly-snapshot-v1":
        require(set(trust) == keys | {"snapshotOrigin"} and profile["consistency"] == "filesystem"
                and re.fullmatch("[a-f0-9]{32}", trust["snapshotOrigin"]) and trust["snapshotOrigin"] != "0" * 32)
    else:
        require(set(trust) == keys and profile["consistency"] == "application")
    # The producer rotates this pointer. Bind its path, never its current
    # bytes. Go verifies the signature and freezes the selected manifest.
    pointer = absolute(prepared["manifestFile"])
    require(len(os.fsencode(pointer)) <= 4095 and pointer not in private_files
            and not any(pointer.is_relative_to(path) for path in (source, runtime, checkpoints.parent)))
    try:
        private(pointer, 1 << 20)
    except FileNotFoundError:
        # Resume and receipt checks use the frozen copy, even between exports.
        pass
    return method


def _prepared_status(result, method):
    phase = result["phase"]
    if method is None or phase == "IDLE":
        require("prepared" not in result)
        return
    proof = result["prepared"]
    require(set(proof) == {"method", "producerSequence", "snapshotUnix", "completedUnix", "attestation"}
            and proof["method"] == method and proof["attestation"] == "producer-signed")
    integer(proof["producerSequence"])
    instant = integer(proof["snapshotUnix"])
    integer(proof["completedUnix"], instant, int(time.time()))
    if phase in ("ACTIVE", "COMPLETE"):
        require(integer(result["milestones"]["snapshotUnix"]) == instant)
    else:
        require("milestones" not in result)


def _direct_origin(origin):
    require(type(origin) is str and origin.isascii() and all(32 < ord(c) < 127 for c in origin))
    url = urlsplit(origin)
    require(url.scheme == "https" and url.hostname and url.username is None and "\\" not in url.netloc
            and origin == "https://" + url.netloc and (url.port is None or url.port > 0))
    return url.hostname.rstrip("."), url.port or 443


def _standby_grant(config, primary, source, runtime, checkpoints, files):
    companion = config["companionIngress"]
    require(set(companion) == {"endpoint", "authorityFile"}
            and _direct_origin(companion["endpoint"]) != _direct_origin(config["endpoint"]))
    path = absolute(companion["authorityFile"])
    require(path not in files and not any(path.is_relative_to(p) for p in (source, runtime, checkpoints)))
    raw = read(path, 16 << 10)
    other = decode(raw)
    # Mirror the pair admitted by the native agent. Go verifies both owner
    # signatures before it selects an ingress or opens an existing head.
    fields = {"format", "profile", "tenant", "source", "ingress", "revision", "maxBytes",
              "maxObjects", "notBefore", "expiresUnix", "signature", "trust"}
    require(set(primary) == set(other) == fields
            and set(primary["trust"]) == {"domain", "repository", "epoch", "writer", "maintenance"})
    for grant, partner in ((primary, other), (other, primary)):
        _check_grant_fields(grant, config["local"], config["profile"], companion=partner["ingress"])
    require(dict(primary, ingress=other["ingress"], signature=other["signature"]) == other)
    return other, hashlib.sha256(raw).digest()


class Agent:
    def __init__(self, op: Path, profile: Path, checkpoints: Path):
        self.op, self.profile, self.checkpoints = op, profile, checkpoints
        self.revision = None
        self._binding = None
        self.exclusions = ()
        self.export_method = None
        self.required_metadata = False
        self.consistency = None
        self._confirmed_export = None
        self.standby = False
        self._companion = None
        self.standby_binding = None
        self._confirmed_receiver = None
        self.schedule_owned = False
        self.local_prepared_schedule = False
        self.policy_file: Path | None = None
        self._renewal_pin = None
        self._renewal_policies = None
        self._proposal = None
        self._apply_attempted = False
        self._renewed_head = None

    def _scope(self):
        if self._renewal_pin is not None:
            require(self._renewed_head is not None)
            limit, _, _, candidate, _ = self._renewal_material(self._renewal_pin[0])
            return candidate, limit
        grant, limit, _ = self._profile_scope()
        now = int(time.time())
        require(grant["notBefore"] <= now)
        if now >= grant["expiresUnix"]:
            raise ExpiredGrant
        return grant, limit

    def _profile_scope(self, candidate_path=None):
        executable = absolute(self.op).stat()
        require(stat.S_ISREG(executable.st_mode) and os.access(self.op, os.X_OK)
                and not executable.st_mode & 0o022)
        directory = absolute(self.checkpoints).stat()
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                and stat.S_IMODE(directory.st_mode) == 0o700)
        raw = read(absolute(self.profile), 65536)
        config = decode(raw)
        prepared = config["format"] == "outpost-source-agent-prepared-1"
        allowed = {"format", "profile", "tree", "local", "dataKeyFile", "writerKeyFile", "authorityFile",
                   "endpoint", "limits", "ingressBodyBytesPerSecond"}
        standby = "standby" in config
        if standby:
            require(config["standby"] is True and not prepared and not self.schedule_owned
                    and candidate_path is None and self._renewal_pin is None)
            allowed.update(("standby", "companionIngress"))
        if prepared:
            require(candidate_path is None and self._renewal_pin is None and self._renewal_policies is None
                    and self.policy_file is None and (not self.schedule_owned or self.local_prepared_schedule is True))
            allowed.add("prepared")
        else:
            require(config["format"] == "outpost-source-agent-1")
        require(set(config) <= allowed)
        _direct_origin(config["endpoint"])
        rate = integer(config.get("ingressBodyBytesPerSecond", 0), 0, 1 << 30)
        require(rate == 0 or rate >= 1 << 20)
        check_limits(config["limits"])
        local, profile, tree = config["local"], config["profile"], config["tree"]
        require(local["format"] == "outpost-bootstrap-2" and local["credentialFiles"] == {}
                and set(local) <= {"format", "directory", "volume", "node", "ownerPublicKey",
                                   "certificateFile", "privateKeyFile", "caFile", "credentialFiles"})
        require(set(profile) <= {"id", "origin", "view", "consistency", "selection", "maxSourceBytes",
                                 "releasePolicy", "minimumCopies", "copyTargets"}
                and (prepared or profile["consistency"] == "best-effort") and profile.get("view", "") == ""
                and profile.get("releasePolicy", "") == "")
        require(tree["format"] == "outpost-best-effort-tree-1" and tree["origin"] == identifier(profile["origin"]))
        source, runtime = absolute(tree["path"]), absolute(local["directory"])
        volume = local["volume"]
        require(volume["format"] == "outpost-volume-1" and volume["scope"] == local["node"]
                and runtime.is_relative_to(absolute(volume["root"])) and runtime != Path(volume["root"]))
        # Only the console's durable, reviewed plan may opt this agent in.
        require(type(self.schedule_owned) is bool)
        if not self.schedule_owned:
            absent(runtime / "state" / "schedule.json")
        require(source.is_dir() and runtime.parent.is_dir())
        require(not source.is_relative_to(runtime) and not source.is_relative_to(self.checkpoints)
                and not self.checkpoints.is_relative_to(runtime) and not runtime.is_relative_to(self.checkpoints))
        grant_path = absolute(config["authorityFile"])
        require(not self.checkpoints.is_relative_to(source) and not runtime.is_relative_to(source))
        files = (self.profile, grant_path, absolute(config["dataKeyFile"]), absolute(config["writerKeyFile"]),
                 absolute(local["privateKeyFile"]), absolute(local["certificateFile"]), absolute(local["caFile"]))
        if candidate_path is not None:
            candidates = (candidate_path, *(self._renewal_policies or ()))
            require(len(set(candidates)) == len(candidates))
            for path in candidates:
                require(path not in files and not path.is_relative_to(source)
                        and not path.is_relative_to(runtime) and not path.is_relative_to(self.checkpoints))
        for path in files:
            require(not path.is_relative_to(source))
            private(path, 1 << 20)
        signed = read(grant_path, 16 << 10)
        grant = decode(signed)
        companion, second = None, None
        if standby:
            companion, second = _standby_grant(config, grant, source, runtime, self.checkpoints, (*files, self.op))
        else:
            _check_grant_fields(grant, local, profile)
        limit = integer(profile["maxSourceBytes"], 1, 1 << 60)
        method = _prepared_method(config, source, runtime, self.checkpoints, (*files, self.op), limit) if prepared else None
        digest = hashlib.sha256(signed).digest()
        binding = (hashlib.sha256(raw).digest(), digest, second, directory.st_dev,
                   directory.st_ino, executable.st_dev, executable.st_ino, executable.st_ctime_ns)
        require(self._binding is None or self._binding == binding)
        self._binding = binding
        self.standby = standby
        self._companion = companion
        self.standby_binding = digest + second if standby else None
        self.export_method = method
        self.required_metadata = prepared and "requiredFileXattrs" in config["prepared"]["trust"]
        self.consistency = profile["consistency"]
        self.exclusions = tuple(rule["prefix"] for rule in profile["selection"]["rules"][1:])
        self._runtime = runtime
        self._anchor_not_before = grant["notBefore"]
        return grant, limit, digest.hex()

    @guarded
    def validate(self) -> int:
        limit = self._scope()[1]
        if self.required_metadata:
            require(self._call("version")["preparedMetadataExport"] == "outpost-prepared-export-2")
        return limit

    def _installed_entry(self):
        # A fresh setup has no journal. Go authenticates the existing signed state.
        directory = absolute(self._runtime / "state")
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700)
        return private(directory / "agent.json", 2 << 20)

    def _expired_scope(self):
        require(self._renewal_pin is None)
        grant, limit, digest = self._profile_scope()
        require(self.export_method is None and not self.standby)
        require(int(time.time()) >= grant["expiresUnix"] and re.fullmatch("[0-9a-f]{40}", self.revision))
        entry = self._installed_entry()
        return (limit, grant["profile"], digest, grant["expiresUnix"], self.revision,
                entry.st_dev, entry.st_ino, entry.st_ctime_ns, entry.st_size)

    @guarded
    def expired_status(self) -> tuple[int, dict]:
        before = self._expired_scope()
        result = self._call("source-expired-status")
        require(before == self._expired_scope())
        limit, profile, digest, expires = before[:4]
        fields = {"format", "profile", "authorityDigest", "expiresUnix", "phase", "sequence", "action"}
        sequence = integer(result["sequence"], 0)
        if sequence:
            fields.add("generation")
            identifier(result["generation"])
        phase = result["phase"]
        actions = {"IDLE": "RENEW_AUTHORITY", "COMPLETE": "RENEW_AUTHORITY",
                   "PREPARING": "RETIRE_UNSTARTED", "ACTIVE": "RECONCILE_RECEIVER"}
        require(set(result) == fields and result["format"] == "outpost-source-expired-status-1"
                and result["profile"] == profile and result["authorityDigest"] == digest
                and integer(result["expiresUnix"]) == expires and result["action"] == actions[phase])
        if phase in ("IDLE", "COMPLETE"):
            require((sequence == 0) == (phase == "IDLE"))
        else:
            require(sequence < (1 << 64) - 1)
        return limit, result

    def bind_renewal(self, previous, policy):
        require(self.schedule_owned is True and self.policy_file is None and self._renewal_policies is None
                and self._renewal_pin is None and isinstance(previous, Path) and isinstance(policy, Path))
        self._renewal_policies = (absolute(previous), absolute(policy))

    def _renewal_material(self, path):
        require(self.schedule_owned is (self._renewal_policies is not None) and self.policy_file is None
                and re.fullmatch("[0-9a-f]{40}", self.revision) and isinstance(path, Path))
        path = absolute(path)
        anchor, limit, anchor_digest = self._profile_scope(path)
        self._installed_entry()
        raw = read(path, 16 << 10)
        digest = hashlib.sha256(raw).hexdigest()
        candidate = _renewal_candidate(raw, anchor)
        pin = (path, digest, self.revision, self.op, self.profile, self.checkpoints)
        if self._renewal_policies is not None:
            from source_control import LIMIT
            pin += tuple((p, hashlib.sha256(read(absolute(p), LIMIT)).hexdigest()) for p in self._renewal_policies)
        require(self._renewal_pin is None or pin == self._renewal_pin)
        self._renewal_pin = pin
        return limit, anchor, anchor_digest, candidate, digest

    def _schedule_renewal(self, path, approval):
        previous, policy = self._renewal_policies
        doc = dict(format="outpost-source-schedule-renewal-input-1", authorityFile=str(path),
                   previousPolicyFile=str(previous), policyFile=str(policy))
        # Match the canonical path encoding required by the Go decoder.
        text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        for char in "<>&\u2028\u2029":
            text = text.replace(char, "\\u%04x" % ord(char))
        with tempfile.NamedTemporaryFile(dir=self.checkpoints, mode="wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text.encode())
            stream.flush()
            if approval is None:
                return self._call("source-schedule-renewal-preview", "--input", Path(stream.name))
            return self._call("source-schedule-renewal-apply", "--input", Path(stream.name), "--sha256", approval)

    def _renewal_request(self, path, approval=None):
        before = self._renewal_material(path)
        if self._renewal_policies is not None:
            reply = self._schedule_renewal(path, approval)
        elif approval is None:
            reply = self._call("source-renewal-preview", "--input", str(path))
        else:
            reply = self._call("source-renewal-apply", "--input", str(path), "--sha256", approval)
        require(before == self._renewal_material(path))
        common = reply.copy()
        if self._renewal_policies is not None:
            previous, policy = self._renewal_pin[-2:]
            require(common["format"] == "outpost-source-schedule-renewal-review-1"
                    and common.pop("previousPolicy") == previous[1] and common.pop("policy") == policy[1]
                    and previous[1] != policy[1])
            integer(common.pop("policyRevision"), before[3]["revision"], (1 << 53) - 1)
            integer(common.pop("policyExpiresUnix"), int(time.time()) + 1, before[3]["expiresUnix"])
            config = validate_schedule_config(common.pop("schedule"))
            require("assignmentDigest" not in config and (common["applied"] or not config["enabled"]))
            attempt_seconds(config["attemptSeconds"], before[0])
            common["format"] = "outpost-source-renewal-review-1"
        _check_renewal(common, *before[1:])
        return before[0], reply

    @guarded
    def renewal_review(self, path: Path) -> tuple[int, dict]:
        limit, result = self._renewal_request(path)
        if result["applied"]:
            if self._renewed_head is None:
                if self._proposal is not None:
                    require(result == _applied_review(self._proposal))
                self._renewed_head = (result["sequence"], result.get("generation", ""))
        else:
            require(not self._apply_attempted and self._renewed_head is None
                    and (self._proposal is None or self._proposal == result))
            self._proposal = result.copy()
        return limit, result

    @guarded
    def renewal_apply(self, approval: str) -> dict:
        # Consume this confirmation even if the acknowledgement is lost. A
        # subsequent read can recover the committed state without another write.
        proposal = self._proposal
        require(not self._apply_attempted and self._renewed_head is None
                and proposal is not None and identifier(approval) == proposal["approval"])
        path = self._renewal_pin[0]
        _, current = self._renewal_request(path)
        require(current == proposal)
        expected = _applied_review(proposal)
        self._apply_attempted = True
        _, committed = self._renewal_request(path, approval)
        require(committed == expected)
        _, result = self._renewal_request(path)
        require(result == expected)
        self._renewed_head = (result["sequence"], result.get("generation", ""))
        return result

    def _call(self, command, *args, progress=None, pass_timeout=660, pass_end=0):
        options = () if command in ("version", "help") else ("--bootstrap", self.profile, *args)
        argv = [self.op, command, *options]
        timeout = {"source-run": 600, "source-schedule-pass": pass_timeout, "source-schedule-observe": 10}.get(command, 60)
        if progress is not None and command == "source-schedule-pass":
            require(self.schedule_owned is True and callable(progress) and len(args) == 2 and args[0] == "--input")
            # A pinned older CLI may support manual samples only. Decide before
            # launching the pass. Never retry a child to negotiate telemetry.
            capabilities = self._call("help")
            require(capabilities["format"] == "outpost-cli-1")
            if "scheduleProgress" not in capabilities:
                progress = None
            else:
                require(capabilities["scheduleProgress"] == "outpost-source-progress-1")
        if pass_end:
            require(command == "source-schedule-pass")
            remaining = pass_end - time.time()
            require(remaining > 0)
            timeout = min(timeout, remaining + 60)
        if progress is not None and command == "source-schedule-pass":
            raw = observed_pass(argv, progress, timeout, end=pass_end)
        elif progress is not None:
            require(command == "source-run" and not args and self.schedule_owned is False)
            raw = observed_run(argv, progress)
        else:
            if command == "source-run" and self._renewed_head is not None:
                timeout = min(timeout, self._scope()[0]["expiresUnix"] - time.time())
                require(timeout > 0)
            if command == "source-next" and self.export_method is not None:
                child = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env={}, check=False, timeout=timeout)
                if child.returncode == 5 and not child.stdout and len(child.stderr) <= 512:
                    error = decode(child.stderr)
                    if (error == {"format": "outpost-cli-1", "error": {"code": "EXPORT_NOT_ADVANCED", "exitCode": 5}}
                            and type(error["error"]["exitCode"]) is int):
                        raise _ExportUnchanged
                require(child.returncode == 0 and not child.stderr)
                raw = child.stdout
            else:
                raw = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     env={}, check=True, timeout=timeout).stdout
        require(len(raw) <= 1 << 20)
        envelope = decode(raw)
        if command in ("source-expired-status", "source-renewal-preview", "source-renewal-apply",
                       "source-schedule-renewal-preview", "source-schedule-renewal-apply"):
            require(set(envelope) == {"format", "revision", "result"})
        require(envelope["format"] == "outpost-cli-1" and isinstance(envelope["result"], dict)
                and (self.revision is None or envelope["revision"] == self.revision))
        return envelope["result"]

    @guarded
    def verify_manual_cli(self):
        # A mismatched CLI must refuse before source-next creates a durable intent.
        require(self.schedule_owned is False)
        self._scope()
        help_info = self._call("help")
        require(help_info["format"] == "outpost-cli-1"
                and help_info["sourceProgress"] == "outpost-source-progress-1")

    def _receiver_grant(self, primary, node):
        if node == primary["ingress"]:
            return primary
        require(self.standby and self._companion is not None and node == self._companion["ingress"])
        return self._companion

    def _status(self, grant, command="source-status", *args, progress=None):
        require(self._scope()[0] == grant)
        if command == "source-status":
            args = ("--primary-ingress-readback",)
        result = self._call(command, *args) if progress is None else self._call(command, *args, progress=progress)
        require(result["profile"] == grant["profile"] and "writerFence" not in result
                and not result.get("supersededReceivers"))
        if self._renewed_head is None:
            require(result["format"] == "outpost-source-agent-1" and "authorityRevision" not in result)
        else:
            require(self._scope()[0] == grant and result["format"] == "outpost-source-agent-2"
                    and integer(result["authorityRevision"]) == grant["revision"]
                    and "supersededReceivers" not in result)
        if self.schedule_owned or self._renewed_head is not None:
            require(not ({"receivers", "pendingReclaims"} & set(result)))
            if "prepared" in result:
                require(self.schedule_owned and self.local_prepared_schedule is True
                        and self.export_method is not None and self._renewed_head is None)
        seq = integer(result["sequence"], 0)
        generation = result.get("generation", "")
        if seq:
            identifier(generation)
        else:
            require(generation == "")
        if self._renewed_head is not None:
            prior, original = self._renewed_head
            require((seq == prior and generation == original) or (seq > prior and generation != original))
        phase = result["phase"]
        require(phase in ("IDLE", "PREPARING", "ACTIVE", "COMPLETE", "ABANDONED"))
        if phase == "IDLE":
            require(seq == 0 and "operation" not in result)
            if self.standby:
                require("receiver" not in result)
        else:
            self._receiver_grant(grant, result["receiver"])
            identifier(result["operation"])
        if phase in ("PREPARING", "ACTIVE"):
            pending = result["pending"]
            require(integer(pending["intentExpiresUnix"]) <= grant["expiresUnix"])
        else:
            require("pending" not in result)
        if phase == "COMPLETE":
            require(seq > 0)
        _prepared_status(result, self.export_method)
        if self.export_method is not None or self.standby:
            require(not ({"receivers", "pendingReclaims", "supersededReceivers"} & set(result)))
        return result

    @staticmethod
    def _resumable(state):
        pending = state.get("pending")
        return (pending is not None and pending["action"] == "RESUME"
                and int(time.time()) < pending["intentExpiresUnix"])

    @guarded
    def initialize(self):
        require(self.schedule_owned is False and self._renewal_pin is None)
        grant, _ = self._scope()
        require(not any(self.checkpoints.iterdir()))
        if self.revision is not None:
            require(self._call("version")["revision"] == self.revision)
        require(self._status(grant, "source-init")["phase"] == "IDLE")

    @guarded
    def status(self) -> dict:
        grant, _ = self._scope()
        state = self._status(grant)
        if state["sequence"]:
            self._existing_checkpoint(grant, state)
        return dict(phase=state["phase"], sequence=state["sequence"], generation=state.get("generation", ""),
                    resumable=self._resumable(state))

    def confirmed_export(self, sequence, generation):
        item = self._confirmed_export
        if self.export_method is not None and item and item[:2] == (sequence, generation):
            return item[2].copy()
        return None

    def confirmed_receiver(self, sequence, generation):
        item = self._confirmed_receiver
        if self.standby and item is not None and (sequence, generation) == item[:2]:
            return dict(sequence=sequence, generation=generation, role=item[2])
        return None

    def _existing_checkpoint(self, grant, state):
        if self._renewed_head is not None or self.export_method is not None or self.standby:
            return self._verified_checkpoint(grant, state, False)
        return self._checkpoint(grant, state)

    def _checkpoint(self, grant, state, raw=None, *, retained=False):
        # The Go agent verifies the writer signature over the canonical
        # checkpoint on every head load, including source-checkpoint. Compare
        # the private export to that authenticated head and its readback.
        sequence, generation = state["sequence"], state["generation"]
        cp = decode(raw if raw is not None else read(self.checkpoints / f"{sequence}.json", 65536))
        trust = grant["trust"]
        require(cp["format"] == "outpost-source-job-1" and cp["profile"] == grant["profile"]
                and cp["domain"] == trust["domain"] and cp["repository"] == trust["repository"]
                and integer(cp["epoch"]) == trust["epoch"] and integer(cp["sequence"]) == sequence
                and cp["generation"] == generation and cp["view"] == identifier(cp["operation"]))
        binary(cp["signature"], 64)
        receipt = cp["receipt"]
        if self.standby:
            # An active successor may be using the other ingress. Its
            # predecessor remains bound to the receiver in the signed head.
            grant = self._receiver_grant(grant, receipt["ingress"])
            if state["phase"] == "COMPLETE":
                require(state["receiver"] == grant["ingress"])
        # A retained checkpoint can predate renewal. Only the exact signed
        # head reopened by Go is eligible, never a newly advanced capture.
        earliest = grant["notBefore"]
        if retained and self._renewed_head == (sequence, generation):
            earliest = self._anchor_not_before
        verified = integer(receipt["verifiedAt"], earliest, int(time.time()))
        if self.standby:
            require(verified < grant["expiresUnix"])
        require(receipt["operation"] == cp["operation"] and receipt["generation"] == generation
                and receipt["ingress"] == grant["ingress"] and receipt["domain"] == trust["domain"]
                and receipt["tenant"] == grant["tenant"])
        require(cp["copies"] == [dict(target=grant["ingress"], generation=generation,
                                     verification="ciphertext-readback", observedUnix=verified)])
        if state["phase"] == "COMPLETE":
            milestones = state["milestones"]
            require(cp["operation"] == state["operation"] and milestones["firstReplicaVerifiedUnix"] == verified
                    and milestones["replicas"] == [dict(target=grant["ingress"], verifiedUnix=verified)])
        return verified

    @guarded
    def capture(self, previous: int, resume: bool = False, *, progress=None) -> dict:
        require(self.schedule_owned is False)
        integer(previous, 0, (1 << 64) - 2)
        require(type(resume) is bool)
        grant, limit = self._scope()
        if progress is not None:
            _, end = manual_window(progress, limit)
        head = self._status(grant)
        require(head["sequence"] == previous)
        if progress is not None:
            require(head.get("generation", "") == progress.generation)
        output = self.checkpoints / f"{previous + 1}.json"
        absent(output)
        if previous:
            self._existing_checkpoint(grant, head)
        if resume:
            pending = head
        else:
            require(head["phase"] == ("COMPLETE" if previous else "IDLE"))
            try:
                pending = self._status(grant, "source-next")
            except _ExportUnchanged:
                # The refusal alone is not a receipt. Reopen this exact
                # completed operation and compare its authenticated export.
                require(self.export_method is not None and previous > 0)
                current = self._status(grant)
                require(all(current[k] == head[k] for k in ("phase", "sequence", "generation", "operation", "prepared")))
                self._verified_checkpoint(grant, current, False)
                return dict(sequence=previous, generation=head["generation"], unchanged=True)
        require(self._resumable(pending) and pending["sequence"] == previous
                and pending.get("generation") == head.get("generation"))
        if progress is not None:
            # The intent cannot outlive this profile's grant (checked in _status).
            progress.deadline_unix = min(end or grant["expiresUnix"], pending["pending"]["intentExpiresUnix"])
            progress.bind(pending["operation"], head.get("generation", ""))
        try:
            completed = self._status(grant, "source-run", progress=progress)
        finally:
            if progress is not None:
                progress.verifying()
        require(completed["phase"] == "COMPLETE" and completed["operation"] == pending["operation"]
                and completed["sequence"] == previous + 1 and completed["generation"] != head.get("generation"))
        state = self._status(grant)
        require(all(state[key] == completed[key] for key in ("phase", "sequence", "generation", "operation")))
        if self.standby:
            require(state["receiver"] == completed["receiver"])
            if pending["phase"] == "ACTIVE":
                require(state["receiver"] == pending["receiver"])
        self._verified_checkpoint(grant, state, True)
        return dict(sequence=state["sequence"], generation=state["generation"])

    @guarded
    def recover_manual(self, operation, previous, generation):
        """Reconcile only an already selected manual operation. Never initiate or resume one."""
        require(self.schedule_owned is False)
        identifier(operation)
        integer(previous, 0, (1 << 64) - 2)
        if previous:
            identifier(generation)
        else:
            require(generation == "")
        grant, _ = self._scope()
        state = self._schedule_state(grant)
        require(state["operation"] == operation)
        seq, current = state["sequence"], state.get("generation", "")
        if state["phase"] == "COMPLETE":
            require(seq == previous + 1 and current != generation)
            self._verified_checkpoint(grant, state, True)
            return dict(sequence=seq, generation=current, resumable=False)
        require(self._resumable(state) and seq == previous and current == generation)
        if seq:
            self._verified_checkpoint(grant, state, False)
        return dict(sequence=seq, generation=current, resumable=True)

    def _schedule_scope(self, config=None):
        require(self.schedule_owned is True)
        grant, limit = self._scope()
        if config is not None:
            if self.export_method is not None:
                require("assignmentDigest" not in config)
            attempt_seconds(config["attemptSeconds"], limit)
        directory = absolute(self._runtime / "state")
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700)
        return grant, directory / "schedule.json"

    def _schedule_status(self, grant, path):
        # Only absence of this particular file means "no schedule". Failure
        # to open the store or verify a present schedule is an error.
        try:
            path.lstat()
        except FileNotFoundError:
            require(path.parent.is_dir())
            return None
        private(path, 16384)
        result = schedule_result(self._call("source-schedule-status"), grant["profile"])
        self._schedule_scope(result["config"])
        return result

    @guarded
    def schedule_status(self) -> dict | None:
        return self._schedule_status(*self._schedule_scope())

    def _schedule_command(self, command, document, *, deadline_unix=0, progress=None):
        if self.export_method is not None:
            require(self.local_prepared_schedule is True and command in ("source-schedule-set", "source-schedule-pass"))
        if command == "source-schedule-pass":
            grant, _ = self._schedule_scope(document["config"])
            if integer(deadline_unix, 0, 1 << 40):
                # The input is specific to one pass. Never persist this
                # deadline in the schedule or change its signed assignment.
                deadline_unix = min(deadline_unix, grant["expiresUnix"],
                                    document["config"].get("assignmentUntilUnix", deadline_unix))
                document = dict(document, deadlineUnix=deadline_unix)
        with tempfile.NamedTemporaryFile(dir=self.checkpoints, mode="wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(document, separators=(",", ":"), allow_nan=False).encode())
            stream.flush()
            if command == "source-schedule-pass":
                require(self._schedule_scope(document["config"])[0] == grant)
                timeout = schedule_timeout(document["config"], grant, deadline_unix)
                return self._call(command, "--input", Path(stream.name), pass_timeout=timeout,
                                  pass_end=deadline_unix, progress=progress)
            self._schedule_scope(document if command == "source-schedule-set" else document["expected"])
            return self._call(command, "--input", Path(stream.name))

    def _schedule_input(self, command, document, grant, config, *, deadline_unix=0, progress=None):
        response = self._schedule_command(command, document, deadline_unix=deadline_unix, progress=progress)
        result = schedule_result(response, grant["profile"])
        require(result["config"] == config)
        current = self._schedule_status(*self._schedule_scope())
        require(current is not None and current["config"] == config)
        if command == "source-schedule-set":
            # A capture already committing when paused can advance the
            # counters between the two schedule-control responses.
            require(all(current[k] >= result[k] for k in ("updatedUnix", "attempts", "lastSequence")))
            if current["lastSequence"] == result["lastSequence"]:
                require(current.get("lastGeneration") == result.get("lastGeneration"))
            return current
        require(current == result)
        return result

    @guarded
    def set_schedule(self, config: dict) -> dict:
        config = validate_schedule_config(config).copy()
        grant, path = self._schedule_scope()
        current = self._schedule_status(grant, path)
        if current is None:
            require(config["revision"] == 1)
        else:
            old = current["config"]
            require(config == old or config["revision"] == old["revision"] + 1)
        # A pause must reach the short control lock while an active capture
        # holds the source lease. The signed status already pins this profile.
        if current is None or config["enabled"]:
            self._schedule_state(grant)
        return self._schedule_input("source-schedule-set", config, grant, config)

    def _policy_path(self):
        from source_control import POLICY
        return absolute(POLICY if self.policy_file is None else self.policy_file)

    def _assignment_input(self, document, expected, service, minimum_minutes, *, refusing=False):
        from source_control import LIMIT
        grant, _ = self._schedule_scope()
        path = self._policy_path()
        policy = hashlib.sha256(read(path, LIMIT)).hexdigest()
        order, digest = bound_assignment(grant, document, service, policy, minimum_minutes, refusing=refusing)
        request = dict(format="outpost-source-assignment-input-1", service=service,
                       configurationFile=str(path), minimumMinutes=minimum_minutes,
                       document=document, expected=validate_schedule_config(expected))
        return request, order, digest, grant, path

    @guarded
    def refuse_assignment(self, document, expected, service, minimum_minutes):
        from source_control import LIMIT
        request, order, digest, grant, path = self._assignment_input(
            document, expected, service, minimum_minutes, refusing=True)
        require(order["revision"] > expected.get("assignmentRevision", 0))
        reply = self._schedule_command("source-schedule-refuse", request)
        require(set(reply) == {"format", "document"}
                and reply["format"] == "outpost-source-assignment-refusal-result-1")
        value = refusal_data(reply["document"], grant)
        require(value["operationId"] == order["operationId"] and value["orderDigest"] == digest
                and value["revision"] == order["revision"] and value["minimumMinutes"] == minimum_minutes
                and self._schedule_status(*self._schedule_scope())["config"] == expected
                and hashlib.sha256(read(path, LIMIT)).hexdigest() == order["configurationDigest"]
                and order["issuedUnix"] <= time.time() < order["expiresUnix"])
        return reply["document"]

    @guarded
    def review_assignment(self, document, expected, service, minimum_minutes):
        request, order, digest, _, _ = self._assignment_input(document, expected, service, minimum_minutes)
        require(not expected["enabled"])
        reply = self._schedule_command("source-schedule-review", request)
        require(set(reply) == {"format", "orderDigest", "configurationDigest", "revision"}
                and reply["format"] == "outpost-source-assignment-review-1"
                and reply["orderDigest"] == digest and integer(reply["revision"]) == order["revision"]
                and reply["configurationDigest"] == order["configurationDigest"]
                and self._schedule_status(*self._schedule_scope())["config"] == expected)
        return reply["revision"]

    @guarded
    def apply_assignment(self, document, expected, service, minimum_minutes, *, allow_immediate=False):
        from source_control import LIMIT
        request, order, digest, grant, path = self._assignment_input(document, expected, service, minimum_minutes)
        require(type(allow_immediate) is bool and allow_immediate is order.get("startNow", False))
        if allow_immediate:
            request["allowImmediate"] = True
        reply = self._schedule_command("source-schedule-assignment", request)
        require(set(reply) == {"format", "status", "receipt"}
                and reply["format"] == "outpost-source-assignment-result-1")
        result = schedule_result(reply["status"], grant["profile"])
        applied = result["config"]
        check_assignment(applied, order, digest)
        require(applied["revision"] == expected["revision"] + 1
                and applied["attemptSeconds"] == expected["attemptSeconds"])
        check_installation(reply["receipt"], applied, order)
        current = self._schedule_status(*self._schedule_scope())
        require(current is not None and current["config"] == applied
                and all(current[k] >= result[k] for k in ("updatedUnix", "attempts", "lastSequence"))
                and hashlib.sha256(read(path, LIMIT)).hexdigest() == order["configurationDigest"])
        return current, reply["receipt"]

    def _policy_change(self, path, document, expected, service, minimum_minutes, approval=None):
        from source_control import LIMIT
        grant, schedule = self._schedule_scope()
        previous = self._policy_path()
        require(isinstance(path, Path) and absolute(path) != previous)
        old_raw, new_raw = read(previous, LIMIT), read(path, LIMIT)
        old, new = decode(old_raw), decode(new_raw)
        old_digest = hashlib.sha256(old_raw).hexdigest()
        new_digest = hashlib.sha256(new_raw).hexdigest()
        require(old["node"] == new["node"] == grant["ingress"] and old["ingress"] == new["ingress"] == [grant]
                and len(old["domains"]) == len(new["domains"]) == 1)
        old_revision = integer(old["revision"])
        new_revision = integer(new["revision"], old_revision + 1, (1 << 53) - 1)
        order, digest = bound_assignment(grant, document, service, new_digest, minimum_minutes)
        expected = validate_schedule_config(expected).copy()
        old_start, old_end = receiver_window(old, grant)
        start, end = receiver_window(new, grant)
        require(not expected["enabled"] and not order["enabled"] and expected["revision"] < (1 << 53) - 1
                and expected["assignmentPolicy"] == old_digest and expected["assignmentService"] == service
                and old_start <= expected["assignmentAppliedUnix"] and expected["assignmentUntilUnix"] <= old_end
                and old["notBefore"] <= new["notBefore"]
                and expected["intervalSeconds"] >= minimum_minutes * 60
                and expected["assignmentRevision"] < order["revision"]
                and start <= order["issuedUnix"] and order["expiresUnix"] <= end)
        request = dict(format="outpost-source-policy-review-input-1", service=service,
                       previousFile=str(previous), configurationFile=str(path), minimumMinutes=minimum_minutes,
                       document=document, expected=expected)
        before = self._schedule_status(grant, schedule)
        require(before is not None and before["phase"] == "PAUSED" and "operation" not in before)
        replay = before["config"] != expected
        if replay:
            # Recovery after a lost apply reply still submits the original expected schedule.
            require(approval is not None and before["config"]["revision"] == expected["revision"] + 1
                    and before["config"]["attemptSeconds"] == expected["attemptSeconds"])
            check_assignment(before["config"], order, digest)
        command = "source-schedule-policy-preview"
        if approval is not None:
            command = "source-schedule-policy-apply"
            request["approval"] = approval
        reply = self._schedule_command(command, request)
        current = self._schedule_status(*self._schedule_scope())
        require(current is not None and self._policy_path() == previous
                and read(previous, LIMIT) == old_raw and read(absolute(path), LIMIT) == new_raw
                and order["issuedUnix"] <= time.time() < order["expiresUnix"])
        if approval is None:
            for field in ("previousRevision", "configurationRevision", "revision", "expiresUnix"):
                integer(reply[field])
            require(before == current and reply == dict(
                format="outpost-source-policy-review-1", previousDigest=old_digest, configurationDigest=new_digest,
                previousRevision=old_revision, configurationRevision=new_revision, orderDigest=digest,
                operationId=order["operationId"], revision=order["revision"], expiresUnix=order["expiresUnix"],
                approval=identifier(reply["approval"])))
            return reply
        require(set(reply) == {"format", "status", "receipt"}
                and reply["format"] == "outpost-source-assignment-result-1")
        result = schedule_result(reply["status"], grant["profile"])
        applied = result["config"]
        check_assignment(applied, order, digest)
        check_installation(reply["receipt"], applied, order)
        require(current == result and (not replay or current == before)
                and applied["revision"] == expected["revision"] + 1
                and applied["attemptSeconds"] == expected["attemptSeconds"]
                and result["updatedUnix"] >= max(before["updatedUnix"], applied["assignmentAppliedUnix"])
                and all(result.get(k) == before.get(k) for k in (
                    "operation", "passID", "attempts", "lastSequence", "lastGeneration", "lastCompletedUnix")))
        return current, reply["receipt"]

    @guarded
    def review_policy(self, path: Path, document, expected, service, minimum_minutes) -> dict:
        return self._policy_change(path, document, expected, service, minimum_minutes)

    @guarded
    def apply_policy(self, path: Path, document, expected, service, minimum_minutes, approval) -> tuple[dict, str]:
        return self._policy_change(path, document, expected, service, minimum_minutes, identifier(approval))

    @guarded
    def observe_assignment(self, expected, service, minimum_minutes, hold, blocked):
        from source_control import LIMIT
        grant, _ = self._schedule_scope()
        path = self._policy_path()
        config = validate_schedule_config(expected).copy()
        require(type(hold) is bool and type(blocked) is bool and not (hold and config["enabled"])
                and config["assignmentService"] == identifier(service)
                and config["intervalSeconds"] >= integer(minimum_minutes, 15, 525600) * 60
                and hashlib.sha256(read(path, LIMIT)).hexdigest() == config["assignmentPolicy"])
        start = int(time.time())
        require(config["assignmentAppliedUnix"] <= start < config["assignmentUntilUnix"])
        request = dict(format="outpost-source-observation-input-1", service=service,
                       configurationFile=str(path), minimumMinutes=minimum_minutes,
                       expected=config, hold=hold, blocked=blocked)
        reply = self._schedule_command("source-schedule-observe", request)
        require(set(reply) == {"format", "document"} and reply["format"] == "outpost-source-observation-result-1")
        value = observation_data(reply["document"], grant)
        require(value["revision"] == config["assignmentRevision"] and value["orderDigest"] == config["assignmentDigest"]
                and value["localRevision"] == config["revision"] and value["enabled"] == config["enabled"]
                and value["hold"] == hold and value["blocked"] == blocked
                and value["updatedUnix"] >= config["assignmentAppliedUnix"] and value["observedUnix"] >= start
                and time.time() < config["assignmentUntilUnix"])
        self._schedule_scope()
        require(self._policy_path() == path
                and hashlib.sha256(read(path, LIMIT)).hexdigest() == config["assignmentPolicy"])
        return reply["document"]

    def _schedule_state(self, grant):
        state = self._status(grant)
        phase = state["phase"]
        require(phase in ("IDLE", "COMPLETE") or self._resumable(state))
        if "primaryIngressReadback" in state:
            # Go emits this additional evidence only while the job is ACTIVE.
            job = state["job"]
            if self.standby:
                grant = self._receiver_grant(grant, state["receiver"])
            receipt = job["receipt"]
            generation = identifier(job["generation"])
            verified = integer(receipt["verifiedAt"], grant["notBefore"], int(time.time()))
            require(phase == "ACTIVE" and receipt["operation"] == state["operation"]
                    and receipt["ingress"] == grant["ingress"] and receipt["generation"] == generation
                    and receipt["tenant"] == grant["tenant"] and receipt["domain"] == grant["trust"]["domain"])
            require(state["primaryIngressReadback"] == dict(
                target=grant["ingress"], generation=generation, verification="CIPHERTEXT_READBACK",
                provenance="RECEIVER_ATTESTED", verifiedUnix=verified))
        return state

    def _verified_checkpoint(self, grant, state, advanced):
        # Never trust a pre-existing export by fields alone. Compare it with
        # Go's freshly authenticated bytes, also after a lost console write.
        destination = self.checkpoints / f"{state['sequence']}.json"
        with tempfile.TemporaryDirectory(dir=self.checkpoints) as staging:
            export = Path(staging) / "checkpoint.json"
            latest = self._status(grant, "source-checkpoint", "--output", export)
            require(all(latest[k] == state[k] for k in ("sequence", "generation", "operation", "phase")))
            if self.standby:
                require(latest["receiver"] == state["receiver"])
                if state["phase"] == "COMPLETE":
                    require(latest["milestones"] == state["milestones"])
            raw = read(export, 65536)
            verified = self._checkpoint(grant, state, raw, retained=not advanced)
            if self.export_method is not None:
                require(state["prepared"] == latest["prepared"])
                if state["phase"] == "COMPLETE":
                    require(state["prepared"]["completedUnix"] <= verified)
            if self.schedule_owned:
                self._schedule_scope()
            else:
                self._scope()
            if advanced:
                install_private(self.checkpoints, export, destination, exists_ok=True)
            require(read(destination, 65536) == raw)
        if self.export_method is not None and state["phase"] == "COMPLETE":
            self._confirmed_export = state["sequence"], state["generation"], state["prepared"].copy()
        if self.standby and state["phase"] == "COMPLETE":
            role = "primary" if state["receiver"] == grant["ingress"] else "standby"
            self._confirmed_receiver = state["sequence"], state["generation"], role
        return verified

    @guarded
    def schedule_head(self, previous: int, generation: str, *, allow_advance=False) -> dict:
        require(type(allow_advance) is bool)
        integer(previous, 0)
        if previous:
            identifier(generation)
        else:
            require(generation == "")
        grant, _ = self._schedule_scope()
        state = self._schedule_state(grant)
        seq, current, phase = state["sequence"], state.get("generation", ""), state["phase"]
        advanced = seq == previous + 1
        require((seq == previous and current == generation)
                or (allow_advance and advanced and phase == "COMPLETE" and current != generation))
        verified = self._verified_checkpoint(grant, state, advanced) if seq else 0
        operation = state["operation"] if phase in ("ACTIVE", "PREPARING") else ""
        return dict(sequence=seq, generation=current, phase=phase, operation=operation, completedUnix=verified)

    @guarded
    def schedule_pass(self, config: dict, head: dict, *, pass_id, reconcile_only=False, deadline_unix=0, progress=None) -> dict:
        identifier(pass_id)
        require(progress is None or callable(progress))
        config = validate_schedule_config(config).copy()
        require(type(head) is dict and type(reconcile_only) is bool)
        paused = not config["enabled"]
        if paused:
            require(reconcile_only and "assignmentDigest" in config and head["phase"] == "COMPLETE"
                    and head["operation"] == "")
        seq = integer(head["sequence"], 0)
        integer(head["completedUnix"], 0)
        grant, path = self._schedule_scope()
        status = self._schedule_status(grant, path)
        require(status is not None and status["config"] == config)
        if head["operation"] or reconcile_only:
            require(status.get("passID") == pass_id)
        if paused:
            require(status["phase"] == "PAUSED" and status.get("operation") and status["attempts"])
            # schedule_head intentionally hides completed operation IDs. Match
            # this attempt to the authenticated local state, never a request field.
            require(self._schedule_state(grant).get("operation") == status["operation"])
        require(head == self.schedule_head(seq, head["generation"], allow_advance=False))
        # A committed head may precede the corresponding schedule write by
        # exactly one generation. Go reconciles that gap before starting work.
        if not reconcile_only:
            require(status["lastSequence"] == seq and status.get("lastGeneration", "") == head["generation"])
            require("operation" not in status or status["operation"] == head["operation"])
        else:
            require(head["phase"] == "COMPLETE" and status["lastSequence"] + 1 == seq
                    and status.get("lastGeneration") != head["generation"])
        request = dict(format="outpost-source-schedule-pass-1", profile=grant["profile"],
                       config=config, sequence=seq, generation=head["generation"], passID=pass_id)
        if head["operation"]:
            request["operation"] = head["operation"]
        if reconcile_only:
            request["reconcileOnly"] = True
            progress = None
        result = self._schedule_input("source-schedule-pass", request, grant, config,
                                      deadline_unix=deadline_unix, progress=progress)
        require(status["lastSequence"] <= result["lastSequence"] <= status["lastSequence"] + 1)
        require(result["attempts"] >= status["attempts"])
        latest = self._schedule_state(grant)
        require((latest["sequence"] == seq and latest.get("generation", "") == head["generation"])
                or (not reconcile_only and latest["phase"] == "COMPLETE" and latest["sequence"] == seq + 1
                    and latest["generation"] != head["generation"]))
        # A not-yet-due pass can return the previous status unchanged. Bind
        # progress even if the source commit precedes its schedule write.
        if (result["lastSequence"] > status["lastSequence"] or result["attempts"] > status["attempts"]
                or latest["sequence"] > seq):
            require(result.get("passID") == pass_id)
        if result["lastSequence"] == seq:
            require(result.get("lastGeneration", "") == head["generation"])
        else:
            require(not reconcile_only and result["lastSequence"] == latest["sequence"]
                    and result["lastGeneration"] == latest["generation"])
        if "operation" in result:
            require(result["operation"] == latest["operation"])
        if paused:
            require(result["phase"] == "PAUSED" and "operation" not in result
                    and result["attempts"] == status["attempts"] and result.get("passID") == pass_id
                    and result["lastSequence"] == seq and latest["phase"] == "COMPLETE"
                    and latest["operation"] == status["operation"])
        return result
