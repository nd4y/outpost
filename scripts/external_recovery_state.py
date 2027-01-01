"""Bind a private, online external reader to one recovery destination.

The Go reader checks the owner key, actual credentials and authorization on
every operation. The console never reads key or credential contents.
"""

import base64
import os
from pathlib import Path
import re
import stat
from urllib.parse import unquote_to_bytes, urlsplit

from management_socket import directory
from peer_recovery_state import decode, digest, encode, private
from peer_recovery_view import identifier, invisible, number, require


def public_key(value):
    require(type(value) is str and len(value) == 44)
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == 32 and base64.b64encode(raw).decode() == value)
    return raw


def check_endpoint(value):
    # Mirror storage.origin, including the decoded path checks. urlsplit
    # would silently discard certain control characters before parsing.
    require(type(value) is str and value and not value.startswith(" ")
            and not re.search(r"[\x00-\x1f\x7f?#\\]|%(?![0-9a-fA-F]{2})", value))
    url = urlsplit(value)
    require(url.scheme == "https" and url.hostname and url.username is None
            and not any(c.isspace() for c in url.netloc) and not url.netloc.endswith(":")
            and (url.port is None or url.port > 0))
    path = unquote_to_bytes(url.path)
    require(not any(c in path for c in (b"\x00", b"\\", b"\r", b"\n"))
            and not any(part in (b".", b"..") for part in path.split(b"/")))


def target_id(profile, domain, repository):
    # Keep Go storage.Profile field order, omitempty and json.Marshal's
    # escaping even if the private reader was written by another encoder.
    fields = ("kind", "endpoint", "namespace", "region", "maxObjectBytes", "concurrency",
              "requestsPerSecond", "attempts", "timeoutMillis", "credentialScope",
              "noDelete", "writeMode", "maxStagingAttempts")
    optional = {"region", "writeMode", "maxStagingAttempts"}
    require(type(profile) is dict and set(fields) - optional <= profile.keys() <= set(fields))
    kind, region = profile["kind"], profile.get("region", "")
    require(kind in ("s3", "webdav") and type(region) is str
            and (re.fullmatch("[a-z0-9-]{1,64}", region) if kind == "s3" else not region))
    require(profile["namespace"] == digest((domain + "/" + repository).encode())
            and profile["credentialScope"] in ("namespace", "account") and profile["noDelete"] is True)
    check_endpoint(profile["endpoint"])
    number(profile["maxObjectBytes"], 64 << 10, 8 << 20)
    number(profile["concurrency"], 1, 4)
    number(profile["requestsPerSecond"], 1, 1000)
    number(profile["attempts"], 1, 3)
    number(profile["timeoutMillis"], 1, 300000)
    mode = profile.get("writeMode", "")
    attempts = number(profile.get("maxStagingAttempts", 0), 0, 8)
    require((mode == "" and attempts == 0) or (kind == "webdav" and mode == "webdav-move-1" and attempts > 0))
    canonical = encode({key: profile[key] for key in fields if key not in optional or profile.get(key)})
    for char in "<>&\u2028\u2029":
        canonical = canonical.replace(char.encode(), f"\\u{ord(char):04x}".encode())
    return digest(canonical)


def input_path(value):
    require(type(value) is str and value.startswith("/") and not value.startswith("//"))
    path = Path(value)
    require(str(path) == value)
    return path


def fingerprint(path, limit):
    identity = private(path, limit, read=False)
    return [*identity, path.lstat().st_mtime_ns]


class Profile:
    """Rebuild the binding before launching or accepting a reader result."""

    def __init__(self, args):
        executable = args.outpost
        require(executable.is_absolute() and executable.resolve(strict=True) == executable)
        info = executable.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and not info.st_mode & 0o022 and os.access(executable, os.X_OK))
        self.timeout = number(args.timeout_seconds, 1, 86400)
        require(type(args.destination) is str and 0 < len(args.destination) <= 128 and args.destination.strip()
                and not any(c in "/\\" or invisible(c) for c in args.destination))
        require(args.output.is_absolute() and args.output.name not in ("", ".", ".."))
        directory(args.output.parent)
        parent = args.output.parent.stat()

        inputs = (executable, args.bootstrap, args.key, args.trust)
        require(len(set(inputs)) == len(inputs))
        bootstrap = private(args.bootstrap, 65536)
        reader = decode(bootstrap)
        required = {"format", "profile", "target", "credentialFile"}
        require(required <= reader.keys() <= required | {"caFile"}
                and reader["format"] == "outpost-external-recovery-1")
        credential = input_path(reader["credentialFile"])
        ca = input_path(reader["caFile"]) if reader.get("caFile", "") != "" else None
        self.inputs = (*inputs, credential) + ((ca,) if ca else ())
        require(len(set(self.inputs)) == len(self.inputs))

        trust_raw = private(args.trust, 65536)
        trust = decode(trust_raw)
        require(set(trust) == {"domain", "repository", "epoch", "writer", "maintenance"}
                and public_key(trust["writer"]) != public_key(trust["maintenance"]))
        self.epoch = number(trust["epoch"], 1, (1 << 64) - 1)
        domain, repository = identifier(trust["domain"]), identifier(trust["repository"])
        target = target_id(reader["profile"], domain, repository)
        require(target == reader["target"])
        self.labels = dict(storageKind=reader["profile"]["kind"], target=target, domain=domain,
                           generation=identifier(args.generation), destination=args.destination)

        # Directory timestamps change on a successful restore. Pin its identity
        # and the planned child name, so readback still works after publication.
        files = [fingerprint(path, 4096 if path == args.key else 65536) for path in self.inputs[1:]]
        self.binding = digest(encode([
            self.labels, self.timeout, [str(path) for path in self.inputs], files,
            digest(bootstrap), digest(trust_raw), digest(private(ca, 65536)) if ca else None,
            info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns,
            str(args.output), parent.st_dev, parent.st_ino,
        ]))
