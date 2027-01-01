"""Local owner-side validation of a peer listing, audit and restore result.

The Go reader is the authority for owner signatures, mTLS and decryption.
The web process never reads key bytes or accepts a path from a request.
"""

import hashlib
import json
import os
from pathlib import Path
import secrets
import stat

from peer_recovery_view import check_entry, identifier, number, require


LIST_LIMIT = 4 << 20
REASONS = ("OPERATOR_REQUEST", "INCIDENT_RESPONSE", "RECOVERY_DRILL")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict)
    return value


def private(path, limit, read=True):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and 0 < info.st_size <= limit)
    if not read:
        return [info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns]
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        require(os.path.samestat(info, os.fstat(f.fileno())))
        raw = f.read(limit + 1)
        require(len(raw) == info.st_size and os.fstat(f.fileno()).st_ctime_ns == info.st_ctime_ns)
        return raw


def persist(path, raw, *, replace=False):
    """The caller holds the session lock. Sync before making a decision visible."""
    temp = path.with_name(".pending-" + secrets.token_hex(16))
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    if not replace:
        require(not os.path.lexists(path))
    os.replace(temp, path)
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Profile:
    """Preview fixed local inputs. Only the installed Go reader can authorize them."""

    def __init__(self, args):
        executable = args.outpost
        require(executable.is_absolute() and executable.resolve(strict=True) == executable)
        info = executable.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and not info.st_mode & 0o022 and os.access(executable, os.X_OK))
        bootstrap = private(args.bootstrap, 65536)
        reader = decode(bootstrap)
        raw = private(args.policy, 16 << 20)
        policy = decode(raw)
        certificate = private(args.enrollment, 128 << 10).strip()
        enrollment = decode(certificate)
        job, = policy["jobs"]
        domain, = policy["domains"]
        trust = domain["trust"]
        node = identifier(reader["node"])
        require(node == policy["node"] == enrollment["node"] == job["executor"]
                and enrollment["class"] == "trusted" and enrollment["revoked"] is False
                and job["kind"] == "pull" and job["generation"] == identifier(args.generation)
                and job["domain"] == trust["domain"] and job["peer"] != node)
        self.epoch = number(trust["epoch"], 1, (1 << 64) - 1)
        require(any(item["domain"] == trust["domain"] and item["repository"] == trust["repository"]
                    and item["epoch"] == self.epoch for item in enrollment["domains"]))
        self.labels = dict(tenant=identifier(enrollment["tenant"]), domain=identifier(job["domain"]),
                           peer=identifier(job["peer"]), generation=args.generation, destination=args.destination)
        self.pull = identifier(job["operationId"])
        self.policy = digest(raw)
        request = dict(format="outpost-peer-recovery/v1", tenant=enrollment["tenant"], domain=job["domain"],
                       peer=job["peer"], operationId=self.pull, generation=args.generation, policySHA256=self.policy)
        self.request = encode(request)[:-1] + b',"enrollment":' + certificate + b'}'
        require(len(self.request) <= 128 << 10)
        limits = policy["limits"]
        millis = number(limits.get("operationMillis") or limits["attemptMillis"], 100, 86400000)
        self.timeout = (millis + 999) // 1000 + 30
        # Cleanup still needs the exact trusted reader and signed operation.
        # It never needs a decryption key, a listing or a restored directory.
        self.reader = Path(reader["directory"])
        require(self.reader.is_absolute() and self.reader.resolve(strict=True) == self.reader)
        self.binding = digest(encode([self.labels, digest(self.request), digest(bootstrap),
                                      str(args.output), str(args.key), str(executable),
                                      info.st_dev, info.st_ino, info.st_ctime_ns]))


def read_list(path, profile):
    raw = private(path, LIST_LIMIT)
    listing = decode(raw)
    epoch, sequence = listing["epoch"], number(listing["sequence"], 1, (1 << 64) - 1)
    number(listing["snapshotUnix"], 1, (1 << 40))
    fields = {"format", "generation", "epoch", "sequence", "snapshotUnix", "entries"}
    if sequence > 1:
        fields.add("parentCheckpoint")
        require(identifier(listing["parentCheckpoint"]) != listing["generation"])
    require(set(listing) == fields and listing["format"] == "outpost-recovery-list-1"
            and listing["generation"] == profile.labels["generation"]
            and type(epoch) is int and epoch == profile.epoch)
    entries = listing["entries"]
    require(type(entries) is list and 0 < len(entries) <= 4096)
    versions, paths = {}, {}
    total = directories = 0
    previous = ""
    for entry in entries:
        check_entry(entry)
        require(previous < entry["file"] and entry["version"] not in versions)
        previous = entry["file"]
        versions[entry["version"]] = entry
        for name in entry["names"]:
            total += 1
            require(total <= 32768)
            level = paths
            parts = name.split("/")
            for i, part in enumerate(parts):
                last = i == len(parts) - 1
                directory = not last or entry["kind"] == "directory"
                if part not in level:
                    if directory:
                        directories += 1
                        require(directories <= 32768)
                    level[part] = (directory, {})
                directory_seen, level = level[part]
                require(directory_seen == directory)
                if last:
                    require(None not in level)
                    level[None] = True
    return digest(raw), sequence, versions


def audit(state, profile, intent, *, external=False):
    op = identifier(intent["operation"])
    require(intent["action"] in ("list", "restore") and (external or op != profile.pull)
            and intent["reason"] in REASONS)
    command = intent["action"] + ("-external" if external else "-peer")
    expected = "SELECTED" if intent["action"] == "restore" else "METADATA"
    item = decode(private(state / "audit" / (op + ".json"), 8192))
    require(type(item["format"]) is int and item["format"] == 1 and item["operationId"] == op
            and item["command"] == command and item["scope"] == expected
            and type(item["actorUID"]) is int and item["actorUID"] == os.geteuid()
            and item["reason"] == intent["reason"] and item["target"] == profile.labels["generation"]
            and item["result"] in ("COMPLETE", "FAILED"))
    number(item["startedUnix"], 1, 1 << 40)
    number(item["completedUnix"], item["startedUnix"], 1 << 40)
    return item


def common_receipt(profile, result, action):
    require(result["format"] == "outpost-peer-" + action + "/v1"
            and result["generation"] == profile.labels["generation"]
            and result["policySHA256"] == profile.policy and type(result["cleanupPending"]) is bool)
    number(result["objectBytesReceived"], 0, (1 << 63) - 1)


def verified_restore(result, profile, record, entry, sequence):
    common_receipt(profile, result, "restore")
    require(result["version"] == entry["version"] and record["result"] == "COMPLETE")
    number(result["verifiedUnix"], record["startedUnix"], record["completedUnix"])
    return restored_size(result["recovery"], profile, entry, sequence)


def restored_size(receipt, profile, entry, sequence):
    require(receipt["checkpointMatch"] is True and receipt["generation"] == profile.labels["generation"])
    number(receipt["epoch"], profile.epoch, profile.epoch)
    number(receipt["sequence"], sequence, sequence)
    counts, kind = receipt["restored"], entry["kind"]
    for field, expected in (("files", int(kind == "file")), ("symlinks", int(kind == "symlink")),
                            ("directories", int(kind == "directory")), ("aliases", len(entry["names"]) - 1),
                            ("bytes", entry["size"] if kind == "file" else 0)):
        number(counts[field], expected, expected)
    number(counts["implicitDirectories"], 0, 32768)
    return counts["bytes"]
