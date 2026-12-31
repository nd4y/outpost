"""Narrow Linux CLI adapter for one manually operated, single-receiver source."""
import base64
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from urllib.parse import urlsplit


def require(ok):
    if not ok:
        raise ValueError("invalid source state")


def guarded(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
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


def check_limits(limits):
    capacity = integer(limits["capacity"], 16 << 20, 1 << 60)
    require(integer(limits["reserve"], 1 << 20) + integer(limits["spool"], 4 << 20)
            + integer(limits["telemetry"], 65536) < capacity)


def check_grant(grant, local, profile):
    # This profile carries an ingress identity, not a node class. The operator
    # verifies its trusted placement in the separately signed worker policy.
    require(grant["format"] == "outpost-ingress-authority-1" and grant["source"] == identifier(local["node"])
            and grant["profile"] == identifier(profile["id"]) and grant["source"] != identifier(grant["ingress"]))
    identifier(grant["tenant"])
    integer(grant["revision"])
    integer(grant["maxBytes"], 1, integer(grant["maxObjects"], 1, 32768) * (8 << 20))
    require(integer(grant["notBefore"]) <= int(time.time()) < integer(grant["expiresUnix"], 1, 1 << 40))
    binary(grant["signature"], 64)
    trust = grant["trust"]
    integer(trust["epoch"])
    identifier(trust["repository"])
    require(len({binary(local["ownerPublicKey"], 32), binary(trust["writer"], 32),
                 binary(trust["maintenance"], 32)}) == 3)
    domain = identifier(trust["domain"])
    require(integer(profile["minimumCopies"]) == 1 and profile["copyTargets"] == [grant["ingress"]])
    selection = profile["selection"]
    integer(selection["entryLimit"], 1, 32768)
    require(set(selection) <= {"rules", "domains", "entryLimit", "labels"} and not selection.get("labels"))
    require(list(selection["domains"]) == [domain] and selection["domains"][domain] is True)
    rule, = selection["rules"]
    require(set(rule) <= {"prefix", "domain", "priority", "deny", "labels"}
            and rule["prefix"] == "." and rule["domain"] == domain and rule.get("deny", False) is False
            and not rule.get("labels") and rule.get("priority", 0) == 0)


class Agent:
    def __init__(self, op: Path, profile: Path, checkpoints: Path):
        self.op, self.profile, self.checkpoints = op, profile, checkpoints
        self.revision = None
        self._binding = None

    def _scope(self):
        executable = absolute(self.op).stat()
        require(stat.S_ISREG(executable.st_mode) and os.access(self.op, os.X_OK)
                and not executable.st_mode & 0o022)
        directory = absolute(self.checkpoints).stat()
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                and stat.S_IMODE(directory.st_mode) == 0o700)
        raw = read(absolute(self.profile), 65536)
        config = decode(raw)
        require(config["format"] == "outpost-source-agent-1" and set(config) <= {
            "format", "profile", "tree", "local", "dataKeyFile", "writerKeyFile", "authorityFile",
            "endpoint", "limits", "ingressBodyBytesPerSecond"})
        origin = config["endpoint"]
        require(origin.isascii() and all(32 < ord(c) < 127 for c in origin))
        url = urlsplit(origin)
        require(url.scheme == "https" and url.hostname and url.username is None and "\\" not in url.netloc
                and origin == "https://" + url.netloc and (url.port is None or url.port > 0))
        rate = integer(config.get("ingressBodyBytesPerSecond", 0), 0, 1 << 30)
        require(rate == 0 or rate >= 1 << 20)
        check_limits(config["limits"])
        local, profile, tree = config["local"], config["profile"], config["tree"]
        require(local["format"] == "outpost-bootstrap-2" and local["credentialFiles"] == {}
                and set(local) <= {"format", "directory", "volume", "node", "ownerPublicKey",
                                   "certificateFile", "privateKeyFile", "caFile", "credentialFiles"})
        require(set(profile) <= {"id", "origin", "view", "consistency", "selection", "maxSourceBytes",
                                 "releasePolicy", "minimumCopies", "copyTargets"}
                and profile["consistency"] == "best-effort" and profile.get("view", "") == ""
                and profile.get("releasePolicy", "") == "")
        require(tree["format"] == "outpost-best-effort-tree-1" and tree["origin"] == identifier(profile["origin"]))
        source, runtime = absolute(tree["path"]), absolute(local["directory"])
        volume = local["volume"]
        require(volume["format"] == "outpost-volume-1" and volume["scope"] == local["node"]
                and runtime.is_relative_to(absolute(volume["root"])) and runtime != Path(volume["root"]))
        # An absent schedule has no status response. Even a disabled schedule
        # belongs to another operator and is outside this manual workflow.
        absent(runtime / "state" / "schedule.json")
        require(source.is_dir() and runtime.parent.is_dir())
        require(not source.is_relative_to(runtime) and not source.is_relative_to(self.checkpoints)
                and not self.checkpoints.is_relative_to(runtime) and not runtime.is_relative_to(self.checkpoints))
        grant_path = absolute(config["authorityFile"])
        require(not self.checkpoints.is_relative_to(source) and not runtime.is_relative_to(source))
        files = (self.profile, grant_path, absolute(config["dataKeyFile"]), absolute(config["writerKeyFile"]),
                 absolute(local["privateKeyFile"]), absolute(local["certificateFile"]), absolute(local["caFile"]))
        for path in files:
            require(not path.is_relative_to(source))
            private(path, 1 << 20)
        signed = read(grant_path, 16 << 10)
        grant = decode(signed)
        check_grant(grant, local, profile)
        limit = integer(profile["maxSourceBytes"], 1, 1 << 60)
        binding = (hashlib.sha256(raw).digest(), hashlib.sha256(signed).digest(), directory.st_dev,
                   directory.st_ino, executable.st_dev, executable.st_ino, executable.st_ctime_ns)
        require(self._binding is None or self._binding == binding)
        self._binding = binding
        return grant, limit

    @guarded
    def validate(self) -> int:
        return self._scope()[1]

    def _call(self, command, *args):
        options = () if command == "version" else ("--bootstrap", self.profile, *args)
        reply = subprocess.run([self.op, command, *options],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env={}, check=True, timeout=600 if command == "source-run" else 60)
        require(len(reply.stdout) <= 1 << 20)
        envelope = decode(reply.stdout)
        require(envelope["format"] == "outpost-cli-1" and isinstance(envelope["result"], dict)
                and (self.revision is None or envelope["revision"] == self.revision))
        return envelope["result"]

    def _status(self, grant, command="source-status", *args):
        self._scope()
        if command == "source-status":
            args = ("--primary-ingress-readback",)
        result = self._call(command, *args)
        require(result["format"] == "outpost-source-agent-1" and result["profile"] == grant["profile"]
                and "writerFence" not in result and not result.get("supersededReceivers"))
        seq = integer(result["sequence"], 0)
        generation = result.get("generation", "")
        if seq:
            identifier(generation)
        else:
            require(generation == "")
        phase = result["phase"]
        require(phase in ("IDLE", "PREPARING", "ACTIVE", "COMPLETE", "ABANDONED"))
        if phase == "IDLE":
            require(seq == 0 and "operation" not in result)
        else:
            require(result["receiver"] == grant["ingress"])
            identifier(result["operation"])
        if phase in ("PREPARING", "ACTIVE"):
            pending = result["pending"]
            require(integer(pending["intentExpiresUnix"]) <= grant["expiresUnix"])
        else:
            require("pending" not in result)
        if phase == "COMPLETE":
            require(seq > 0)
        return result

    @staticmethod
    def _resumable(state):
        pending = state.get("pending")
        return (pending is not None and pending["action"] == "RESUME"
                and int(time.time()) < pending["intentExpiresUnix"])

    @guarded
    def initialize(self):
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
            self._checkpoint(grant, state)
        return dict(phase=state["phase"], sequence=state["sequence"], generation=state.get("generation", ""),
                    resumable=self._resumable(state))

    def _checkpoint(self, grant, state):
        # The Go agent verifies the writer signature over the canonical
        # checkpoint on every head load, including source-checkpoint. Compare
        # the private export to that authenticated head and its readback.
        sequence, generation = state["sequence"], state["generation"]
        cp = decode(read(self.checkpoints / f"{sequence}.json", 65536))
        trust = grant["trust"]
        require(cp["format"] == "outpost-source-job-1" and cp["profile"] == grant["profile"]
                and cp["domain"] == trust["domain"] and cp["repository"] == trust["repository"]
                and integer(cp["epoch"]) == trust["epoch"] and integer(cp["sequence"]) == sequence
                and cp["generation"] == generation and cp["view"] == identifier(cp["operation"]))
        binary(cp["signature"], 64)
        receipt = cp["receipt"]
        verified = integer(receipt["verifiedAt"], grant["notBefore"], int(time.time()))
        require(receipt["operation"] == cp["operation"] and receipt["generation"] == generation
                and receipt["ingress"] == grant["ingress"] and receipt["domain"] == trust["domain"]
                and receipt["tenant"] == grant["tenant"])
        require(cp["copies"] == [dict(target=grant["ingress"], generation=generation,
                                     verification="ciphertext-readback", observedUnix=verified)])
        if state["phase"] == "COMPLETE":
            milestones = state["milestones"]
            require(cp["operation"] == state["operation"] and milestones["firstReplicaVerifiedUnix"] == verified
                    and milestones["replicas"] == [dict(target=grant["ingress"], verifiedUnix=verified)])

    @guarded
    def capture(self, previous: int, resume: bool = False) -> dict:
        integer(previous, 0, (1 << 64) - 2)
        require(type(resume) is bool)
        grant, _ = self._scope()
        head = self._status(grant)
        require(head["sequence"] == previous)
        output = self.checkpoints / f"{previous + 1}.json"
        absent(output)
        if previous:
            self._checkpoint(grant, head)
        if resume:
            pending = head
        else:
            require(head["phase"] == ("COMPLETE" if previous else "IDLE"))
            pending = self._status(grant, "source-next")
        require(self._resumable(pending) and pending["sequence"] == previous
                and pending.get("generation") == head.get("generation"))
        completed = self._status(grant, "source-run")
        require(completed["phase"] == "COMPLETE" and completed["operation"] == pending["operation"]
                and completed["sequence"] == previous + 1 and completed["generation"] != head.get("generation"))
        for request in (("source-status",), ("source-checkpoint", "--output", output)):
            state = self._status(grant, *request)
            require(all(state[key] == completed[key] for key in ("phase", "sequence", "generation", "operation")))
        self._checkpoint(grant, completed)
        return dict(sequence=completed["sequence"], generation=completed["generation"])
