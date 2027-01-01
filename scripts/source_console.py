#!/usr/bin/env python3
"""Local web console for one manually configured Outpost source."""
import argparse
import datetime
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socketserver
import stat
import sys
import threading
import time
import tempfile
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_console_agent import Agent, ExpiredGrant, PROGRESS_PHASES, parse_exclusions, receiver_window, selection_rules
from source_console_agent import read as read_private_bytes
from source_console_ui import render, render_setup

ENROLLMENT_LIMITS = Path("/private/limits.json")


def require(ok):
    if not ok:
        raise ValueError("invalid console input")


def private(path, directory=False):
    mode = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and mode.st_uid == os.getuid())
    if directory:
        require(stat.S_ISDIR(mode.st_mode) and stat.S_IMODE(mode.st_mode) == 0o700)
    else:
        require(stat.S_ISREG(mode.st_mode) and stat.S_IMODE(mode.st_mode) in (0o400, 0o600)
                and mode.st_nlink == 1 and mode.st_size <= 1048576)
    return path


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def read(path):
    return json.loads(private(path).read_bytes(), object_pairs_hook=unique)


def persist(path, value):
    body = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    require(len(body) <= 1048576)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ManualCapture:
    """One explicit action. Only the server records the final result."""

    def __init__(self, app, agent, resume, *, checking=False, attempt_seconds=600):
        self.app, self.agent, self.resume = app, agent, resume
        self.checking = checking
        self.attempt_seconds = attempt_seconds
        self.deadline_unix = getattr(app.control, "end", 0)
        self.sequence, self.generation = app.state["sequence"], app.state["generation"]
        self.expected = app.state.get("manualOperation", "")
        recheck = getattr(agent, "export_method", None) is not None or getattr(agent, "standby", False) is True
        require((checking and not resume and (self.expected or recheck))
                or (not checking and (resume or not self.expected)))
        self.operation = ""
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.start = time.monotonic()
        self.sample = dict(phase="VERIFYING" if checking else "STARTING")
        self.result = None
        self.worker = threading.Thread(target=self.run, name="source-capture")

    def bind(self, operation, generation):
        # Record the operation before source-run. This change is private and
        # does not invalidate the confirmation just rendered for this capture.
        require(generation == self.generation and re.fullmatch("[0-9a-f]{64}", operation)
                and (not self.expected or operation == self.expected))
        with self.lock:
            require(not self.operation and self.app.manual is self and self.app.state["phase"] == "RUNNING")
            state = dict(self.app.state, manualOperation=operation)
            persist(self.app.path, state)
            self.app.state = state
            self.operation = operation

    def observe(self, sample):
        with self.lock:
            last = self.sample
            if last["phase"] == "VERIFYING":
                return
            if last["phase"] != "STARTING":
                if (PROGRESS_PHASES.index(sample["phase"]) < PROGRESS_PHASES.index(last["phase"])
                        or last["totalFiles"] != sample["totalFiles"]
                        or last["completedFiles"] > sample["completedFiles"]
                        or last["observedUnix"] > sample["observedUnix"]):
                    return
            self.sample = sample

    def verifying(self):
        with self.lock:
            self.sample = dict(phase="VERIFYING")

    def _can_pause(self):
        return (bool(self.operation) and not self.stop.is_set()
                and self.sample["phase"] in ("PLANNED", "CAPTURING", "SEALED", "WAITING_COPIES"))

    def pause(self):
        with self.lock:
            require(self._can_pause())
            self.app.save()
            self.stop.set()

    def view(self):
        with self.lock:
            return dict(self.sample, elapsedSeconds=max(0, int(time.monotonic() - self.start)),
                        attemptMinutes=self.attempt_seconds // 60,
                        canPause=self._can_pause(), pauseRequested=self.stop.is_set())

    def run(self):
        try:
            if not self.checking:
                try:
                    self.result = self.agent.capture(self.sequence, resume=self.resume, progress=self)
                    return
                except Exception:
                    self.verifying()
            self.result = self.app.manual_status()
        except Exception:
            # The durable state remains authoritative. Never guess which
            # operation completed or submit another attempt on a read error.
            pass
        finally:
            self.verifying()


class Console:
    expired = None
    renewal = None
    renewed = None
    manual = None
    control = None
    scheduler = None

    schedule_authority = None

    def __init__(self, path, *, enrollment=None, scheduling=False, schedule_authority=None, renewal_input=None,
                 renewal_policy=None, renewal_previous_policy=None, prepared_schedule=False):
        require(renewal_previous_policy is None or renewal_policy is not None)
        if renewal_policy is not None:
            from source_control import POLICY
            require(renewal_input is not None and scheduling and schedule_authority is None)
            self.renewal_previous_policy = private(POLICY if renewal_previous_policy is None else renewal_previous_policy)
            self.renewal_policy = private(renewal_policy)
        else:
            require(renewal_input is None or not scheduling and schedule_authority is None)
            self.renewal_policy = None
        self.renewal_input = renewal_input
        require(schedule_authority is None or scheduling and re.fullmatch("[0-9a-f]{64}", schedule_authority))
        self.schedule_authority = schedule_authority
        self.scheduling = scheduling
        self.prepared_schedule = prepared_schedule
        conf = read(path)
        require(set(conf) == {"format", "port", "op", "revision", "profiles", "directory"})
        require(conf["format"] == "outpost-source-console-1" and re.fullmatch("[0-9a-f]{40}", conf["revision"]))
        require(type(conf["port"]) is int and 1024 <= conf["port"] <= 65535)
        self.revision = conf["revision"]
        if enrollment is not None:
            require((conf["directory"], conf["op"], conf["port"])
                    == (str(enrollment.directory), str(enrollment.op), enrollment.port))
            if enrollment.upgrade_from is None:
                require(self.revision == enrollment.revision)
            else:
                require(self.revision == enrollment.upgrade_from and self.revision != enrollment.revision)
                self.revision = enrollment.revision
        self.host = "127.0.0.1:" + str(conf["port"])
        self.dir = private(Path(conf["directory"]), True)
        self.lock = (self.dir / "console.lock").open("a")
        try:
            self._load(conf, enrolled=enrollment is not None)
        except Exception:
            self.lock.close()
            raise

    def _load(self, conf, *, enrolled=False):
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.path = self.dir / "state.json"
        saved = read(self.path) if self.path.is_symlink() or self.path.exists() else None
        if self.renewal_input is not None:
            require(saved is not None and len(conf["profiles"]) == 1)
            if self.renewal_policy is None:
                require("schedulePlan" not in saved)
                self._manual_only()
            else:
                require("schedulePlan" in saved and "manualOperation" not in saved
                        and "dispatch" not in saved["schedulePlan"])
        owned = None
        if saved is not None and "schedulePlan" in saved:
            from source_console_schedule import owner
            owned = owner(saved, self.scheduling, self.schedule_authority)
            if {"renewal", "renewalPending"} & set(saved["schedulePlan"]):
                require(self.renewal_policy is not None)
        self.key = secrets.token_bytes(32)
        self.profiles = []
        self.agents = {}
        op = Path(conf["op"])
        require(op.is_absolute() and op.resolve(strict=True) == op and op.is_file()
                and os.access(op, os.X_OK) and not op.stat().st_mode & 0o022)
        require(1 <= len(conf["profiles"]) <= 64)
        digest = hashlib.sha256()
        for item in conf["profiles"]:
            require(set(item) == {"id", "label", "target", "bootstrap"})
            name = item["id"]
            require(re.fullmatch("[a-z][a-z0-9-]{0,62}", name) and name not in self.agents)
            require(all(isinstance(item[k], str) and item[k].isprintable() and 0 < len(item[k]) <= 96
                        for k in ("label", "target")))
            profile = private(Path(item["bootstrap"]))
            checkpoints = self.dir / name
            if saved is None:
                checkpoints.mkdir(mode=0o700, exist_ok=True)
            agent = Agent(op, profile, private(checkpoints, True))
            agent.revision = self.revision
            if (self.prepared_schedule is True and self.scheduling is True and not enrolled
                    and self.schedule_authority is None and self.renewal_input is None and len(conf["profiles"]) == 1):
                agent.local_prepared_schedule = True
            if name == owned:
                agent.schedule_owned = True
            self.agents[name] = agent
            try:
                if self.renewal_input is None:
                    limit = agent.validate()
                else:
                    require(saved.get("selected") == name)
                    if self.renewal_policy is not None:
                        require(owned == name)
                        agent.bind_renewal(self.renewal_previous_policy, self.renewal_policy)
                    limit, review = agent.renewal_review(self.renewal_input)
                    if self.renewal_policy is None and review["applied"] is True:
                        self.renewed = self._installed(review)
                    else:
                        self.renewal = review.copy()
            except ExpiredGrant:
                require(self.renewal_input is None)
                # A diagnostic is only for an existing, selected source. Never
                # convert a failed enrollment or another invalid profile into it.
                require(saved is not None and saved.get("selected") == name
                        and saved.get("phase") in ("READY", "RUNNING", "COMPLETE", "FAILED", "BLOCKED"))
                limit, self.expired = agent.expired_status()
            self.profiles.append(dict(id=name, label=item["label"], target=item["target"],
                                      limitBytes=limit, exclusions=agent.exclusions))
            if getattr(agent, "export_method", None) is not None:
                # The producer and trust anchor remain local installation inputs.
                require(not enrolled and self.renewal_input is None and len(conf["profiles"]) == 1)
                if self.scheduling:
                    require(agent.local_prepared_schedule is True and owned in (None, name)
                            and not ({"dispatch", "renewal", "renewalPending"} &
                                     set((saved or {}).get("schedulePlan", {}))))
                    from source_console_agent import absent
                    for slot in ("policy-0.json", "policy-1.json"):
                        absent(self.dir / slot)
                else:
                    require(owned is None)
                    self._manual_only()
                self.profiles[-1].update(exportMethod=agent.export_method, consistency=agent.consistency)
                if getattr(agent, "required_metadata", False) is True:
                    self.profiles[-1]["requiredMetadata"] = True
            if getattr(agent, "standby", False) is True:
                require(not enrolled and self.renewal_input is None and not self.scheduling
                        and len(conf["profiles"]) == 1 and owned is None)
                self._manual_only()
                self.profiles[-1]["standby"] = True
                # The profile fixes both origins. Also bind both signed
                # grant files across a restart of the private panel.
                digest.update(agent.standby_binding)
            digest.update(hashlib.sha256(profile.read_bytes()).digest())
        digest.update(json.dumps(conf["profiles"], sort_keys=True).encode())
        self.plan = digest.hexdigest()
        self.profile_pins = {name: hashlib.sha256(private(Path(item["bootstrap"])).read_bytes()).digest()
                             for name, item in zip(self.agents, conf["profiles"], strict=True)}
        self.paths = {item["id"]: Path(item["bootstrap"]) for item in conf["profiles"]}
        if self.revision != conf["revision"]:
            # All profiles share one executable. The adapter also checks the envelope revision.
            require(next(iter(self.agents.values()))._call("version")["revision"] == self.revision)
        if self.renewal_input is not None:
            require(saved["plan"] == self.plan)
            self.state = saved
            if self.renewal is not None:
                if not self.renewal["applied"]:
                    self._review_head(self.renewal)
                # A restored schedule must select its pinned policy before
                # constructing a scheduler, even if a pass was interrupted.
                return
            if "manualOperation" not in saved:
                self._review_head(review)
            else:
                require(saved["phase"] in ("RUNNING", "FAILED", "BLOCKED"))
        if self.expired is not None:
            require(saved["plan"] == self.plan)
            last, generation = saved["sequence"], saved["generation"]
            require(type(last) is int and last >= 0 and type(generation) is str
                    and (generation == "" if not last else re.fullmatch("[a-f0-9]{64}", generation)))
            head = self.expired
            if head["sequence"] == last:
                require(head.get("generation", "") == generation)
            else:
                # A crash can leave the console one receipt behind the source.
                # Display the verified source head without adopting it locally.
                admitted = saved.get("manualOperation") or saved.get("schedulePlan", {}).get("inFlight")
                require(isinstance(admitted, str) and re.fullmatch("[a-f0-9]{64}", admitted)
                        and head["phase"] == "COMPLETE" and head["sequence"] == last + 1
                        and head["generation"] != generation)
            self.state = saved
            return
        if self.scheduling:
            from source_console_schedule import ConsoleSchedule
            self.scheduler = ConsoleSchedule(self)
        if saved is not None:
            self.state = saved
            require(self.state["plan"] == self.plan)
            if owned is not None:
                require(owned in self.agents)
            elif (self.state["phase"] in ("RUNNING", "READY", "COMPLETE", "FAILED")
                  or (self.state["phase"] == "BLOCKED" and "manualOperation" in self.state)):
                self.reconcile()
        else:
            self.state = dict(plan=self.plan, selected="", phase="UNCONFIGURED",
                              sequence=0, generation="", history=[], message="")
            self.save()

    def _manual_only(self):
        require(not self.scheduling and self.control is None and self.scheduler is None)
        # The command line alone cannot detach an existing control installation.
        for marker in (self.dir / "control-status.json", self.dir / "policy-0.json",
                       self.dir / "policy-1.json", Path("/policy.json")):
            try:
                marker.lstat()
            except FileNotFoundError:
                continue
            raise ValueError("control-bound source")

    @staticmethod
    def _installed(review):
        require(review["applied"] is True and "approval" not in review
                and review["currentDigest"] == review["candidateDigest"]
                and review["currentRevision"] == review["candidateRevision"]
                and review["currentExpiresUnix"] == review["candidateExpiresUnix"])
        return dict(revision=review["currentRevision"], expiresUnix=review["currentExpiresUnix"])

    def _review_head(self, review):
        if self.renewal_policy is None:
            self._manual_only()
        else:
            record = self.state["schedulePlan"]
            require(record["current"] == review["schedule"] and not review["schedule"]["enabled"]
                    and record["inFlight"] is None and record["desired"] is None)
            self._renewal_anchor()
            self._previous_transition(review)
        seq = self.state["sequence"]
        require(type(seq) is int and seq >= 0 and "manualOperation" not in self.state
                and self.state["phase"] == ("COMPLETE" if seq else "READY")
                and review["phase"] == ("COMPLETE" if seq else "IDLE")
                and seq == review["sequence"] and review.get("generation", "") == self.state["generation"]
                and read(self.path) == self.state)

    def _pending_review(self):
        require(self.manual is None and self.expired is None and self.renewed is None)
        selected = self.state["selected"]
        self._review_head(self.renewal)
        agent = self.agents[selected]
        limit, current = agent.renewal_review(self.renewal_input)
        require(current == self.renewal and current["applied"] is False
                and limit == self.profiles[0]["limitBytes"])
        return agent

    def _renewal_anchor(self):
        from source_control import POLICY, LIMIT
        original = hashlib.sha256(read_private_bytes(private(POLICY), LIMIT)).hexdigest()
        record = self.state["schedulePlan"]
        require(original == (record["renewal"]["anchor"] if "renewal" in record else record["policy"]))
        return original

    @staticmethod
    def _renewal_result(review):
        from source_console_agent import _applied_review
        value = review if review["applied"] else _applied_review(review)
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

    @staticmethod
    def _renewal_position(review, *, successor=False):
        # The next signed preview can prove which side of an interrupted
        # transition is installed even after the proposed window expires.
        names = ("anchorDigest", "profile", "phase", "sequence", "generation", "schedule")
        fields = [review.get(name) for name in names]
        prefix = "candidate" if successor else "current"
        fields += [review[prefix + suffix] for suffix in ("Digest", "Revision", "ExpiresUnix")]
        fields.append(review["policy" if successor else "previousPolicy"])
        return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

    def _previous_transition(self, review):
        record = self.state["schedulePlan"]
        pending = record.get("renewalPending")
        if not pending or pending["result"] == self._renewal_result(review):
            require(record["policy"] == review["previousPolicy"])
            if pending:
                require(pending["after"] == self._renewal_position(review, successor=True))
                if not review["applied"]:
                    require(pending["approval"] == review["approval"]
                            and pending["before"] == self._renewal_position(review))
            return None
        # Expired consent can never authorize the new pair. Accept a fresh
        # review only if its authenticated predecessor is one of the two
        # recorded positions, including the exact policy and frozen schedule.
        require(not review["applied"] and time.time() >= pending["expiresUnix"]
                and review["candidateRevision"] > pending["revision"]
                and review["policyRevision"] > pending["policyRevision"])
        previous = self._renewal_position(review)
        if previous == pending["before"]:
            require(record["policy"] == review["previousPolicy"])
            return "unchanged"
        require(previous == pending["after"] and record["policy"] != review["previousPolicy"])
        return "installed"

    def _stage_renewal(self, review):
        record = self.state["schedulePlan"].copy()
        if self._previous_transition(review) == "installed":
            record["renewal"] = dict(anchor=self._renewal_anchor(), previous=record["policy"],
                                     grant=review["currentDigest"])
            record["policy"] = review["previousPolicy"]
        record["renewalPending"] = dict(approval=review["approval"], result=self._renewal_result(review),
                                        before=self._renewal_position(review),
                                        after=self._renewal_position(review, successor=True),
                                        expiresUnix=review["policyExpiresUnix"],
                                        revision=review["candidateRevision"], policyRevision=review["policyRevision"])
        self._persist_renewal(record)

    def _persist_renewal(self, record):
        from source_console_schedule import owner
        state = dict(self.state, schedulePlan=record, nonce=secrets.token_hex(16))
        require(owner(state, True) == self.state["selected"] and read(self.path) == self.state)
        persist(self.path, state)
        self.state = state

    def _select_schedule_renewal(self, review):
        from source_console_schedule import ConsoleSchedule
        installed = self._installed(review)
        record = self.state["schedulePlan"]
        binding = dict(anchor=self._renewal_anchor(), previous=review["previousPolicy"], grant=review["candidateDigest"])
        require(self.control is not None and hashlib.sha256(self.control.pin).hexdigest() == binding["anchor"]
                and self.scheduler is None and read(self.path) == self.state)
        restored = "renewalPending" not in record
        if restored:
            # Ordinary restart may find a running pass or a pending local
            # pause. The scheduler, not renewal, reconciles those outcomes.
            require(record["policy"] == review["policy"] and record.get("renewal") == binding)
        else:
            self._review_head(review)
            agent = self.agents[self.state["selected"]]
            head = agent.schedule_head(self.state["sequence"], self.state["generation"])
            require(head["phase"] == review["phase"] and not head["operation"])
            status = agent.schedule_status()
            require(status is not None and status["config"] == review["schedule"] and status["phase"] == "PAUSED")
        self.control.select_renewal(self.renewal_input, self.renewal_policy, review, restore=restored)
        if not restored:
            # select_renewal installed the interlock. Never activate a new
            # policy offline until a matching online refresh has cleared it.
            committed = dict(record, policy=review["policy"], renewal=binding)
            del committed["renewalPending"]
            self._persist_renewal(committed)
        self.key = secrets.token_bytes(32)
        self.renewed, self.renewal = installed, None
        self.scheduler = ConsoleSchedule(self)

    def _apply_renewal(self, fields):
        require(set(fields) == {"action", "token", "approval", "lang", "receiverReady"}
                and fields["action"] == "renewal-apply" and fields["receiverReady"] == "yes"
                and fields["lang"] in ("ru", "en") and hmac.compare_digest(self.token(), fields["token"])
                and hmac.compare_digest(self.renewal["approval"], fields["approval"]))
        agent = self._pending_review()
        if self.renewal_policy is not None:
            self.control.check_renewal(self.renewal_input, self.renewal_policy, self.renewal)
            self._review_head(self.renewal)
            # Persist consent before the Go agent can replace the signed head.
            self._stage_renewal(self.renewal)
            result = agent.renewal_apply(fields["approval"])
            return self._select_schedule_renewal(result)
        result = agent.renewal_apply(fields["approval"])
        self._review_head(result)
        require(all(result[name] == self.renewal[name] for name in
                    ("anchorDigest", "profile", "candidateDigest", "candidateRevision",
                     "candidateNotBefore", "candidateExpiresUnix")))
        installed = self._installed(result)
        head = agent.status()
        self._review_head(head)
        # The CLI owns durable authority. A lost reply is recovered from the
        # exact signed successor upon reopening, without a second apply.
        self.key = secrets.token_bytes(32)
        self.renewed, self.renewal = installed, None

    def save(self, **values):
        require(self.expired is None and self.renewal is None)
        state = dict(self.state, **values, nonce=secrets.token_hex(16))
        if state["phase"] in ("COMPLETE", "READY"):
            state.pop("manualOperation", None)
        persist(self.path, state)
        self.state = state

    def token(self):
        return hmac.digest(self.key, self.state["nonce"].encode(), "sha256").hex()

    def view(self):
        if self.renewal is not None:
            self._pending_review()
            view = dict(selected=self.state["selected"], profiles=self.profiles, revision=self.revision,
                        renewal=self.renewal.copy())
            if self.renewal_policy is not None:
                previous = self._previous_transition(self.renewal)
                if previous:
                    view["previousTransition"] = previous
            return view
        if self.expired is not None:
            selected = self.state["selected"]
            _, snapshot = self.agents[selected].expired_status()
            require(snapshot == self.expired and read(self.path) == self.state)
            return dict(selected=selected, profiles=[p for p in self.profiles if p["id"] == selected],
                        revision=self.revision, expiredStatus=snapshot.copy())
        view = dict(self.state, profiles=self.profiles, revision=self.revision)
        view.pop("schedulePlan", None)
        view.pop("manualOperation", None)
        if self.renewed is not None:
            view["renewed"] = self.renewed.copy()
        prepared = self._prepared_agent()
        standby = self._standby_agent()
        view.pop("standbyReceipt", None)
        if standby and self.state["phase"] == "COMPLETE":
            verified = standby.confirmed_receiver(self.state["sequence"], self.state["generation"])
            if verified is not None:
                view["standbyReceipt"] = verified
        if self.state["phase"] == "BLOCKED" and ("manualOperation" in self.state or prepared or standby):
            view["canRecheck"] = True
        if prepared and self.state["phase"] == "COMPLETE":
            verified = prepared.confirmed_export(self.state["sequence"], self.state["generation"])
            if verified is not None:
                view["prepared"] = verified
        if self.manual is not None:
            view["manual"] = self.manual.view()
        elif self.scheduler and (self.scheduler.owned or self.state["phase"] in ("READY", "COMPLETE")):
            view["schedule"] = self.scheduler.view()
        return view

    def _standby_agent(self):
        agent = self.agents.get(self.state.get("selected"))
        return agent if getattr(agent, "standby", False) is True else None

    def _prepared_agent(self):
        agent = self.agents.get(self.state.get("selected"))
        return agent if getattr(agent, "export_method", None) is not None else None

    def manual_status(self):
        agent = self.agents[self.state["selected"]]
        if "manualOperation" in self.state:
            require(self.state["phase"] in ("RUNNING", "FAILED", "BLOCKED"))
            return agent.recover_manual(self.state["manualOperation"], self.state["sequence"],
                                        self.state["generation"])
        return agent.status()

    def _record_manual(self, result, *, checking=False):
        previous = self.state["sequence"]
        unchanged = result.get("unchanged") is True
        if unchanged or (checking and "manualOperation" not in self.state):
            # Reading an export or checking both receivers can fail before
            # admission. Reopen only an unchanged head on an explicit check.
            prepared, standby = self._prepared_agent(), self._standby_agent()
            require((prepared or standby) and "manualOperation" not in self.state and self.state["phase"] == "RUNNING"
                    and type(result["sequence"]) is int and result["sequence"] == previous
                    and result["generation"] == self.state["generation"])
            if unchanged:
                require(prepared and not checking and previous > 0
                        and set(result) == {"sequence", "generation", "unchanged"})
            else:
                require(checking and result.get("resumable") is False
                        and result.get("phase") == ("COMPLETE" if previous else "IDLE"))
            if previous:
                if prepared:
                    require(prepared.confirmed_export(previous, result["generation"]) is not None)
                else:
                    require(standby.confirmed_receiver(previous, result["generation"]) is not None)
            message = "EXPORT_HEAD_CONFIRMED" if prepared else "RECEIVER_HEAD_CONFIRMED"
            self.save(phase="COMPLETE" if previous else "READY",
                      message="EXPORT_NOT_ADVANCED" if unchanged else message)
            return
        if result.get("resumable") is True:
            require(result["sequence"] == previous and result["generation"] == self.state["generation"])
            self.save(phase="FAILED", message="RESUME")
            return
        require("manualOperation" in self.state and type(result["sequence"]) is int
                and result["sequence"] == previous + 1 and re.fullmatch("[0-9a-f]{64}", result["generation"])
                and result["generation"] != self.state["generation"])
        standby = self._standby_agent()
        if standby:
            require(standby.confirmed_receiver(result["sequence"], result["generation"]) is not None)
        row = dict(sequence=result["sequence"], generation=result["generation"],
                   when=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
        self.save(phase="COMPLETE", message="", sequence=row["sequence"], generation=row["generation"],
                  history=self.state["history"][-99:] + [row])

    def finish_manual(self):
        job = self.manual
        if not job or job.worker.is_alive():
            return
        job.worker.join()
        try:
            require(job.result is not None)
            self._record_manual(job.result, checking=job.checking)
        except (ValueError, KeyError, TypeError, RuntimeError):
            self.save(phase="BLOCKED", message="CHECK_SOURCE")
        self.manual = None

    def reconcile(self):
        # No automatic retry. An advance requires this exact operation and
        # a freshly verified checkpoint, even if source-run did not reply.
        try:
            status = self.manual_status()
            if "manualOperation" in self.state:
                self._record_manual(status)
                return
            seq = self.state["sequence"]
            if (status["resumable"] and status["sequence"] == seq
                    and status["generation"] == self.state["generation"]):
                self.save(phase="FAILED", message="RESUME")
                return
            if (self.state["phase"] in ("COMPLETE", "READY")
                    and status["phase"] == ("COMPLETE" if seq else "IDLE")
                    and (status["sequence"], status["generation"]) == (seq, self.state["generation"])):
                return
        except Exception:
            pass
        self.save(phase="BLOCKED", message="CHECK_SOURCE")

    def _attempt_seconds(self, fields):
        # The form cannot turn an installed small profile into a large one.
        if "attemptMinutes" not in fields:
            return 600
        minutes = fields["attemptMinutes"]
        require(type(minutes) is str and re.fullmatch("[1-9][0-9]{1,3}", minutes) and 10 <= int(minutes) <= 1440)
        selected = self.state["selected"]
        require(selected in self.agents)
        profile, = (profile for profile in self.profiles if profile["id"] == selected)
        require(profile["limitBytes"] > (64 << 20))
        require(hashlib.sha256(private(self.paths[selected]).read_bytes()).digest() == self.profile_pins[selected])
        require(self.agents[selected].validate() == profile["limitBytes"])
        return int(minutes) * 60

    def act(self, fields):
        require(self.expired is None)
        if self.renewal is not None:
            return self._apply_renewal(fields)
        if self.renewed is not None and self.renewal_policy is None and fields.get("action") != "pause-capture":
            self._manual_only()
        action = fields.get("action")
        expected = {"action", "confirm", "lang", "token"}
        if action == "configure":
            expected.add("profile")
        elif action == "schedule-apply-policy":
            expected.add("approval")
        elif action in ("schedule-create", "schedule-enable", "schedule-delegate"):
            expected.add("intervalMinutes")
            if action == "schedule-enable" and "startNow" in fields:
                require(fields["startNow"] == "yes")
                expected.add("startNow")
        if action in ("schedule-delegate", "schedule-release") and "allowImmediate" in fields:
            require(type(fields["allowImmediate"]) is str and fields["allowImmediate"] == "yes")
            expected.add("allowImmediate")
        if action in ("capture", "resume", "schedule-create", "schedule-delegate") and "attemptMinutes" in fields:
            expected.add("attemptMinutes")
        require(set(fields) == expected and fields["confirm"] == "yes" and fields["lang"] in ("ru", "en"))
        require(hmac.compare_digest(self.token(), fields["token"]))
        phase = self.state["phase"]
        if self.manual is not None:
            require(phase == "RUNNING" and action == "pause-capture")
            return self.manual.pause()
        attempt_seconds = self._attempt_seconds(fields)
        if action in ("schedule-create", "schedule-enable", "schedule-pause",
                      "schedule-delegate", "schedule-adopt", "schedule-hold", "schedule-release",
                      "schedule-review-policy", "schedule-apply-policy"):
            require(self.scheduler is not None)
            return self.scheduler.act(fields, attempt_seconds=attempt_seconds)
        require(not self.scheduler or not self.scheduler.owned)
        if action == "configure":
            selected = fields["profile"]
            require(phase == "UNCONFIGURED" and selected in self.agents)
        else:
            selected = self.state["selected"]
            require((action == "capture" and phase in ("READY", "COMPLETE")) or
                    (action == "resume" and phase == "FAILED" and self.state["message"] == "RESUME") or
                    (action == "check-capture" and phase == "BLOCKED"
                     and ("manualOperation" in self.state or self._prepared_agent() or self._standby_agent())))
        agent = self.agents[selected]
        require(hashlib.sha256(private(self.paths[selected]).read_bytes()).digest() == self.profile_pins[selected])
        if getattr(agent, "export_method", None) is not None and self.scheduling:
            require(agent.local_prepared_schedule is True and self.control is not None
                    and self.scheduler is not None and self.schedule_authority is None)
        elif getattr(agent, "export_method", None) is not None or getattr(agent, "standby", False) is True:
            self._manual_only()
        if action != "check-capture" and self.control and not self.control.refresh():
            # Consume this confirmation. A later policy recovery needs a fresh review.
            self.save()
            return
        if action in ("capture", "resume"):
            agent.verify_manual_cli()
        self.save(phase="RUNNING", selected=selected, message="")
        try:
            agent.validate()
            if action == "configure":
                agent.initialize()
                self.save(phase="READY")
                return
            self.manual = ManualCapture(self, agent, action == "resume", checking=action == "check-capture",
                                        attempt_seconds=attempt_seconds)
            self.manual.worker.start()
        except Exception:
            self.manual = None
            self.reconcile()


def enrollment_limits_path(args):
    option = getattr(args, "enrollment_limits", None)
    if option is None:
        return None
    require(not getattr(args, "config", None) and str(option) == str(ENROLLMENT_LIMITS)
            and args.enroll == ENROLLMENT_LIMITS.parent)
    return ENROLLMENT_LIMITS


def read_enrollment_limits(path, grant):
    private(path.parent, True)
    raw = read_private_bytes(path, 1 << 20)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {"format", "profile", "source", "ingress", "maxMiB", "entryLimit"})
    require(value["format"] == "outpost-source-enrollment-limits-1")
    for key in ("profile", "source", "ingress"):
        require(type(value[key]) is str and re.fullmatch("[0-9a-f]{64}", value[key]) and value[key] == grant[key])
    mib, entries = value["maxMiB"], value["entryLimit"]
    require(type(mib) is int and 1 <= mib <= 131072 and type(grant["maxBytes"]) is int
            and mib <= grant["maxBytes"] // (2 << 20))
    require(type(entries) is int and 1 <= entries <= 32768)
    return mib, entries, hashlib.sha256(raw).digest()


class Enrollment:
    """The root and destination come from the installation. Only relative denials can be added."""
    control = None

    def __init__(self, args):
        self.args = args
        self.limits_path = enrollment_limits_path(args)
        self.dir = private(args.directory, True)
        self.dest = self.dir / "enrollment"
        self.host = "127.0.0.1:" + str(args.port)
        self.secret = secrets.token_hex(32)
        self.review = self.editing = None
        self.lock = (self.dir / "console.lock").open("a")
        try:
            self._load()
        except Exception:
            self.lock.close()
            raise

    def _load(self):
        from urllib.parse import urlsplit
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.inputs = self.inventory()
        volume, tree, grant, policy, public = self.inputs
        receiver = grant["ingress"]
        source = grant["source"]
        require(policy["node"] == receiver and receiver != source and policy["ingress"] == [grant])
        require(volume["scope"] == source and volume["epoch"] == 1 and not policy.get("targets"))
        domain, = policy["domains"]
        trusted = domain["placement"]
        require(domain["trust"] == grant["trust"] and trusted["domain"] == grant["trust"]["domain"])
        require(trusted["allowedClasses"] == ["trusted"] and trusted["holders"] == [receiver]
                and trusted["transit"] == [source] and not trusted.get("targets") and not trusted.get("cloudEdges"))
        edge, = trusted["edges"]
        require(edge["from"] == source and edge["to"] == receiver and edge["mode"] == "push")
        nodes = policy["nodes"]
        require(len(nodes) == 2 and {n["id"] for n in nodes} == {source, receiver}
                and all(n["class"] == "trusted" for n in nodes))
        node, = [n for n in nodes if n["id"] == receiver]
        self.endpoint = node["endpoint"]
        parts = urlsplit(self.endpoint)
        require(parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
                and self.endpoint == "https://" + parts.netloc and parts.port != 0)
        require(re.fullmatch("[0-9a-f]{64}", grant["profile"]) and re.fullmatch("[0-9a-f]{64}", receiver))
        self.start, self.expiry = receiver_window(policy, grant)
        if self.limits_path is None:
            self.limit = min(64, grant["maxBytes"] // (2 << 20))
        else:
            self.limit, self.max_entries, self.limits_pin = read_enrollment_limits(self.limits_path, grant)
            self.authority_pin = read_private_bytes(self.args.enroll / "authority.json", 16 << 10)
            require(json.loads(self.authority_pin, object_pairs_hook=unique) == grant)
        require(self.limit > 0 and self.start <= time.time() < self.expiry)

    def inventory(self):
        return (read(self.args.enroll / "volume.json"), read(self.args.enroll / "tree.json"),
                read(self.args.enroll / "authority.json"), read(Path("/policy.json")),
                read(self.args.enroll / "public.json"))

    def token(self):
        return self.secret

    def view(self):
        view = dict(tree=self.inputs[1]["path"], receiver=self.inputs[2]["ingress"], target=self.endpoint,
                    maxMiB=self.limit, revision=self.args.revision, review=self.review, editing=self.editing,
                    expires=datetime.datetime.fromtimestamp(self.expiry, datetime.timezone.utc).isoformat())
        if self.limits_path is not None:
            view["maxEntries"] = self.max_entries
        return view

    def form(self, fields):
        view = self.view()
        keys = {"token", "tree", "receiver", "label", "targetLabel", "limit", "confirm", "lang", "exclusions"}
        if "maxEntries" in view:
            keys.add("entryLimit")
        require(set(fields) == keys)
        require(all(type(v) is str for v in fields.values()))
        require(fields["token"].isascii() and hmac.compare_digest(self.token(), fields["token"]))
        require(fields["lang"] in ("ru", "en") and fields["confirm"] == "yes")
        require(fields["tree"] == view["tree"] and fields["receiver"] == view["receiver"])
        require(re.fullmatch("[1-9][0-9]{0,5}", fields["limit"]) and int(fields["limit"]) <= view["maxMiB"])
        if "maxEntries" in view:
            require(re.fullmatch("[1-9][0-9]{0,4}", fields["entryLimit"])
                    and int(fields["entryLimit"]) <= view["maxEntries"])
        for k in ("label", "targetLabel"):
            value = fields[k]
            require(value.isprintable() and value.strip() == value and 1 <= len(value) <= 80)
        return fields["label"], fields["targetLabel"], int(fields["limit"]), parse_exclusions(fields["exclusions"])

    def unchanged(self):
        if self.limits_path is not None:
            require(read_enrollment_limits(self.limits_path, self.inputs[2])[2] == self.limits_pin)
            require(read_private_bytes(self.args.enroll / "authority.json", 16 << 10) == self.authority_pin)
        require(self.inventory() == self.inputs and self.start <= time.time() < self.expiry)
        require(not self.dest.exists() and not self.dest.is_symlink())

    def submit(self, fields):
        if self.review is None:
            label, target, mib, exclusions = self.form(fields)
            self.unchanged()
            self.review = dict(label=label, targetLabel=target, limit=mib, exclusions=exclusions)
            if self.limits_path is not None:
                self.review["entryLimit"] = int(fields["entryLimit"])
            self.editing = None
            self.secret = secrets.token_hex(32)
            return self
        # The second form carries only an intent and a single-use token. Never
        # reconstruct paths, receiver or limits from hidden confirmation fields.
        require(all(type(v) is str for v in fields.values()))
        require(fields["token"].isascii() and hmac.compare_digest(self.token(), fields["token"]))
        require(fields["lang"] in ("ru", "en"))
        keys = {"token", "lang", "action"}
        if fields["action"] == "edit":
            require(set(fields) == keys)
            self.editing, self.review = self.review, None
            self.secret = secrets.token_hex(32)
            return self
        require(fields["action"] == "apply" and set(fields) == keys | {"confirm"} and fields["confirm"] == "yes")
        self.secret = secrets.token_hex(32)
        if self.control and not self.control.refresh():
            return self
        self.unchanged()
        label, target, mib = self.review["label"], self.review["targetLabel"], self.review["limit"]
        volume, tree, grant, _, public = self.inputs
        domain = grant["trust"]["domain"]
        base = self.args.enroll
        local = dict(format="outpost-bootstrap-2", volume=volume, directory=str(Path(volume["root"]) / "runtime"),
                     node=grant["source"], ownerPublicKey=public["publicKey"], credentialFiles={},
                     certificateFile=str(base / "source.crt"), privateKeyFile=str(base / "source.key"),
                     caFile=str(base / "ca.crt"))
        selection = dict(rules=selection_rules(domain, self.review["exclusions"]),
                         domains={domain: True}, entryLimit=self.review.get("entryLimit", 128))
        profile = dict(id=grant["profile"], origin=tree["origin"], consistency="best-effort", selection=selection,
                       maxSourceBytes=mib << 20, minimumCopies=1, copyTargets=[grant["ingress"]])
        boot = dict(format="outpost-source-agent-1", local=local, profile=profile, tree=tree,
                    dataKeyFile=str(base / "data-owner.json"), writerKeyFile=str(base / "writer-key.json"),
                    authorityFile=str(base / "authority.json"), endpoint=self.endpoint,
                    limits=dict(capacity=256 << 20, reserve=54 << 20, spool=64 << 20, telemetry=1 << 20))
        if self.control:
            self.control.bind(boot)
        name = "source-" + grant["profile"][:32]
        offer = dict(id=name, label=label, target=target, bootstrap=str(self.dest / "source.json"))
        config = dict(format="outpost-source-console-1", op=str(self.args.op), directory=str(self.dir),
                      port=self.args.port, revision=self.args.revision, profiles=[offer])
        # Both documents must appear in one rename. There is still no job or CLI invocation.
        staging = Path(tempfile.mkdtemp(dir=self.dir, prefix=".enrolling-"))
        try:
            persist(staging / "source.json", boot)
            persist(staging / "console.json", config)
            agent = Agent(self.args.op, staging / "source.json", staging)
            require(agent.validate() == mib << 20)
            self.unchanged()
            os.rename(staging, self.dest)
        finally:
            if staging.exists():
                for entry in ("source.json", "console.json"):
                    (staging / entry).unlink(missing_ok=True)
                staging.rmdir()
        parent = os.open(self.dir, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        self.lock.close()
        app = Console(self.dest / "console.json", **schedule_options(self.args))
        app.control = self.control
        return app


def schedule_options(args):
    opts = dict(scheduling=getattr(args, "schedule_console", False),
                schedule_authority=getattr(args, "schedule_authority", None))
    require(opts["schedule_authority"] is None or opts["scheduling"]
            and re.fullmatch("[0-9a-f]{64}", opts["schedule_authority"]))
    return opts


def application(args):
    require(not schedule_options(args)["scheduling"] or getattr(args, "control_endpoint", None))
    app = local_application(args)
    if getattr(args, "control_endpoint", None) is not None:
        from source_control import PinnedControl
        try:
            if not args.config:
                require(args.enroll == Path("/private"))
            if isinstance(app, Console):
                for agent in app.agents.values():
                    require(getattr(agent, "standby", False) is not True)
                    if getattr(agent, "export_method", None) is not None:
                        require(app.prepared_schedule is True and agent.local_prepared_schedule is True)
            app.control = PinnedControl(args.control_endpoint, app.dir, persist)
            if isinstance(app, Console):
                for path in app.paths.values():
                    app.control.bind(read(path))
                if app.renewal_policy is not None and app.renewal["applied"]:
                    app._select_schedule_renewal(app.renewal)
                if app.scheduler and app.scheduler.delegated:
                    app.scheduler.dispatch.restore_policy()
        except Exception:
            app.lock.close()
            raise
    return app


def local_application(args):
    # Validate the option even on restart. Only a new profile reads the file.
    enrollment_limits_path(args)
    renewal = getattr(args, "renewal_input", None)
    policy = getattr(args, "renewal_policy", None)
    previous = getattr(args, "renewal_previous_policy", None)
    if renewal is not None:
        private(renewal)
    if policy is not None:
        require(renewal is not None and getattr(args, "schedule_console", False)
                and getattr(args, "control_endpoint", None) and getattr(args, "schedule_authority", None) is None)
    else:
        require(previous is None)
        if renewal is not None:
            require(not getattr(args, "schedule_console", False) and getattr(args, "control_endpoint", None) is None)
    options = dict(renewal_input=renewal, renewal_policy=policy, renewal_previous_policy=previous, **schedule_options(args))
    if args.config:
        require(args.upgrade_from is None and not any((args.directory, args.op, args.revision, args.port)))
        return Console(args.config, prepared_schedule=(options["scheduling"] is True
                                                        and bool(getattr(args, "control_endpoint", None))), **options)
    require(args.directory and args.op and args.revision and args.port and 1024 <= args.port <= 65535)
    require(re.fullmatch("[0-9a-f]{40}", args.revision) and args.op.resolve() == args.op)
    private(args.directory, True)
    private(args.enroll, True)
    path = args.directory / "enrollment"
    if path.exists() or path.is_symlink():
        saved = private(path, True) / "console.json"
        return Console(saved, enrollment=args, **options)
    require(args.upgrade_from is None and renewal is None)
    return Enrollment(args)


class Request(BaseHTTPRequestHandler):
    server_version = "Outpost"
    sys_version = ""
    timeout = 8

    def log_message(self, *args):
        pass

    def reply(self, status, body="", location=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        # A client may close the socket immediately after a zero-length
        # response. Do not send an empty buffer after the final header.
        if data:
            self.wfile.write(data)

    def do_GET(self):
        app = self.server.app
        if self.headers.get_all("Host") != [app.host] or self.path not in ("/", "/?lang=ru", "/?lang=en"):
            return self.reply(404)
        page = render_setup if isinstance(app, Enrollment) else render
        lang = "en" if self.path.endswith("=en") else "ru"
        if isinstance(app, Console) and (app.expired is not None or app.renewal is not None):
            try:
                return self.reply(200, page(app.view(), "" if app.expired is not None else app.token(), lang))
            except (OSError, RuntimeError, TypeError, KeyError, ValueError):
                return self.reply(409, "Local source status unavailable." if lang == "en"
                                  else "Состояние локального источника недоступно.")
        body = page(app.view(), app.token(), lang)
        # A local stop must stay usable during a control outage. Fresh
        # policy is checked in act() before any subsequent start or resume.
        if app.control and not (isinstance(app, Console) and app.manual is not None):
            body = app.control.decorate(body, lang)
        return self.reply(200, body)

    def do_POST(self):
        app = self.server.app
        try:
            setup = isinstance(app, Enrollment)
            require(self.path == ("/setup" if setup else "/action") and self.headers.get_all("Host") == [app.host])
            require(self.headers.get_all("Origin") == ["http://" + app.host])
            require(self.headers.get_all("Content-Type") == ["application/x-www-form-urlencoded"])
            require("Transfer-Encoding" not in self.headers and len(self.headers.get_all("Content-Length", [])) == 1)
            require(re.fullmatch("[1-9][0-9]{0,4}", self.headers["Content-Length"]))
            size = int(self.headers["Content-Length"])
            require(size <= (32768 if setup else 1024))
            raw = self.rfile.read(size)
            # Decoding with replacement could silently turn a denial into a
            # different path. Bound the encoded request before decoding it.
            require(len(raw) == size and not re.search(rb"%(?![0-9A-Fa-f]{2})", raw))
            count = 8
            if setup:
                count = 10 if app.limits_path is not None else 9
            fields = unique(parse_qsl(raw.decode("ascii"), strict_parsing=True, errors="strict",
                                      keep_blank_values=True, max_num_fields=count))
            if setup:
                self.server.app = app.submit(fields)
            else:
                app.act(fields)
        except (ValueError, KeyError, TypeError, RuntimeError, OSError):
            return self.reply(409, "Check the current source plan and reload.")
        return self.reply(303, location="/?lang=" + fields["lang"])


class Server(socketserver.UnixStreamServer):
    def service_actions(self):
        if isinstance(self.app, Console) and self.app.expired is None and self.app.renewal is None:
            if self.app.manual is not None:
                self.app.finish_manual()
            elif self.app.scheduler:
                self.app.scheduler.tick()

    def handle_error(self, request, client_address):
        print("console request failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config", type=Path)
    mode.add_argument("--enroll", type=Path)
    parser.add_argument("--enrollment-limits", choices=[str(ENROLLMENT_LIMITS)],
                        help="use prepared local limits for a new enrollment only")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--op", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--upgrade-from", metavar="COMMIT",
                        help="use --revision for this run with an existing enrollment pinned to COMMIT")
    parser.add_argument("--port", type=int)
    parser.add_argument("--renewal-input", type=Path, metavar="SIGNED_AUTHORITY",
                        help="review a pre-signed successor for one installed source, or reopen it")
    parser.add_argument("--renewal-policy", type=Path, metavar="POLICY",
                        help="include the signed receiver policy for a paused local schedule")
    parser.add_argument("--renewal-previous-policy", type=Path, metavar="POLICY",
                        help="previously approved receiver policy, defaults to the original policy")
    parser.add_argument("--schedule-console", action="store_true",
                        help="offer the private schedule editor for a control-bound source")
    parser.add_argument("--schedule-authority", metavar="SERVICE_SPKI_SHA256",
                        help="offer local opt-in to schedules signed by this pinned control service")
    parser.add_argument("--control-endpoint", metavar="HTTPS_ORIGIN",
                        help="compare the receiver policy with /policy.json over mutual TLS")
    os.umask(0o077)
    app = application(parser.parse_args())
    path = app.dir / "console.sock"
    if path.exists():
        require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == os.getuid())
        path.unlink()
    with Server(str(path), Request) as server:
        path.chmod(0o600)
        server.app = app
        server.serve_forever()


if __name__ == "__main__":
    main()
