"""Owner-confirmed bridge to the durable Go source scheduler.

Only the HTTP server thread changes console state. A single worker runs a
bounded CLI pass, with the schedule lock and source lease enforced in Go.
"""
import datetime
import hashlib
import re
import secrets
import threading
import time

from source_console_agent import PROGRESS_PHASES, identifier, integer, require, validate_schedule_config


FORMAT = "outpost-console-schedule-1"
ACTIONS = ("schedule-create", "schedule-enable", "schedule-pause",
           "schedule-delegate", "schedule-adopt", "schedule-hold", "schedule-release",
           "schedule-review-policy", "schedule-apply-policy")


def owner(state, allowed, authority=None):
    """Recognize only this console's explicit, local schedule transaction."""
    if "schedulePlan" not in state:
        return None
    record = state["schedulePlan"]
    keys = {"format", "selected", "plan", "policy", "current", "desired", "inFlight"}
    require(allowed and state["phase"] in ("READY", "COMPLETE")
            and set(record) in (keys, keys | {"dispatch"}, keys | {"dispatch", "policyChange"},
                                keys | {"renewal"}, keys | {"renewalPending"}, keys | {"renewal", "renewalPending"})
            and record["format"] == FORMAT and record["selected"] == state["selected"]
            and record["plan"] == state["plan"])
    if record["inFlight"] is not None:
        identifier(record["inFlight"])
    identifier(record["policy"])
    sequence = integer(state["sequence"], 0)
    require((sequence == 0) == (state["phase"] == "READY"))
    if sequence:
        identifier(state["generation"])
    else:
        require(state["generation"] == "")
    current, desired = record["current"], record["desired"]
    require(current is not None or desired is not None)
    if current is not None:
        validate_schedule_config(current)
    if desired is not None:
        validate_schedule_config(desired)
        if current is None:
            require(desired["revision"] == 1 and not desired["enabled"] and not record["inFlight"])
        else:
            require(desired["revision"] == current["revision"] + 1 and desired["enabled"] != current["enabled"])
    if "renewal" in record:
        renewal = record["renewal"]
        require(authority is None and type(renewal) is dict and set(renewal) == {"anchor", "previous", "grant"})
        for value in renewal.values():
            identifier(value)
        require(record["policy"] not in (renewal["anchor"], renewal["previous"]))
    if "renewalPending" in record:
        pending = record["renewalPending"]
        require(authority is None and current is not None and not current["enabled"]
                and record["inFlight"] is None and desired is None
                and type(pending) is dict and set(pending) == {
                    "approval", "result", "before", "after", "expiresUnix", "revision", "policyRevision"})
        for key in ("approval", "result", "before", "after"):
            identifier(pending[key])
        require(pending["before"] != pending["after"])
        integer(pending["expiresUnix"], 1, 1 << 40)
        integer(pending["policyRevision"], integer(pending["revision"], 2), (1 << 53) - 1)
    if "dispatch" in record:
        from source_dispatch import validate
        validate(record, authority)
        adopted = record["dispatch"].get("adoption")
        if adopted:
            require(adopted["sequence"] < sequence or adopted["sequence"] == sequence
                    and adopted["generation"] == state["generation"])
    else:
        require(all("assignmentDigest" not in v for v in (current, desired) if v))
    return record["selected"]


class PassProgress:
    """One local child. Progress is advisory and never part of durable state."""

    def __init__(self, reconciling):
        self.lock = threading.Lock()
        self.start = time.monotonic()
        self.sample = {"phase": "VERIFYING" if reconciling else "STARTING"}

    def observe(self, sample):
        # The adapter validates and filters the CLI datagram. Reject stale
        # delivery within a pass, including backward jumps in one file.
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
                if ("currentFileBytes" in last and "currentFileBytes" in sample
                        and last["completedFiles"] == sample["completedFiles"]
                        and (last["currentFileSize"] != sample["currentFileSize"]
                             or last["currentFileBytes"] > sample["currentFileBytes"])):
                    return
            self.sample = sample.copy()

    def finish(self):
        with self.lock:
            self.sample = {"phase": "VERIFYING"}

    def view(self):
        with self.lock:
            return dict(self.sample, elapsedSeconds=max(0, int(time.monotonic() - self.start)))


def run_pass(agent, config, head, reconcile, pass_id, progress, deadline_unix=0):
    try:
        options = {} if reconcile else {"progress": progress.observe}
        if deadline_unix:
            options["deadline_unix"] = deadline_unix
        agent.schedule_pass(config, head, pass_id=pass_id, reconcile_only=reconcile, **options)
    except Exception:
        # A missing reply does not determine success. Read the durable head
        # and signed scheduler state before allowing any further operation.
        pass
    finally:
        progress.finish()


class ConsoleSchedule:
    def __init__(self, app):
        self.app = app
        self.dispatch = None
        if getattr(app, "schedule_authority", None):
            from source_dispatch import Dispatch
            self.dispatch = Dispatch(self)
        self.job = self.progress = None
        self.status = self.head = None
        self.check_at = 0.0
        self.error = ""

    @property
    def owned(self):
        return "schedulePlan" in self.app.state

    @property
    def delegated(self):
        return self.owned and "dispatch" in self.record

    @property
    def agent(self):
        return self.app.agents[self.app.state["selected"]]

    @property
    def record(self):
        return self.app.state["schedulePlan"]

    def _save(self, **changes):
        self.app.save(schedulePlan=dict(self.record, **changes))

    def _policy(self):
        control = self.app.control
        require(control is not None)
        return hashlib.sha256(control.pin).hexdigest()

    def _match(self):
        selected = owner(self.app.state, True, getattr(self.app, "schedule_authority", None))
        require(selected in self.app.agents and self.agent.schedule_owned)
        # A reviewed local hold can only stop the existing profile. It must
        # stay operable after a policy mismatch, including after a restart.
        stopping = self.delegated and self.record["dispatch"]["hold"]
        require(self.record["plan"] == self.app.plan and (stopping or self.record["policy"] == self._policy()))
        self.agent.validate()

    def _apply(self):
        """Recover the one approved config transition, never adopt another schedule."""
        self._match()
        current, desired = self.record["current"], self.record["desired"]
        actual = self.agent.schedule_status()
        installed = actual["config"] if actual is not None else None
        if desired is not None:
            if installed != desired:
                require(installed == current)
                if desired["enabled"]:
                    require(self.app.control.refresh())
                    # A lost configuration reply must not silently adopt work
                    # started outside the reviewed console transaction.
                    before = self.app.token()
                    self._observe(actual)
                    require(self.app.token() == before)
                actual = self.agent.set_schedule(desired)
            require(actual["config"] == desired)
            self._save(current=desired, desired=None)
        else:
            require(installed is not None and installed == current)
        self.status = actual
        return actual

    def _observe(self, status):
        """Only publish a new history row with both authenticated readbacks."""
        state = self.app.state
        seq, gen = state["sequence"], state["generation"]
        ticket = self.record["inFlight"]
        admitted = ticket is not None and status.get("passID") == ticket
        head = self.agent.schedule_head(seq, gen, allow_advance=admitted)
        saved = (status["lastSequence"], status.get("lastGeneration", ""))
        current = (head["sequence"], head["generation"])
        require(saved in ((seq, gen), current))
        if current != (seq, gen):
            require(admitted and head["phase"] == "COMPLETE"
                    and current[0] == seq + 1 and current[1] != gen)
            if saved != current:
                self.head = head
                return True
            stamp = integer(head["completedUnix"], 1, int(time.time()))
            row = dict(sequence=current[0], generation=identifier(current[1]),
                       when=datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat(timespec="seconds"))
            self.app.save(phase="COMPLETE", sequence=current[0], generation=current[1], message="",
                          history=state["history"][-99:] + [row], schedulePlan=dict(self.record, inFlight=None))
        elif head["operation"]:
            require(admitted)
            if status.get("operation"):
                require(head["operation"] == status["operation"])
        elif self.record["inFlight"]:
            self._save(inFlight=None)
        self.head = head
        return False

    def _create(self, minutes, delegated=False, *, attempt_seconds=600, allow_immediate=False):
        state = self.app.state
        require(not self.owned and state["phase"] in ("READY", "COMPLETE") and self.app.control is not None)
        agent = self.agent
        # Before claiming a schedule keep the manual adapter's absence check.
        agent.validate()
        require(self.app.control.refresh())
        config = self._config(1, False, minutes, attempt_seconds=attempt_seconds)
        agent.schedule_owned = True
        try:
            require(agent.schedule_status() is None)
            self.head = agent.schedule_head(state["sequence"], state["generation"])
            require((self.head["sequence"], self.head["generation"]) == (state["sequence"], state["generation"])
                    and self.head["phase"] == ("COMPLETE" if state["sequence"] else "IDLE"))
            record = dict(format=FORMAT, plan=self.app.plan, selected=state["selected"], policy=self._policy(),
                          current=None, desired=config, inFlight=None)
            if delegated:
                from source_dispatch import initial
                record["dispatch"] = initial(self.app.schedule_authority, minutes, allow_immediate=allow_immediate)
            if getattr(agent, "export_method", None) is not None:
                require(not delegated and agent.local_prepared_schedule is True)
                self.app.save(schedulePlan=record, message="")
            else:
                self.app.save(schedulePlan=record)
        finally:
            agent.schedule_owned = self.owned

    @staticmethod
    def _config(revision, enabled, minutes, *, start_now=False, attempt_seconds=600):
        seconds = integer(minutes, 15, 525600) * 60
        return validate_schedule_config(dict(format="outpost-source-schedule-1", revision=revision,
                                             enabled=enabled, intervalSeconds=seconds, retrySeconds=60,
                                             attemptSeconds=attempt_seconds,
                                             startUnix=int(time.time()) + (0 if start_now else seconds)))

    def act(self, fields, *, attempt_seconds=600):
        action = fields["action"]
        require(action in ACTIONS)
        if action == "schedule-adopt":
            require(self.dispatch is not None and not self.delegated)
            self.dispatch.adopt()
            self.check_at = 0.0
            return
        if action in ("schedule-hold", "schedule-release", "schedule-review-policy", "schedule-apply-policy"):
            require(self.delegated and self.dispatch is not None)
            self.check_at = 0.0
            if action == "schedule-hold":
                self.dispatch.hold()
            elif action == "schedule-review-policy":
                self.dispatch.preview_policy()
            elif action == "schedule-apply-policy":
                self.dispatch.apply_policy(fields["approval"])
            else:
                self.dispatch.release(allow_immediate=fields.get("allowImmediate") == "yes")
            self.error = ""
            return
        require(not self.delegated and (action != "schedule-delegate" or self.dispatch is not None))
        if action != "schedule-pause":
            require(re.fullmatch(r"[1-9][0-9]{0,5}", fields["intervalMinutes"]))
            minutes = integer(int(fields["intervalMinutes"]), 15, 525600)
        if action in ("schedule-create", "schedule-delegate"):
            self._create(minutes, delegated=action == "schedule-delegate", attempt_seconds=attempt_seconds,
                         allow_immediate=fields.get("allowImmediate") == "yes")
        else:
            require(self.owned and self.record["desired"] is None)
            status = self._apply()
            current = status["config"]
            enabled = action == "schedule-enable"
            require(current["enabled"] != enabled)
            if enabled:
                require(self.job is None and self.app.control.refresh())
                before = self.app.token()
                self._observe(status)
                # A review from before a newly observed head is stale.
                require(self.app.token() == before)
            else:
                minutes = current["intervalSeconds"] // 60
            start_now = fields.get("startNow") == "yes"
            if start_now:
                require(enabled and not self.record["inFlight"] and not self.head["operation"])
            config = self._config(current["revision"] + 1, enabled, minutes, start_now=start_now,
                                  attempt_seconds=current["attemptSeconds"])
            self._save(desired=config)
        self.check_at = 0.0
        self.status = None
        self._apply()
        self.error = ""

    def view(self):
        status = self.status or {}
        config = status.get("config", {})
        phase = status.get("phase", "BLOCKED" if self.owned else "ABSENT")
        if self.job is not None:
            phase = "RUNNING"
        elif self.error == "CHECK_SOURCE":
            phase = "BLOCKED"
        extra = {}
        if self.job is not None and self.progress is not None:
            extra["progress"] = self.progress.view()
        if self.dispatch:
            extra["authority"] = self.app.schedule_authority
            if self.delegated:
                extra.update(self.dispatch.view())
            elif self.dispatch.can_adopt():
                extra["adoptionAvailable"] = True
        return dict(phase=phase, enabled=config.get("enabled", False), revision=config.get("revision", 0),
                    intervalMinutes=config.get("intervalSeconds", 86400) // 60,
                    attemptMinutes=config.get("attemptSeconds", 600) // 60,
                    nextUnix=status.get("nextUnix", 0), retryUnix=status.get("retryUnix", 0),
                    lastCompletedUnix=status.get("lastCompletedUnix", 0), attempts=status.get("attempts", 0),
                    errorCode=self.error or status.get("errorCode", ""),
                    pending=bool(self.head and self.head["operation"]),
                    reconciling=bool(self.head and self.head["sequence"] > status.get("lastSequence", 0)), **extra)

    def tick(self):
        if not self.owned:
            return
        self._tick()
        if self.delegated:
            self.dispatch.observe()

    def _tick(self):
        finishing = self.job is not None
        if finishing:
            if self.job.is_alive():
                # Keep the short control path responsive to a signed pause.
                # Never read the source head while a child owns its lease.
                if self.delegated and time.monotonic() >= self.check_at:
                    self.check_at = time.monotonic() + 30
                    try:
                        self.dispatch.poll()
                        self.error = ""
                    except Exception:
                        self.error = "CHECK_SOURCE"
                return
            self.job.join()
            self.job = self.progress = None
        elif time.monotonic() < self.check_at:
            return
        self.check_at = time.monotonic() + 30
        try:
            prior = self.status
            status = self.dispatch.poll() if self.delegated else self._apply()
            config = status["config"]
            # Avoid exporting the same checkpoint every polling cycle. Read
            # it at startup, at admission, and after the child has exited.
            if (not finishing and self.head and not self.record["inFlight"] and prior == status
                    and not self.error and (not config["enabled"] or status["nextUnix"] > time.time())):
                if config["enabled"]:
                    self.check_at = time.monotonic() + min(30, max(0, status["nextUnix"] - time.time()))
                return
            reconcile = self._observe(status)
            self.error = ""
            local = (reconcile and not config["enabled"] and self.delegated and self.record["dispatch"]["hold"]
                     and "assignmentDigest" in config)
            if not config["enabled"] and not local:
                return
            if local:
                require(status["phase"] == "PAUSED" and status.get("operation")
                        and status.get("passID") == self.record["inFlight"] and self.record["inFlight"]
                        and self.head["phase"] == "COMPLETE" and not self.head["operation"])
            due = max(status.get("retryUnix", 0), 0 if self.head["operation"] else status["nextUnix"])
            delay = due - int(time.time())
            if delay > 0 and not reconcile:
                self.check_at = time.monotonic() + min(delay, 30)
                return
            if finishing and prior == status:
                # A child which never reached the durable scheduler cannot
                # write its own backoff. Do not retry at the server poll rate.
                self.error = "IO_UNAVAILABLE"
                self.check_at = time.monotonic() + config["retrySeconds"]
                return
            deadline = 0
            if not local:
                if not self.app.control.refresh():
                    self.error = "AUTHORITY_UNAVAILABLE"
                    return
                if self.delegated:
                    self.dispatch.admit()
                if config["enabled"]:
                    deadline = integer(self.app.control.end, int(time.time()) + 1, 1 << 40)
                if not self.record["inFlight"]:
                    self._save(inFlight=secrets.token_hex(32))
            progress = PassProgress(reconcile)
            task = threading.Thread(target=run_pass,
                                    args=(self.agent, config, self.head, reconcile, self.record["inFlight"], progress, deadline),
                                    name="outpost-source-pass")
            task.start()
            self.job, self.progress = task, progress
        except Exception:
            self.error = "CHECK_SOURCE"
