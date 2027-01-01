"""Owner-approved pull of a single source assignment.

This module never signs an order or writes the source scheduler. The Go control
lock authenticates the assignment and commits it with the local schedule.
"""
import copy
import threading
import time

from source_console_agent import (assignment_metadata, check_assignment, check_installation,
                                  identifier, integer, require)
from source_control import ObservationUnsupported


def initial(service, minimum):
    return dict(service=identifier(service), minimumMinutes=integer(minimum, 15, 525600),
                hold=False, blocked=False, floor=0, transaction=None, receipt=None, acknowledged=False)


def validate(record, authority):
    state = record["dispatch"]
    require(type(state) is dict and set(state) == set(initial(authority, state["minimumMinutes"]))
            and state["service"] == authority)
    for name in ("hold", "blocked", "acknowledged"):
        require(type(state[name]) is bool)
    integer(state["floor"], 0, (1 << 53) - 1)
    current, desired = record["current"], record["desired"]
    if desired is not None:
        require(not desired["enabled"] and (current is None and "assignmentDigest" not in desired
                or state["hold"] and desired == dict(current, revision=current["revision"] + 1, enabled=False)))
    if current and "assignmentDigest" in current:
        require(current["assignmentService"] == authority and current["assignmentPolicy"] == record["policy"]
                and current["intervalSeconds"] >= state["minimumMinutes"] * 60)
        require(current["assignmentRevision"] > state["floor"] or not current["enabled"] or state["hold"])
    elif current:
        require(not current["enabled"] and current["revision"] == 1)
    if state["transaction"] is not None:
        require(desired is None and current is not None and not state["acknowledged"] and not state["receipt"])
        value, _ = assignment_metadata(state["transaction"], authority, record["policy"])
        require(value["revision"] > max(state["floor"], current.get("assignmentRevision", 0)))
    if state["receipt"] is not None:
        require(not state["acknowledged"] and not state["hold"])
        check_installation(state["receipt"], current)
    if state["acknowledged"]:
        require(not state["hold"] and "assignmentDigest" in current
                and current["assignmentRevision"] > state["floor"])


class _Observation(threading.Thread):
    """Keep signing and mTLS off the console thread. Only that thread consumes result."""

    def __init__(self, clock):
        super().__init__(name="outpost-source-observation", daemon=False)
        self.app, self.record, self.control = clock.app, clock.record, clock.app.control
        self.policy = self.control.pin
        self.agent = clock.agent
        # Scope validation updates the adapter's cached binding and runtime.
        self.signer = copy.copy(self.agent)
        self.result = ("FAILED", 0)
        self.sent_at = 0.0

    def matches(self):
        # The console replaces, never edits, the schedule plan on transitions.
        state = self.app.state
        config = self.record["current"]
        return (threading.main_thread().is_alive() and not self.app.lock.closed
                and state.get("schedulePlan") is self.record and self.app.control is self.control
                and self.control.pin == self.policy and not getattr(self.control, "blocked", False)
                and self.app.agents.get(state["selected"]) is self.agent and self.agent.schedule_owned
                and state["selected"] == self.record["selected"] and self.app.plan == self.record["plan"]
                and self.app.schedule_authority == self.record["dispatch"]["service"]
                and config["assignmentAppliedUnix"] <= time.time() < config["assignmentUntilUnix"])

    def run(self):
        try:
            config, state = self.record["current"], self.record["dispatch"]
            if not self.matches():
                return
            document = self.signer.observe_assignment(config.copy(), state["service"], state["minimumMinutes"],
                                                       state["hold"], state["blocked"])
            if not self.matches():
                return
            self.sent_at = time.monotonic()
            reply = self.control.observe_assignment(document)
            if reply is None:
                self.result = ("OFFLINE", 0)
            else:
                require(type(reply) is tuple and len(reply) == 2 and reply[0] in ("CURRENT", "STALE"))
                integer(reply[1], config["assignmentAppliedUnix"], int(time.time()))
                self.result = reply
        except ObservationUnsupported:
            self.result = ("UNSUPPORTED", 0)
        except Exception:
            # Never log signed documents, persist failures or change admission.
            self.result = ("FAILED", 0)


class Dispatch:
    """Only invoked by the console event loop, including while a pass is running."""

    def __init__(self, clock):
        self.clock = clock
        self.offline = False
        self.observation = None
        self.observation_at = self.observation_after = 0.0
        self.observation_unix = 0
        self.observation_state = "NONE"

    @property
    def state(self):
        return self.clock.record["dispatch"]

    @property
    def current(self):
        return self.clock.record["current"]

    @property
    def control(self):
        return self.clock.app.control

    def _save(self, *, schedule=None, **changes):
        updated = dict(self.state, **changes)
        if schedule or updated != self.state:
            self.clock._save(dispatch=updated, **(schedule or {}))

    def _read(self):
        require(self.control.refresh())
        if self.control.status == "offline":
            return None
        require(self.control.status == "match")
        return self.control.assignment()

    def _metadata(self, document):
        return assignment_metadata(document, self.state["service"], self.clock.record["policy"])

    def _recover(self):
        """Recover exactly the persisted transition before comparing the next order."""
        pending = self.state["transaction"]
        if not pending:
            return
        order, digest = self._metadata(pending)
        config = self.clock.agent.schedule_status()["config"]
        if config == self.current:
            # The process stopped before a durable install. Fetch the current
            # document again. No cached work can start during the uncertainty.
            self._save(transaction=None, blocked=True)
            return
        require(config["revision"] == self.current["revision"] + 1)
        check_assignment(config, order, digest)
        if self.state["hold"] or time.time() >= order["expiresUnix"]:
            # An emergency stop never needs a remote round trip or a new
            # receipt. This exact installation is already signed on disk.
            self._save(schedule=dict(current=config), transaction=None, blocked=True)
            return
        self._install(pending)

    def _install(self, document):
        state = self.state
        # The prior config and document survive a process exit on either side
        # of the CLI call. No unverified data is copied into current.
        self._save(transaction=document, receipt=None, acknowledged=False, blocked=True)
        status, receipt = self.clock.agent.apply_assignment(
            document, self.current, state["service"], state["minimumMinutes"])
        config = status["config"]
        order, digest = self._metadata(document)
        require(config["revision"] == self.current["revision"] + 1)
        check_assignment(config, order, digest)
        check_installation(receipt, config, order)
        self._save(schedule=dict(current=config), transaction=None, receipt=receipt, blocked=False)
        self.clock.status = status

    def _acknowledge(self):
        receipt = self.state["receipt"]
        if not receipt:
            return
        accepted = self.control.acknowledge(receipt)
        if accepted is None:
            self.offline = True
            return
        config = self.current
        require(accepted["orderDigest"] == config["assignmentDigest"]
                and accepted["revision"] == config["assignmentRevision"]
                and accepted["localRevision"] == config["revision"])
        self._save(receipt=None, acknowledged=True)

    def _pause(self):
        status = self.clock._apply()
        current = status["config"]
        if current["enabled"]:
            desired = dict(current, revision=current["revision"] + 1, enabled=False)
            self.clock._save(desired=desired)
            status = self.clock._apply()
        return status

    def hold(self):
        require(not self.state["hold"])
        # Persist the interlock before attempting any other I/O. A failed
        # status read must not let a later poll accept remote work.
        self._save(hold=True, receipt=None, acknowledged=False)
        self.clock._match()
        self._recover()
        self._pause()

    def release(self):
        require(self.state["hold"])
        self.clock._match()
        self._recover()
        self._pause()
        require(self.clock.record["policy"] == self.clock._policy())
        document = self._read()
        require(document is not None)
        current = self.current.get("assignmentRevision", 0)
        floor = max(self.state["floor"], current)
        if document:
            order, digest = self._metadata(document)
            require(order["revision"] >= floor)
            if order["revision"] == current:
                require(digest == self.current["assignmentDigest"])
            verified = self.clock.agent.review_assignment(
                document, self.current, self.state["service"], self.state["minimumMinutes"])
            require(integer(verified) == order["revision"])
            floor = verified
        # An order issued during a hold must never be treated as consent to
        # restart. Only a higher, newly verified revision may enable capture.
        self._save(hold=False, floor=floor, blocked=False)
        self.offline = False

    def poll(self):
        self.clock._match()
        self._recover()
        if self.state["hold"]:
            return self._pause()
        status = self.clock._apply()
        try:
            document = self._read()
            self.offline = document is None
            if self.offline:
                require(not self.state["blocked"])
            elif not document:
                # A revocation or re-enrollment cannot erase a local fence.
                require(not self.current.get("assignmentRevision") or not self.current["enabled"]
                        and self.state["floor"] >= self.current["assignmentRevision"])
                self._save(blocked=False)
            else:
                order, digest = self._metadata(document)
                previous = self.current.get("assignmentRevision", 0)
                require(order["revision"] >= previous)
                if order["revision"] <= self.state["floor"]:
                    require(not self.current["enabled"])
                    return status
                require(order["issuedUnix"] <= time.time() < order["expiresUnix"]
                        and order["intervalMinutes"] >= self.state["minimumMinutes"])
                if order["revision"] == previous:
                    check_assignment(self.current, order, digest)
                    require(self.state["acknowledged"] or self.state["receipt"])
                else:
                    self._install(document)
                    status = self.clock.status
                self._acknowledge()
                # A known conflict cannot be cleared by a timeout when
                # resending the same receipt. A confirmed reply is needed.
                if not self.offline:
                    self._save(blocked=False)
                require(not self.state["blocked"])
            if self.current["enabled"]:
                self.admit()
        except Exception:
            self._save(blocked=True)
            raise
        return status

    def admit(self):
        require(not self.state["hold"] and not self.state["blocked"] and not self.state["transaction"]
                and self.current["assignmentRevision"] > self.state["floor"]
                and self.current["assignmentAppliedUnix"] <= time.time() < self.current["assignmentUntilUnix"])

    def observe(self):
        """One short attempt per interval, never retry stored telemetry."""
        try:
            task = self.observation
            if task is not None:
                if task.is_alive():
                    return
                # Signing may have waited for a local lock. Bound the next
                # send from the actual PUT even if its response was lost.
                self.observation_after = max(self.observation_after, task.sent_at + 1)
                if not task.matches():
                    self.observation = None
                    self.observation_unix = self.observation_at = 0
                    self.observation_state = "NONE"
                elif self.observation_state == "SENDING":
                    task.join()
                    self.observation_state, stamp = task.result
                    self.observation_unix = stamp or self.observation_unix
            now = time.monotonic()
            if now < max(self.observation_at, self.observation_after):
                return
            state, config = self.state, self.current
            if (not config or not config.get("assignmentRevision") or self.clock.record["desired"]
                    or not config["assignmentAppliedUnix"] <= time.time() < config["assignmentUntilUnix"]
                    or state["transaction"] or state["receipt"] or not self.clock.status
                    or self.clock.status["config"] != config or state["floor"] > config["assignmentRevision"]
                    or not (state["acknowledged"] or not config["enabled"]
                            and (state["hold"] or state["floor"] == config["assignmentRevision"]))
                    or self.clock.record["policy"] != self.clock._policy()
                    or not callable(getattr(self.clock.agent, "observe_assignment", None))
                    or not callable(getattr(self.control, "observe_assignment", None))):
                return
            task = _Observation(self.clock)
            if not task.matches():
                return
            self.observation_at = now + 30
            self.observation_after = now + 1
            self.observation = task
            task.start()
            self.observation_state = "SENDING"
        except Exception:
            self.observation_state = "FAILED"
            self.observation_at = time.monotonic() + 30

    def _delivery(self):
        task = self.observation
        if task is None or not task.matches():
            return "NONE", 0
        state, stamp = self.observation_state, self.observation_unix
        if state == "CURRENT" and not 0 <= int(time.time()) - stamp <= 120:
            state = "STALE"
        return state, stamp

    def view(self):
        current = self.current or {}
        state = self.state
        delivery, stamp = self._delivery()
        return dict(delegated=True, minimumMinutes=state["minimumMinutes"], hold=state["hold"],
                    observationState=delivery, observationUnix=stamp,
                    assignmentRevision=current.get("assignmentRevision", 0),
                    assignmentUntilUnix=current.get("assignmentUntilUnix", 0),
                    acknowledged=state["acknowledged"], blocked=state["blocked"], offline=self.offline)
