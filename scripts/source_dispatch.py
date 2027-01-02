"""Owner-approved pull of a single source assignment.

This module never signs an order or writes the source scheduler. The Go control
lock authenticates the assignment and commits it with the local schedule.
"""
import copy
import hashlib
import hmac
import os
from pathlib import Path
import tempfile
import threading
import time

from source_console_agent import (assignment_metadata, check_assignment, check_installation,
                                  absolute, identifier, install_private, integer, read, require,
                                  validate_schedule_config)
from source_control import LIMIT, ObservationUnsupported


def initial(service, minimum, *, allow_immediate=False):
    require(type(allow_immediate) is bool)
    state = dict(service=identifier(service), minimumMinutes=integer(minimum, 15, 525600),
                 hold=False, blocked=False, floor=0, transaction=None, receipt=None, acknowledged=False)
    if allow_immediate:
        state["allowImmediate"] = True
    return state


def _refused_revision(state):
    return state.get("refused", {}).get("revision", 0)


def _change(record, state, current):
    if "policyChange" not in record:
        return False
    change = record["policyChange"]
    require(type(change) is dict and set(change) == {"active", "installed", "spare", "pending"}
            and current and "assignmentDigest" in current)
    active, pending = change["active"], change["pending"]
    if active is not None:
        integer(active, 0, 1)
        identifier(change["installed"])
    else:
        require(change["installed"] is None)
    if change["spare"] is not None:
        require(identifier(change["spare"]) != record["policy"])
    if pending is not None:
        require(type(pending) is dict and set(pending) == {"document", "digest", "approval"}
                and state["hold"] and state["blocked"]
                and not current["enabled"] and record["inFlight"] is None
                and record["desired"] is None and state["transaction"] is None)
        identifier(pending["approval"])
        digest = identifier(pending["digest"])
        require(digest != record["policy"])
        order, _ = assignment_metadata(pending["document"], state["service"], digest)
        require(not order["enabled"] and order["intervalMinutes"] >= state["minimumMinutes"]
                and order["revision"] > max(current["assignmentRevision"], state["floor"], _refused_revision(state)))
    return (active is not None and not current["enabled"] and record["desired"] is None
            and state["transaction"] is None
            and change["installed"] == current["assignmentDigest"]
            and current["assignmentRevision"] > state["floor"])


def _file_digest(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    return hashlib.sha256(read(absolute(path), LIMIT)).hexdigest()


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _place(path, raw, expected, digest):
    """Place exact signed bytes. Never adopt an unowned file at the spare slot."""
    require(_file_digest(path) == expected)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        staged = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            require(_file_digest(staged) == digest and _file_digest(path) == expected)
            if expected is None:
                # The destination must still be absent at publication.
                install_private(path.parent, staged, path)
            else:
                os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)
    _sync(path.parent)
    require(_file_digest(path) == digest)


def validate(record, authority):
    state = record["dispatch"]
    require(type(state) is dict
            and set(state) - {"refused", "adoption", "allowImmediate", "heldRevision"} == set(initial(authority, state["minimumMinutes"]))
            and state["service"] == authority)
    if "allowImmediate" in state:
        require(state["allowImmediate"] is True)
    for name in ("hold", "blocked", "acknowledged"):
        require(type(state[name]) is bool)
    integer(state["floor"], 0, (1 << 53) - 1)
    current, desired = record["current"], record["desired"]
    if "adoption" in state:
        adopted = state["adoption"]
        require(type(adopted) is dict and set(adopted) == {
            "local", "floor", "orderDigest", "sequence", "generation"})
        original = validate_schedule_config(adopted["local"])
        require(current is not None and not original["enabled"] and "assignmentDigest" not in original
                and original["intervalSeconds"] == state["minimumMinutes"] * 60
                and original["attemptSeconds"] == current["attemptSeconds"])
        if integer(adopted["floor"], 0, state["floor"]):
            identifier(adopted["orderDigest"])
        else:
            require(adopted["orderDigest"] == "")
        if integer(adopted["sequence"], 0, (1 << 53) - 1):
            identifier(adopted["generation"])
        else:
            require(adopted["generation"] == "")
        if "assignmentDigest" in current:
            require(current["revision"] > original["revision"]
                    and current["assignmentRevision"] > adopted["floor"])
        else:
            require(current == original and desired is None)
    if "refused" in state:
        fence = state["refused"]
        require(type(fence) is dict and set(fence) == {"revision", "orderDigest"} and current
                and state["blocked"] and not state["acknowledged"] and state["receipt"] is None)
        identifier(fence["orderDigest"])
        require(integer(fence["revision"], 1, (1 << 53) - 1)
                > max(state["floor"], current.get("assignmentRevision", 0)))
    if desired is not None:
        require(not desired["enabled"] and (current is None and "assignmentDigest" not in desired
                or state["hold"] and desired == dict(current, revision=current["revision"] + 1, enabled=False)))
    if current and "assignmentDigest" in current:
        require(current["assignmentService"] == authority and current["assignmentPolicy"] == record["policy"]
                and current["intervalSeconds"] >= state["minimumMinutes"] * 60)
        require(current["assignmentRevision"] > state["floor"] or not current["enabled"] or state["hold"])
    elif current:
        require(not current["enabled"] and (current["revision"] == 1 or "adoption" in state))
    if state["transaction"] is not None:
        require(desired is None and current is not None and not state["acknowledged"] and not state["receipt"])
        value, _ = assignment_metadata(state["transaction"], authority, record["policy"])
        require(value["revision"] > max(state["floor"], current.get("assignmentRevision", 0), _refused_revision(state)))
    held_pause = _change(record, state, current)
    installation = current
    if "heldRevision" in state:
        # Only the local stop may follow this exact installation. The
        # receipt signs the installed revision, not the later local pause.
        require(state["hold"] and not held_pause and current and "assignmentDigest" in current
                and current["assignmentRevision"] > state["floor"] and state["transaction"] is None
                and (state["receipt"] is not None or state["acknowledged"]))
        installed = integer(state["heldRevision"], 1, current["revision"])
        require(installed == current["revision"] or installed + 1 == current["revision"]
                and not current["enabled"] and desired is None)
        installation = dict(current, revision=installed)
        held_pause = True
    if state["receipt"] is not None:
        require(not state["acknowledged"] and (not state["hold"] or held_pause))
        check_installation(state["receipt"], installation)
    if state["acknowledged"]:
        require((not state["hold"] or held_pause) and "assignmentDigest" in current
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
        self.proposal = None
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
        for optional in ("refused", "allowImmediate", "heldRevision"):
            if optional in changes and changes[optional] is None:
                updated.pop(optional)
        if schedule or updated != self.state:
            self.clock._save(dispatch=updated, **(schedule or {}))

    @property
    def _change(self):
        return self.clock.record.get("policyChange", dict(active=None, installed=None, spare=None, pending=None))

    def _successor(self, config):
        require(config["revision"] == self.current["revision"] + 1
                and config["attemptSeconds"] == self.current["attemptSeconds"])

    def _slot(self, active):
        return self.clock.app.dir / ("policy-%d.json" % integer(active, 0, 1))

    def restore_policy(self):
        """Restore only the slot referenced by the durable console plan."""
        active = self._change["active"]
        if active is not None:
            path, digest = self._slot(active), self.clock.record["policy"]
            if self.control.policy_path != path:
                self.control.select_reviewed(path, digest, restore=True)
            require(self.clock._policy() == digest == _file_digest(path))
            self.clock.agent.policy_file = path

    def _available(self):
        clock, config, state = self.clock, self.current, self.state
        return bool(state["hold"] and not state["transaction"] and config and not config["enabled"]
                    and config.get("assignmentDigest") and not clock.record["desired"]
                    and not clock.record["inFlight"] and clock.job is None and not self._change["pending"]
                    and not (clock.head and clock.head["operation"])
                    and not (clock.head and clock.head["sequence"] != clock.app.state["sequence"]))

    def _checkpoint(self, status):
        require(status["phase"] == "PAUSED" and not status.get("operation")
                and not self.clock._observe(status) and not self.clock.head["operation"]
                and self.clock.head["phase"] in ("IDLE", "COMPLETE"))

    def _candidate(self):
        require(self._available())
        self.restore_policy()
        self._checkpoint(self.clock._apply())
        require(self.clock._policy() == self.clock.record["policy"] and self._available())
        state, old = self.state, self.current
        raw, document = self.control.candidate()
        digest = hashlib.sha256(raw).hexdigest()
        order, order_digest = assignment_metadata(document, state["service"], digest)
        require(not order["enabled"] and order["revision"] > max(state["floor"], old["assignmentRevision"], _refused_revision(state))
                and digest != self.clock.record["policy"] and 0 < len(raw) <= LIMIT)
        # Preview is volatile. No pin, assignment or approval survives it.
        with tempfile.NamedTemporaryFile(dir=self.clock.app.dir) as f:
            f.write(raw)
            f.flush()
            review = self.clock.agent.review_policy(Path(f.name), document, old, state["service"],
                                                    state["minimumMinutes"])
        require(review["previousDigest"] == self.clock.record["policy"] and review["configurationDigest"] == digest
                and review["orderDigest"] == order_digest and review["revision"] == order["revision"]
                and review["expiresUnix"] == order["expiresUnix"] and time.time() < review["expiresUnix"])
        identifier(review["approval"])
        return review, raw, document

    def preview_policy(self):
        self.proposal = None
        review, _, _ = self._candidate()
        self.proposal = (self.clock.app.token(), review)

    def apply_policy(self, approval):
        proposal, self.proposal = self.proposal, None
        require(proposal is not None and proposal[0] == self.clock.app.token()
                and hmac.compare_digest(identifier(approval), proposal[1]["approval"]))
        review, raw, document = self._candidate()
        require(review == proposal[1] and proposal[0] == self.clock.app.token())
        change = self._change
        path = self._slot(int(change["active"] == 0))
        digest = review["configurationDigest"]
        require(_file_digest(path) == change["spare"])
        pending = dict(digest=digest, document=document, approval=approval)
        # An interrupted attempt must not lose the prior installation receipt.
        self._save(schedule=dict(policyChange=dict(change, pending=pending)), blocked=True)
        if change["spare"] != digest:
            _place(path, raw, change["spare"], digest)
        self._commit_policy()

    def _commit_policy(self, *, status=None):
        """Only a live approval may initiate a change. Recovery needs an exact installed successor."""
        state, change = self.state, self._change
        pending = change["pending"]
        slot = int(change["active"] == 0)
        path, digest = self._slot(slot), pending["digest"]
        require(state["hold"] and state["blocked"] and self.clock._policy() == self.clock.record["policy"]
                and _file_digest(path) == digest)
        order, order_digest = assignment_metadata(pending["document"], state["service"], digest)
        receipt = None
        if status is None or time.time() < order["expiresUnix"]:
            status, receipt = self.clock.agent.apply_policy(path, pending["document"], self.current,
                state["service"], state["minimumMinutes"], pending["approval"])
        config = status["config"]
        require(not config["enabled"])
        self._successor(config)
        check_assignment(config, order, order_digest)
        self._checkpoint(status)
        if receipt is not None:
            check_installation(receipt, config, order)
        # If interrupted, the signed scheduler record is the deciding fact.
        # Seal offline admission before swapping the console's durable pointer.
        self.control.interlock()
        spare = self.clock.record["policy"] if change["active"] is not None else None
        updated = dict(active=slot, installed=order_digest, spare=spare, pending=None)
        self._save(schedule=dict(policyChange=updated, policy=digest, current=config), receipt=receipt,
                   acknowledged=False, blocked=False, refused=None, heldRevision=None)
        self.clock.status = status
        self.restore_policy()

    def _recover_policy(self):
        self.restore_policy()
        change = self._change
        pending = change["pending"]
        if pending is None:
            return
        require(self.state["hold"] and self.clock.job is None)
        status = self.clock.agent.schedule_status()
        config = status["config"]
        self._checkpoint(status)
        if config == self.current:
            # The signed schedule never advanced. Discard local consent and
            # require a fresh preview even if the spare file was written.
            actual = _file_digest(self._slot(int(change["active"] == 0)))
            require(actual in (change["spare"], pending["digest"]))
            self._save(schedule=dict(policyChange=dict(change, spare=actual, pending=None)), blocked=True)
            return
        self._successor(config)
        check_assignment(config, *assignment_metadata(pending["document"], self.state["service"], pending["digest"]))
        self._commit_policy(status=status)

    def _held_receipt(self):
        # Replay an existing receipt only. Never fetch, install or enable
        # another order inside a local hold.
        if self.state["receipt"]:
            if time.time() >= self.current["assignmentUntilUnix"]:
                self._save(receipt=None, heldRevision=None, blocked=True)
                return
            try:
                require(self.control.refresh())
                self.offline = self.control.status == "offline"
                if not self.offline:
                    require(self.control.status == "match" and self.clock.record["policy"] == self.clock._policy())
                    self._acknowledge()
                    if self.state["acknowledged"]:
                        self._save(blocked=False)
            except Exception:
                self._save(blocked=True)
                raise

    def _read(self):
        require(self.control.refresh())
        if self.control.status == "offline":
            return None
        require(self.control.status == "match")
        return self.control.assignment()

    def can_adopt(self):
        clock = self.clock
        if (not clock.owned or clock.delegated or clock.job is not None or clock.error
                or not clock.status or not clock.head or not self.control):
            return False
        state, record, status, head = clock.app.state, clock.record, clock.status, clock.head
        current = record["current"]
        return bool(current and not current["enabled"] and "assignmentDigest" not in current
                    and not {"renewal", "renewalPending", "policyChange"} & set(record)
                    and not record["desired"] and not record["inFlight"]
                    and record["policy"] == clock._policy() and clock.agent.schedule_owned
                    and status["config"] == current and status["phase"] == "PAUSED"
                    and not status.get("operation") and not status.get("errorCode")
                    and not head["operation"] and head["phase"] == ("COMPLETE" if state["sequence"] else "IDLE")
                    and state["sequence"] == status["lastSequence"] == head["sequence"]
                    and state["generation"] == status.get("lastGeneration", "") == head["generation"])

    def adopt(self):
        """Transfer this console's paused plan without writing to the agent."""
        clock = self.clock
        require(self.can_adopt())
        token = clock.app.token()
        snapshot = copy.deepcopy(clock.status)
        require(clock._apply() == snapshot and not clock._observe(snapshot) and self.can_adopt())
        current = snapshot["config"]
        service = clock.app.schedule_authority
        minimum = current["intervalSeconds"] // 60
        dispatch = initial(service, minimum)
        document = self._read()
        require(type(document) is str)
        floor, digest = 0, ""
        if document:
            order, digest = assignment_metadata(document, service, clock.record["policy"])
            require(order["intervalMinutes"] >= minimum and order["issuedUnix"] <= time.time() < order["expiresUnix"])
            floor = integer(clock.agent.review_assignment(document, current, service, minimum), 1, (1 << 53) - 1)
            require(floor == order["revision"])
        # Review can wait on remote I/O. Detect a changed scheduler, head,
        # policy, or console transaction again before the only durable write.
        require(clock._apply() == snapshot and not clock._observe(snapshot) and self.can_adopt()
                and clock.app.token() == token)
        adopted = dict(local=current, floor=floor, orderDigest=digest, sequence=clock.head["sequence"],
                       generation=clock.head["generation"])
        dispatch.update(hold=True, floor=floor, adoption=adopted)
        validate(dict(clock.record, dispatch=dispatch), service)
        clock._save(dispatch=dispatch)

    def _metadata(self, document):
        return assignment_metadata(document, self.state["service"], self.clock.record["policy"])

    def _recover(self):
        """Recover exactly the persisted transition before comparing the next order."""
        pending = self.state["transaction"]
        if not pending:
            return
        order, digest = self._metadata(pending)
        if order.get("startNow") and not self.state.get("allowImmediate"):
            self._save(blocked=True)
            raise ValueError("immediate source start requires local consent")
        config = self.clock.agent.schedule_status()["config"]
        if config == self.current:
            # The process stopped before a durable install. Fetch the current
            # document again. No cached work can start during the uncertainty.
            self._save(transaction=None, blocked=True)
            return
        self._successor(config)
        check_assignment(config, order, digest)
        if self.state["hold"] or time.time() >= order["expiresUnix"]:
            # An emergency stop never needs a remote round trip or a new
            # receipt. This exact installation is already signed on disk.
            self._save(schedule=dict(current=config), transaction=None, blocked=True, refused=None)
            return
        self._install(pending)

    def _install(self, document):
        state = self.state
        order, digest = self._metadata(document)
        options = {}
        if order.get("startNow"):
            require(state.get("allowImmediate") is True)
            options["allow_immediate"] = True
        # The prior config and document survive a process exit on either side
        # of the CLI call. No unverified data is copied into current.
        self._save(transaction=document, receipt=None, acknowledged=False, blocked=True)
        status, receipt = self.clock.agent.apply_assignment(
            document, self.current, state["service"], state["minimumMinutes"], **options)
        config = status["config"]
        self._successor(config)
        check_assignment(config, order, digest)
        check_installation(receipt, config, order)
        self._save(schedule=dict(current=config), transaction=None, receipt=receipt, blocked=False, refused=None)
        self.clock.status = status

    def _acknowledge(self):
        receipt = self.state["receipt"]
        if not receipt:
            return
        config = self.current
        installed = self.state.get("heldRevision", config["revision"])
        require(config["assignmentAppliedUnix"] <= time.time() < config["assignmentUntilUnix"])
        check_installation(receipt, dict(config, revision=installed))
        accepted = self.control.acknowledge(receipt)
        if accepted is None:
            self.offline = True
            return
        require(accepted["orderDigest"] == config["assignmentDigest"]
                and accepted["revision"] == config["assignmentRevision"]
                and accepted["localRevision"] == installed)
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
        self._save(hold=True, acknowledged=False,
                   heldRevision=self.current["revision"] if self.state["receipt"] else None)
        self.clock._match()
        self._recover()
        self._pause()

    def release(self, *, allow_immediate=False):
        require(type(allow_immediate) is bool)
        self.proposal = None
        require(self.state["hold"] and self._change["pending"] is None)
        self.restore_policy()
        self.clock._match()
        self._recover()
        self._pause()
        require(self.clock.record["policy"] == self.clock._policy())
        document = self._read()
        require(document is not None)
        current = self.current.get("assignmentRevision", 0)
        floor = max(self.state["floor"], current)
        if "refused" in self.state:
            require(document and self._metadata(document)[0]["revision"] > _refused_revision(self.state))
        if document:
            order, digest = self._metadata(document)
            require(order["revision"] >= floor)
            adopted = self.state.get("adoption")
            if adopted and order["revision"] == adopted["floor"]:
                require(digest == adopted["orderDigest"])
            if order["revision"] == current:
                require(digest == self.current["assignmentDigest"])
            verified = self.clock.agent.review_assignment(
                document, self.current, self.state["service"], self.state["minimumMinutes"])
            require(integer(verified) == order["revision"])
            floor = verified
        # An order issued during a hold must never be treated as consent to
        # restart. Only a higher, newly verified revision may enable capture.
        if self.state["receipt"] and floor == current:
            self._held_receipt()
            require(not self.state["receipt"])
        self._save(hold=False, floor=floor, blocked=False, receipt=None, acknowledged=False, refused=None,
                   heldRevision=None,
                   allowImmediate=True if allow_immediate else None)
        self.offline = False

    def poll(self):
        self.clock._match()
        self._recover_policy()
        self._recover()
        if self.state["hold"]:
            status = self._pause()
            self._held_receipt()
            return status
        status = self.clock._apply()
        try:
            document = self._read()
            self.offline = document is None
            if self.offline:
                require(not self.state["blocked"])
            elif not document:
                # A revocation or re-enrollment cannot erase a local fence.
                require("refused" not in self.state)
                require(not self.current.get("assignmentRevision") or not self.current["enabled"]
                        and self.state["floor"] >= self.current["assignmentRevision"])
                self._save(blocked=False)
            else:
                order, digest = self._metadata(document)
                previous = self.current.get("assignmentRevision", 0)
                require(order["revision"] >= previous)
                fence = self.state.get("refused")
                if fence:
                    # Only the identical refused order can be reported again.
                    # Neither a registry rollback nor a fork clears the block.
                    require(order["revision"] > fence["revision"]
                            or order["revision"] == fence["revision"] and digest == fence["orderDigest"]
                            and order["intervalMinutes"] < self.state["minimumMinutes"])
                if order["revision"] <= self.state["floor"]:
                    require(not self.current["enabled"])
                    return status
                require(order["issuedUnix"] <= time.time() < order["expiresUnix"])
                if order["intervalMinutes"] < self.state["minimumMinutes"]:
                    # Fence earlier work before signing or sending. A lost
                    # reply must never re-enable the last cached assignment.
                    self._save(blocked=True)
                    require(order["revision"] > previous)
                    refusal = self.clock.agent.refuse_assignment(
                        document, self.current, self.state["service"], self.state["minimumMinutes"])
                    # The signer verified the order. Persist its identity before
                    # sending, even if the HTTP response never reaches us.
                    self._save(refused=dict(revision=order["revision"], orderDigest=digest),
                               receipt=None, acknowledged=False, blocked=True)
                    self.control.refuse(refusal)
                    raise ValueError("source interval below local minimum")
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
        require(not self.state["hold"] and not self.state["blocked"] and "refused" not in self.state
                and not self.state["transaction"]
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
                    or state["transaction"] or state["receipt"] or self._change["pending"] or not self.clock.status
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
        available = self._available()
        extra = {}
        if "adoption" in state:
            extra.update(adoptedRevision=state["adoption"]["local"]["revision"],
                         adoptedFloor=state["adoption"]["floor"])
        if available and self.proposal and self.proposal[0] == self.clock.app.token():
            if time.time() < self.proposal[1]["expiresUnix"]:
                extra["policyReview"] = self.proposal[1].copy()
        return dict(delegated=True, minimumMinutes=state["minimumMinutes"], hold=state["hold"],
                    allowImmediate=state.get("allowImmediate", False), policyReviewAvailable=available, policyPending=self._change["pending"] is not None, **extra,
                    observationState=delivery, observationUnix=stamp,
                    assignmentRevision=current.get("assignmentRevision", 0),
                    assignmentUntilUnix=current.get("assignmentUntilUnix", 0),
                    acknowledged=state["acknowledged"], blocked=state["blocked"], offline=self.offline)
