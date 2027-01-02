"""Exercise owner start-on-admission using the private source console and its real CLI."""

import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_dispatch_flow import open_fixture
from source_schedule_flow import check, request, submit


def paused_state(app, clock, held):
    state = clock.view()
    generation = app.state["generation"]
    check(state["delegated"] and state["hold"] is held and not state["enabled"]
          and state["phase"] == "PAUSED" and state["revision"] == 3 and state["assignmentRevision"] == 1
          and state["attempts"] == 1 and not clock.record["inFlight"] and clock.job is None
          and app.state["sequence"] == len(app.state["history"]) == 1
          and app.state["history"][0]["generation"] == generation
          and clock.record["current"]["assignmentStartNow"] is True, "paused source changed the accepted copy")
    return generation


def paused_step(server, step):
    app, clock = server.app, server.app.scheduler
    if step == "hold-offline":
        check(app.control.refresh() and app.control.status == "offline", "control was still reachable")
        submit(server, "schedule-hold")
        return {"generation": paused_state(app, clock, True)}
    if step == "release":
        submit(server, "schedule-release")
        check(clock.record["dispatch"]["floor"] == 1, "release did not fence the reviewed revision")
        return {"generation": paused_state(app, clock, False)}
    if step == "restart-released":
        console.Server.service_actions(server)
        check(clock.record["dispatch"]["floor"] == 1, "restart lost the reviewed revision floor")
        return {"generation": paused_state(app, clock, False)}

    # Replay and observation are different operations. Service the production
    # ACK on reconnect and join the actual observation thread before checking it.
    check(clock.record["dispatch"]["hold"] and not clock.record["current"]["enabled"],
          "restart lost the durable local hold")
    console.Server.service_actions(server)
    task = clock.dispatch.observation
    check(task is not None, "reconnected hold did not report its signed observation")
    task.join(70)
    check(not task.is_alive(), "held observation did not finish")
    console.Server.service_actions(server)
    check(clock.view()["observationState"] == "CURRENT", "management did not accept the held observation")
    return {"generation": paused_state(app, clock, True)}


def run(binary, revision, profile, endpoint, service, step):
    app = open_fixture(binary, revision, profile, endpoint, service, fresh=step == "consent")
    server = SimpleNamespace(app=app)
    clock = app.scheduler
    try:
        if step == "consent":
            submit(server, "configure", profile="documents")
            check(app.state["phase"] == "READY" and service in request(server), "review pinned schedule authority")
            submit(server, "schedule-delegate", intervalMinutes="15", allowImmediate="yes")
            state = clock.view()
            check(state["delegated"] and state["phase"] == "PAUSED" and state["revision"] == 1
                  and state["allowImmediate"] is True and clock.record["dispatch"]["allowImmediate"] is True
                  and state["minimumMinutes"] == 15 and not state["acknowledged"] and not clock.record["inFlight"]
                  and not app.state["history"] and app.state["sequence"] == 0, "local consent must leave a paused source")
            return {}

        if step in ("hold-offline", "restart-held", "release", "restart-released"):
            return paused_step(server, step)

        lost = step in ("lost-reply", "unaccepted")
        prior = 0 if lost else 1
        check(app.state["sequence"] == len(app.state["history"]) == prior
              and not clock.record["inFlight"], "unexpected durable head on reopen")
        if not lost:
            check(clock.record["dispatch"]["receipt"] and not clock.view()["acknowledged"],
                  "accepted receipt with lost response must survive process exit")

        deadline = time.monotonic() + (135 if lost else 80)
        job = None
        while time.monotonic() < deadline:
            # Run the production service callback and keep its normal polling,
            # due time and observation timers intact.
            console.Server.service_actions(server)
            state = clock.view()
            check(not clock.error and not state["errorCode"] and state["delegated"] and state["enabled"]
                  and state["allowImmediate"] is True and not state["hold"] and not state["blocked"] and state["revision"] == 2
                  and state["assignmentRevision"] == 1 and state["intervalMinutes"] == 15
                  and state["assignmentUntilUnix"] > time.time(), "effective start-on-admission order")
            config = clock.status["config"]
            check(config["assignmentStartNow"] is True and config["startUnix"] == config["assignmentAppliedUnix"],
                  "signed immediate start was not installed")
            if clock.job is not None:
                if job is None:
                    check(lost and clock.record["inFlight"], "duplicate or untracked admission")
                    job = clock.job
                check(clock.job is job, "more than one scheduled capture")
            elif app.state["sequence"] == 1:
                rows = app.state["history"]
                generation = app.state["generation"]
                check((job is not None) == lost and len(rows) == 1 and rows[0]["sequence"] == 1
                      and rows[0]["generation"] == generation and not clock.record["inFlight"]
                      and state["phase"] == "READY" and state["attempts"] == 1
                      and clock.status["lastGeneration"] == generation
                      and state["nextUnix"] == state["lastCompletedUnix"] + 900
                      and state["nextUnix"] > time.time(), "first capture or normal cadence did not persist")
                pending = clock.record["dispatch"]["receipt"]
                if lost:
                    check(pending and not state["acknowledged"] and state["offline"], "first receipt response was not lost")
                    if step == "unaccepted":
                        check(app.control.status == "offline", "copy completed with control still reachable")
                    return {"generation": generation}
                if state["acknowledged"] and not pending and state["observationState"] == "CURRENT":
                    return {"generation": generation}
            task = clock.job or clock.dispatch.observation
            check(task is not None, "no scheduled capture or observation to join")
            task.join(max(0, deadline - time.monotonic()))
            check(not task.is_alive(), "scheduled capture or observation did not finish")
            check(task is not clock.dispatch.observation or clock.view()["observationState"] in
                  ("SENDING", "CURRENT"), "management did not accept the observation")
        raise RuntimeError("owner start-on-admission deadline")
    finally:
        if clock.job is not None:
            clock.job.join()
        if clock.dispatch.observation is not None:
            clock.dispatch.observation.join()
        app.lock.close()


if __name__ == "__main__":
    check(os.environ.get("OUTPOST_DISPATCH_NOW_FLOW") == "1" and len(sys.argv) == 7
          and sys.argv[6] in ("consent", "lost-reply", "restart", "unaccepted",
                              "hold-offline", "restart-held", "release", "restart-released"),
          "explicit process fixture only")
    try:
        print(json.dumps(run(*sys.argv[1:])))
    except Exception as exc:
        # Keep child failures useful without logging private paths or state.
        trace, line = exc.__traceback__, 0
        while trace is not None:
            if trace.tb_frame.f_code.co_filename == __file__:
                line = trace.tb_lineno
            trace = trace.tb_next
        print(json.dumps({"fixtureLine": line}))
        raise SystemExit(1) from None
