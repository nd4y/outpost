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

        lost = step == "lost-reply"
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
                    return {"generation": generation}
                if state["acknowledged"] and not pending and state["observationState"] == "CURRENT":
                    return {"generation": generation}
            time.sleep(0.5)
        raise RuntimeError("owner start-on-admission deadline")
    finally:
        if clock.job is not None:
            clock.job.join()
        app.lock.close()


if __name__ == "__main__":
    check(os.environ.get("OUTPOST_DISPATCH_NOW_FLOW") == "1" and len(sys.argv) == 7
          and sys.argv[6] in ("consent", "lost-reply", "restart"), "explicit process fixture only")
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
