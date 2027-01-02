"""Drive a real delegated source schedule through two wall-clock intervals."""
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control
from source_schedule_flow import check, request, submit


def run(binary, revision, profile, endpoint, service, step):
    base = Path(profile).parent
    source_control.PRIVATE = base
    source_control.POLICY = base / "receiver-policy.json"
    config = base / "console.json"
    if step == 0:
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(config, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                     op=binary, revision=revision, profiles=[
                                         dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    opts = SimpleNamespace(config=config, upgrade_from=None, directory=None, op=None, revision=None, port=None,
                           schedule_console=True, schedule_authority=service, control_endpoint=endpoint)
    app = console.application(opts)
    server = SimpleNamespace(app=app)
    clock = app.scheduler
    try:
        if step == 0:
            submit(server, "configure", profile="documents")
            check(app.state["phase"] == "READY" and service in request(server), "review pinned schedule authority")
            submit(server, "schedule-delegate", intervalMinutes="15")
            check(clock.view()["phase"] == "PAUSED" and clock.view()["revision"] == 1, "local consent")

        prior = (0, 0, 1, 2)[step]
        want = (0, 1, 2, 2)[step]
        offline = step == 2
        history = app.state["history"][:]
        check(app.state["sequence"] == len(history) == prior and not clock.record["inFlight"], "saved head")
        if step:
            state = clock.view()
            check(state["acknowledged"] and not state["blocked"] and not state["hold"]
                  and not clock.record["dispatch"]["receipt"], "saved assignment interlock")

        # Use the production event loop's callback, including its normal poll and
        # observation timers. Do not set check_at, issue a manual run or change time.
        deadline = time.monotonic() + (18 * 60 if prior != want else 90)
        due = job = None
        while time.monotonic() < deadline:
            console.Server.service_actions(server)
            state = clock.view()
            check(not clock.error and not state["errorCode"] and state["delegated"]
                  and state["acknowledged"] and state["enabled"] and not state["blocked"] and not state["hold"]
                  and state["assignmentRevision"] == 1 and state["revision"] == 2
                  and state["intervalMinutes"] == 15 and state["minimumMinutes"] == 15
                  and state["assignmentUntilUnix"] > time.time(), "effective assignment")
            check(state["offline"] == offline and app.control.status == ("offline" if offline else "match"),
                  "control reachability")
            if due is None:
                due = state["nextUnix"]
                check(state["attempts"] == prior and due > time.time() and clock.job is None, "early capture")
            if clock.job is not None:
                if job is None:
                    check(want > prior and time.time() >= due and clock.record["inFlight"], "unexpected admission")
                    job = clock.job
                check(job is clock.job, "duplicate pass")
            elif app.state["sequence"] == want:
                rows = app.state["history"]
                check((job is not None) == (prior != want) and not clock.record["inFlight"]
                      and state["phase"] == "READY" and state["attempts"] == want and state["nextUnix"] > time.time()
                      and clock.status["lastSequence"] == want and app.state["generation"] == clock.status.get("lastGeneration", "")
                      and rows[:prior] == history and [row["sequence"] for row in rows] == list(range(1, want + 1)),
                      "signed local history")
                # A heartbeat sent while the pass was running cannot confirm its result.
                delivery = state["observationState"]
                if ((offline and delivery == "OFFLINE" and state["observationUnix"] == 0)
                        or (not offline and delivery == "CURRENT"
                            and state["observationUnix"] > state["lastCompletedUnix"])):
                    return [row["generation"] for row in rows]
            time.sleep(0.5)
        raise RuntimeError("delegated schedule deadline")
    finally:
        app.lock.close()


if __name__ == "__main__":
    check(os.environ.get("OUTPOST_ASSIGNED_OFFLINE_LONG") == "1" and len(sys.argv) == 7
          and sys.argv[6] in ("0", "1", "2", "3"), "explicit long flow only")
    try:
        print(json.dumps(run(*sys.argv[1:6], int(sys.argv[6]))))
    except Exception as exc:
        # Keep tracebacks and private pathnames away from test logs. Return
        # only the failing line of this reviewed process fixture.
        trace = exc.__traceback__
        line = 0
        while trace is not None:
            if trace.tb_frame.f_code.co_filename == __file__:
                line = trace.tb_lineno
            trace = trace.tb_next
        print(json.dumps({"fixtureLine": line}))
        raise SystemExit(1) from None
