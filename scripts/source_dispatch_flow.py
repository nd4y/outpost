"""Run one private console process against the synthetic TLS management fixture."""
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
    path = base / "console.json"
    if step == 1:
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(path, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                   op=binary, revision=revision, profiles=[
                                       dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    opts = SimpleNamespace(config=path, upgrade_from=None, directory=None, op=None, revision=None, port=None,
                           schedule_console=True, schedule_authority=service, control_endpoint=endpoint)
    app = console.application(opts)
    server = SimpleNamespace(app=app)
    clock = app.scheduler
    deadline = time.monotonic() + 75  # Within the parent process's 90-second limit.

    def poll():
        clock.check_at = 0
        console.Server.service_actions(server)
        check(not clock.error and clock.job is None and not clock.record["inFlight"], "failed or early admission")

    def wait_delivery(expected, held, after=0):
        # Drive only the independent sender while waiting. Forcing the
        # scheduler due here would introduce extra assignment polls.
        while time.monotonic() < deadline:
            clock.dispatch.observe()
            status = clock.view()
            check(status["hold"] == held and not status["blocked"] and not clock.error,
                  "observation changed the interlock")
            state = status["observationState"]
            if state not in ("NONE", "SENDING"):
                check(state == expected, f"unexpected observation state {state}")
                stamp = status["observationUnix"]
                check(after < stamp <= time.time() if expected == "CURRENT" else stamp == 0,
                      "observation timestamp did not match delivery")
                return stamp
            time.sleep(0.05)
        raise RuntimeError("observation delivery timed out")

    try:
        if step == 1:
            submit(server, "configure", profile="documents")
            check(app.state["phase"] == "READY",
                  f"source setup {app.state['phase']}, policy {app.control.status}, reason {app.state['message']}")
            check(service in request(server), "review the pinned service ID")
            submit(server, "schedule-delegate", intervalMinutes="15")
            check(clock.view()["phase"] == "PAUSED" and clock.view()["revision"] == 1, "initial local consent")
            # The registry stores the first receipt, but the client loses its
            # response. Restart before retrying to exercise the durable outbox.
            send = app.control.acknowledge

            def drop_reply(document):
                check(send(document) is not None, "control did not accept the first receipt")
                return None

            app.control.acknowledge = drop_reply
        poll()
        if step == 2:
            check(clock.view()["acknowledged"] and not clock.record["dispatch"]["receipt"], "receipt replay")
            ready = wait_delivery("CURRENT", False)
            submit(server, "schedule-hold")
            check(clock.view()["observationUnix"] == 0, "old delivery carried into emergency hold")
            poll()
            wait_delivery("CURRENT", True, ready)
        if step in (3, 4):
            # Revision 2 has superseded the installed order. No fetch or
            # implicit acknowledgement is allowed while the hold is in force.
            wait_delivery("FAILED", True)
        if step == 4:
            submit(server, "schedule-release")
            poll()
        if step in (5, 6):
            wait_delivery("CURRENT", False)
        if step == 5:
            poll()
        status = clock.view()
        if step in (1, 4):
            check(status["observationState"] == "NONE" and status["observationUnix"] == 0,
                  "unexpected observation without current consent")
        check(status["delegated"] and not status["blocked"] and status["hold"] == (step in (2, 3)),
              "delegated mode and local hold")
        check(status["revision"] == (2, 3, 3, 3, 4, 5)[step - 1], "unexpected local revision")
        check(status["assignmentRevision"] == (1, 1, 1, 1, 3, 4)[step - 1], "unexpected assignment")
        check(status["attempts"] == 0 and not app.state["history"], "installation is not a backup")
        check(status["acknowledged"] == (step in (5, 6)), "incorrect receipt state")
        if step == 1:
            check(clock.record["dispatch"]["receipt"] and status["offline"], "receipt not retained")
        if step in (1, 5):
            check(status["phase"] == "READY" and status["nextUnix"] > time.time(), "first interval")
        else:
            check(status["phase"] == "PAUSED", "local or remote pause")
    finally:
        app.lock.close()


if __name__ == "__main__":
    run(*sys.argv[1:6], int(sys.argv[6]))
    print("ok")
