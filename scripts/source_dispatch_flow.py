"""Run one private console process against the synthetic TLS management fixture."""
from pathlib import Path
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control
from source_schedule_flow import check, request, submit


def open_fixture(binary, revision, profile, endpoint, service, fresh):
    base = Path(profile).parent
    source_control.PRIVATE = base
    source_control.POLICY = base / "receiver-policy.json"
    path = base / "console.json"
    if fresh:
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(path, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                   op=binary, revision=revision, profiles=[
                                       dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    opts = SimpleNamespace(config=path, upgrade_from=None, directory=None, op=None, revision=None, port=None,
                           schedule_console=True, schedule_authority=service, control_endpoint=endpoint)
    return console.application(opts)


def run(binary, revision, profile, endpoint, service, step, *, refusal=False):
    app = open_fixture(binary, revision, profile, endpoint, service, step == 1)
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
            submit(server, "schedule-delegate", intervalMinutes="30" if refusal else "15")
            check(clock.view()["phase"] == "PAUSED" and clock.view()["revision"] == 1, "initial local consent")
        if refusal:
            check(step in (1, 2, 3) and clock.view()["minimumMinutes"] == 30
                  and clock.view()["blocked"] == (step != 1), "lost local minimum or refusal on restart")
            # A local signing or response-decoding failure would also leave
            # the schedule blocked. Require the real mTLS acknowledgement.
            replies = []
            send_refusal = app.control.refuse

            def record_reply(document):
                reply = send_refusal(document)
                replies.append(reply)
                return reply

            app.control.refuse = record_reply
            clock.check_at = 0
            console.Server.service_actions(server)
            status = clock.view()
            check(len(replies) == (1 if step == 1 else 0), "unexpected refusal delivery count")
            if replies:
                check(replies[0] and replies[0]["revision"] == 1 and replies[0]["minimumMinutes"] == 30,
                      "source did not confirm the signed refusal")
            check(status["delegated"] and not status["hold"] and not status["offline"]
                  and clock.job is None and not clock.record["inFlight"] and not status["attempts"]
                  and not app.state["history"], "refusal or correction admitted a capture")
            if step < 3:
                check(clock.error and status["blocked"] and not status["enabled"] and not status["acknowledged"]
                      and status["revision"] == 1 and status["assignmentRevision"] == 0
                      and not clock.record["dispatch"]["receipt"] and status["observationState"] == "NONE",
                      "an invalid interval or a refused revision bypassed the local block")
            else:
                check(not clock.error and not status["blocked"] and status["enabled"] and status["acknowledged"]
                      and status["phase"] == "READY" and status["intervalMinutes"] == 30
                      and status["revision"] == 2 and status["assignmentRevision"] == 2
                      and not clock.record["dispatch"]["receipt"] and status["nextUnix"] > time.time(),
                      "corrected schedule was not installed with a delayed first run")
                wait_delivery("CURRENT", False)
            return
        if step == 1:
            # The registry stores the first receipt, but the client loses its
            # response. Restart before retrying to exercise the durable outbox.
            send = app.control.acknowledge

            def drop_reply(document):
                check(send(document) is not None, "control did not accept the first receipt")
                return None

            app.control.acknowledge = drop_reply
        if step >= 8:
            check(app.control.revision == 2 and app.control.policy_path != source_control.POLICY
                  and clock.agent.policy_file == app.control.policy_path, "reviewed policy lost on restart")
        if step == 7:
            # The original mount still holds revision 1. The updated policy
            # and order must be reviewed together, even on the same endpoint.
            check(clock.view()["hold"] and not app.control.refresh() and app.control.status == "changed",
                  "unexpected policy or missing local hold")
            poll()
            before = clock.agent.schedule_status()
            app.act(dict(action="schedule-review-policy", token=app.token(), lang="en", confirm="yes"))
            review = clock.dispatch.view()["policyReview"]
            check(review["previousRevision"] == 1 and review["configurationRevision"] == 2
                  and review["previousDigest"] == before["config"]["assignmentPolicy"] and review["revision"] == 5,
                  "preview identified the wrong policy or order")
            check(clock.agent.schedule_status() == before and app.control.revision == 1
                  and clock.view()["hold"] and not clock.record["dispatch"]["receipt"],
                  "preview changed the installed schedule or pinned policy")
            app.act(dict(action="schedule-apply-policy", token=app.token(), lang="en", confirm="yes",
                         approval=review["approval"]))
            check(app.control.revision == 2 and app.control.blocked and clock.record["dispatch"]["receipt"]
                  and clock.record["policy"] == review["configurationDigest"]
                  and not clock.job and not clock.record["inFlight"], "expected a paused, unconfirmed installation")
            # Leave before polling. The next process must deliver this receipt
            # with the reviewed pin and no implicit assignment fetch.
        else:
            if step == 8:
                check(clock.view()["hold"] and clock.record["dispatch"]["receipt"]
                      and not clock.view()["acknowledged"], "missing durable receipt under hold")
            poll()
        if step == 2:
            check(clock.view()["acknowledged"] and not clock.record["dispatch"]["receipt"], "receipt replay")
            ready = wait_delivery("CURRENT", False)
            submit(server, "schedule-hold")
            check(clock.view()["observationUnix"] == 0, "old delivery carried into emergency hold")
            poll()
            wait_delivery("CURRENT", True, ready)
        if step in (3, 4, 9):
            # A newer order has superseded the installation. No fetch or
            # implicit acknowledgement is allowed while the hold is in force.
            wait_delivery("FAILED", True)
            check(not clock.view()["enabled"] and clock.view()["assignmentRevision"] == (5 if step == 9 else 1),
                  "incoming order bypassed the local hold")
        if step in (4, 9):
            submit(server, "schedule-release")
            poll()
        if step == 8:
            check(not clock.record["dispatch"]["receipt"] and not app.control.blocked,
                  "held receipt not delivered after restart")
            wait_delivery("CURRENT", True)
        if step in (5, 6, 10):
            wait_delivery("CURRENT", False)
        if step == 5:
            poll()
        status = clock.view()
        if step in (1, 4, 7, 9):
            check(status["observationState"] == "NONE" and status["observationUnix"] == 0,
                  "unexpected observation without current consent")
        check(status["delegated"] and not status["blocked"] and status["hold"] == (step in (2, 3, 7, 8)),
              "delegated mode and local hold")
        check(status["revision"] == (2, 3, 3, 3, 4, 5, 6, 6, 6, 7)[step - 1], "unexpected local revision")
        check(status["assignmentRevision"] == (1, 1, 1, 1, 3, 4, 5, 5, 5, 7)[step - 1], "unexpected assignment")
        check(status["attempts"] == 0 and not app.state["history"], "installation is not a backup")
        check(status["acknowledged"] == (step in (5, 6, 8, 10)), "incorrect receipt state")
        if step == 1:
            check(clock.record["dispatch"]["receipt"] and status["offline"], "receipt not retained")
        if step in (1, 5, 10):
            check(status["phase"] == "READY" and status["nextUnix"] > time.time(), "first interval")
        else:
            check(status["phase"] == "PAUSED", "local or remote pause")
        if step == 6:
            submit(server, "schedule-hold")
            check(clock.view()["hold"] and not clock.view()["enabled"] and clock.view()["revision"] == 5,
                  "local hold did not preserve the installed pause")
    finally:
        app.lock.close()


def run_adoption(binary, revision, profile, endpoint, service, step):
    check(step in (1, 2, 3), "unknown adoption step")
    app = open_fixture(binary, revision, profile, endpoint, service, step == 1)
    server = SimpleNamespace(app=app)
    clock = app.scheduler
    deadline = time.monotonic() + 85

    def poll():
        # Drive one normal service iteration without waiting for the poll timer.
        clock.check_at = 0
        console.Server.service_actions(server)
        check(not clock.error, "adoption scheduler failed")

    def check_head():
        state = app.state
        check(clock.job is None and not clock.record["inFlight"] and clock.view()["attempts"] == 1,
              "transition admitted an extra capture")
        check(state["phase"] == "COMPLETE" and state["sequence"] == 1 and len(state["history"]) == 1
              and state["history"][0]["generation"] == state["generation"], "accepted history changed")
        check(clock.view()["attemptMinutes"] == 25, "configured attempt limit changed")

    def check_held(hold):
        status = clock.view()
        check(status["delegated"] and status["hold"] == hold and not status["blocked"]
              and status["phase"] == "PAUSED" and not status["enabled"] and status["assignmentRevision"] == 0
              and status["minimumMinutes"] == 15 and not status["acknowledged"]
              and clock.record["dispatch"]["floor"] == 1, "old assignment crossed the adoption fence")
        check_head()

    try:
        if step == 1:
            submit(server, "configure", profile="documents")
            submit(server, "schedule-create", intervalMinutes="15", attemptMinutes="25")
            submit(server, "schedule-enable", intervalMinutes="15", startNow="yes")
            poll()
            job = clock.job
            check(job is not None, "local pass did not start")
            job.join(max(0, deadline - time.monotonic()))
            check(not job.is_alive(), "local pass did not finish")
            poll()
            check_head()

            check(clock.view()["enabled"] and clock.owned and not clock.delegated,
                  "expected the existing enabled local schedule")
            old = clock.agent.schedule_status()
            request(server, dict(action="schedule-adopt", token=app.token(), lang="en", confirm="yes"),
                    post_status=409)
            check(clock.agent.schedule_status() == old and not clock.delegated, "adopt accepted an enabled schedule")
            submit(server, "schedule-pause")
            paused = clock.agent.schedule_status()
            history = app.state["history"].copy()
            check(paused["phase"] == "PAUSED" and not paused["config"]["enabled"], "local pause failed")
            check(service in request(server), "missing pinned service review")
            submit(server, "schedule-adopt")
            poll()
            check_held(True)
            check(clock.agent.schedule_status() == paused and app.state["history"] == history,
                  "adoption changed the exact paused schedule or history")
        elif step == 2:
            poll()
            check_held(True)
            submit(server, "schedule-release")
            poll()
            check_held(False)
        else:
            poll()
            check_head()
            status = clock.view()
            check(status["delegated"] and not status["hold"] and not status["blocked"]
                  and status["enabled"] and status["phase"] == "READY" and status["assignmentRevision"] == 2
                  and status["acknowledged"] and status["nextUnix"] > time.time()
                  and clock.record["dispatch"]["floor"] == 1, "new assignment was not durably applied")
            while time.monotonic() < deadline:
                clock.dispatch.observe()
                if clock.view()["observationState"] == "CURRENT":
                    return
                check(clock.view()["observationState"] in ("NONE", "SENDING"),
                      "new assignment observation failed")
                time.sleep(0.05)
            raise RuntimeError("new assignment observation timed out")
    finally:
        app.lock.close()


if __name__ == "__main__":
    mode = sys.argv[7:]
    check(mode in ([], ["refusal"], ["adopt"]), "unknown dispatch flow")
    if mode == ["adopt"]:
        run_adoption(*sys.argv[1:6], int(sys.argv[6]))
    else:
        run(*sys.argv[1:6], int(sys.argv[6]), refusal=mode == ["refusal"])
    print("ok")
