"""One private source console process per local schedule renewal phase."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control
from source_schedule_flow import check, request, submit


def paused(server, count):
    app = server.app
    clock = app.scheduler
    console.Server.service_actions(server)
    state = clock.view()
    check(clock.owned and not clock.delegated and not clock.error and clock.job is None
          and not clock.record["inFlight"] and clock.record["desired"] is None
          and state["phase"] == "PAUSED" and not state["enabled"] and not state["errorCode"]
          and state["revision"] == count * 2 + 1 and state["attempts"] == count
          and state["intervalMinutes"] == 15 and state["attemptMinutes"] == 10, "paused local schedule")
    rows = app.state["history"]
    check(app.state["phase"] == "COMPLETE" and app.state["sequence"] == clock.status["lastSequence"] == count
          and [row["sequence"] for row in rows] == list(range(1, count + 1))
          and app.state["generation"] == clock.status["lastGeneration"] == rows[-1]["generation"],
          "retained checkpoint history")


def capture(server, count):
    # The normal immediate start option keeps the 15 minute interval intact.
    clock = server.app.scheduler
    submit(server, "schedule-enable", intervalMinutes="15", startNow="yes")
    console.Server.service_actions(server)
    job = clock.job
    check(job is not None and clock.record["inFlight"] and not clock.delegated, "explicit admission")
    job.join(115)
    check(not job.is_alive(), "scheduled pass deadline")
    console.Server.service_actions(server)
    check(clock.job is None and not clock.record["inFlight"] and not clock.error
          and clock.view()["phase"] == "READY" and clock.view()["attempts"] == count
          and server.app.state["sequence"] == count, "scheduled completion")
    submit(server, "schedule-pause")
    paused(server, count)


class LostReply(Exception):
    """Stop the HTTP request at the boundary between the CLI and the console."""


def review(server, grant, policy, *, mismatch):
    app = server.app
    saved = app.state
    row, = saved["history"]
    plan = saved["schedulePlan"]
    proposal = app.renewal
    check(app.renewed is None and proposal["applied"] is False
          and proposal["format"] == "outpost-source-schedule-renewal-review-1"
          and proposal["phase"] == saved["phase"] == "COMPLETE"
          and proposal["sequence"] == saved["sequence"] == row["sequence"] == 1
          and proposal["generation"] == saved["generation"] == row["generation"]
          and proposal["currentRevision"] == 1 and proposal["candidateRevision"] == 2
          and proposal["currentDigest"] == proposal["anchorDigest"] == sha256((grant.parent / "authority.json").read_bytes()).hexdigest()
          and proposal["candidateDigest"] == sha256(grant.read_bytes()).hexdigest()
          and proposal["previousPolicy"] == plan["policy"] == sha256(source_control.POLICY.read_bytes()).hexdigest()
          and proposal["policy"] == sha256(policy.read_bytes()).hexdigest() and proposal["policyRevision"] == 2
          and proposal["schedule"] == plan["current"] and not plan["current"]["enabled"]
          and not plan["inFlight"] and "dispatch" not in plan, "reviewed scope and scheduled head")
    for lang in ("en", "ru"):
        page = request(server, lang=lang)
        form, = re.findall(r'<form\b[^>]*\bid="renewal-form"[^>]*>.*?</form>', page, re.S)
        check('name="action" value="renewal-apply"' in form and 'name="receiverReady"' in form
              and 'value="schedule-enable"' not in page and 'value="capture"' not in page, "renewal form")
        token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
        approval, = re.findall(r'name="approval" value="([a-f0-9]{64})"', form)
        check(approval == proposal["approval"], "approval from displayed proposal")
    fields = dict(action="renewal-apply", token=token, approval=approval, lang="ru")
    if not mismatch:
        request(server, fields, post_status=409)
        request(server, dict(fields, receiverReady="yes", approval="0" * 64), post_status=409)
        check(app.renewal == proposal and app.renewed is None, "invalid confirmation accepted")
    agent = app.agents[saved["selected"]]
    verify = app.control.check_renewal
    commit = agent.renewal_apply
    checked = refused = attempted = False

    def online(*args, **kwargs):
        nonlocal checked, refused
        try:
            result = verify(*args, **kwargs)
        except ValueError:
            refused = True
            raise
        checked = True
        return result

    def lose(approval):
        nonlocal attempted
        attempted = True
        check(not mismatch and checked and not refused and approval == proposal["approval"],
              "apply before current online check")
        result = commit(approval)
        check(result["applied"] is True and "approval" not in result
              and result["currentDigest"] == proposal["candidateDigest"]
              and result["generation"] == row["generation"], "committed renewal")
        raise LostReply()

    app.control.check_renewal = online
    agent.renewal_apply = lose
    if mismatch:
        original = app.path.read_bytes()
        request(server, dict(fields, receiverReady="yes"), post_status=409)
        check(refused and not checked and not attempted and app.renewed is None
              and app.path.read_bytes() == original, "stale receiver policy did not stop approval before apply")
        return
    try:
        request(server, dict(fields, receiverReady="yes"))
    except LostReply:
        # No retry or scheduler tick here. The next process must reopen the
        # exact installed pair and recover the same paused local schedule.
        return
    raise RuntimeError("missed loss boundary")


def run(binary, revision, profile, endpoint, step):
    base = Path(profile).parent
    source_control.PRIVATE = base
    source_control.POLICY = base / "receiver-policy.json"
    config, directory = base / "console.json", base / "console"
    grant, policy = base / "successor.json", base / "receiver-next.json"
    first = step == "first"
    if first:
        directory.mkdir(mode=0o700)
        console.persist(config, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                     op=binary, revision=revision, profiles=[
                                         dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    opts = SimpleNamespace(config=config, directory=None, op=None, revision=None, port=None, upgrade_from=None,
                           schedule_console=True, control_endpoint=endpoint, schedule_authority=None,
                           renewal_input=None if first else grant, renewal_policy=None if first else policy,
                           renewal_previous_policy=None)
    app = console.application(opts)
    server = SimpleNamespace(app=app)
    try:
        if first:
            submit(server, "configure", profile="documents")
            check(app.state["phase"] == "READY" and app.control.status == "match", "controlled profile")
            submit(server, "schedule-create", intervalMinutes="15")
            check(app.scheduler.view()["phase"] == "PAUSED" and app.scheduler.view()["revision"] == 1,
                  "disabled schedule creation")
            capture(server, 1)
        elif step in ("mismatch", "lost"):
            review(server, grant, policy, mismatch=step == "mismatch")
        else:
            check(app.renewal is None and app.renewed["revision"] == 2, "recover installation")
            check(app.control.refresh() and app.control.status == "match" and not app.control.blocked
                  and app.control.pin == policy.read_bytes() and app.control.authority == grant.read_bytes()
                  and app.scheduler.record["policy"] == sha256(app.control.pin).hexdigest(),
                  "confirmed current receiver policy")
            paused(server, 2 if step == "verify" else 1)
            page = request(server)
            check('id="renewal-form"' not in page and 'value="schedule-enable"' in page,
                  "renewed paused schedule")
            if step == "resume":
                capture(server, 2)
        return app.state["history"]
    finally:
        app.lock.close()


if __name__ == "__main__":
    check(os.environ.get("OUTPOST_SCHEDULE_RENEWAL_FLOW") == "1" and len(sys.argv) == 6
          and sys.argv[5] in ("first", "mismatch", "lost", "reopen", "resume", "verify"),
          "explicit scheduled renewal only")
    print(json.dumps(run(*sys.argv[1:])))
