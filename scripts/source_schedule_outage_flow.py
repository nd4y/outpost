"""Synthetic local renewal interruptions. Every launch uses a new Python process."""
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
import source_control
from source_schedule_flow import check, request
from source_schedule_renewal_flow import paused, run as renewal_flow


def confirmation(server):
    page = request(server)
    form, = re.findall(r'<form\b[^>]*\bid="renewal-form"[^>]*>.*?</form>', page, re.S)
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    approval, = re.findall(r'name="approval" value="([a-f0-9]{64})"', form)
    check(approval == server.app.renewal["approval"] and 'name="receiverReady"' in form
          and 'value="schedule-enable"' not in page, "displayed consent")
    return dict(token=token, approval=approval, action="renewal-apply", receiverReady="yes", lang="en")


def interrupt(server, installed):
    app = server.app
    agent = app.agents[app.state["selected"]]
    commit = agent.renewal_apply
    fields = confirmation(server)
    attempts = []

    def interrupted(approval):
        # The console must already have written the consent. Only the return
        # path is lost for the installed case. No agent response is invented.
        pending = console.read(app.path)["schedulePlan"]["renewalPending"]
        check(pending["approval"] == approval == fields["approval"], "durable approval")
        attempts.append(approval)
        if installed:
            result = commit(approval)
            check(result["applied"] and result["currentRevision"] == 2, "committed second authority")
        raise OSError("interrupted")

    agent.renewal_apply = interrupted
    request(server, fields, post_status=409)
    pending = console.read(app.path)["schedulePlan"]["renewalPending"]
    check(attempts == [fields["approval"]] and pending["revision"] == 2
          and pending["expiresUnix"] > time.time() and app.scheduler is None, "interrupted before expiry")


def replace(server, previous):
    app = server.app
    saved = app.path.read_bytes()
    pending = app.state["schedulePlan"]["renewalPending"]
    check(pending["expiresUnix"] <= time.time() and app.scheduler is None
          and app.view()["previousTransition"] == previous
          and app.renewal["currentRevision"] == (2 if previous == "installed" else 1)
          and app.renewal["candidateRevision"] == app.renewal["policyRevision"] == 3, "verified predecessor")
    fields = confirmation(server)
    # Use the new session token so the refusal actually tests the old approval.
    check(fields["approval"] != pending["approval"], "new approval required")
    request(server, dict(fields, approval=pending["approval"]), post_status=409)
    console.Server.service_actions(server)
    check(app.scheduler is None and app.path.read_bytes() == saved and confirmation(server) == fields,
          "stale approval changed the proposal")
    request(server, fields)


def run(binary, revision, profile, endpoint, previous, step):
    if step == "first":
        renewal_flow(binary, revision, profile, endpoint, "first")
        return
    base = Path(profile).parent
    source_control.PRIVATE = base
    source_control.POLICY = base / "receiver-policy.json"
    successor = 2 if step == "interrupt" else 3
    prior = base / "policy-2.json" if successor == 3 and previous == "installed" else source_control.POLICY
    policy = base / f"policy-{successor}.json"
    grant = base / f"authority-{successor}.json"
    opts = SimpleNamespace(config=base / "console.json", directory=None, op=None, revision=None, port=None,
                           upgrade_from=None, schedule_console=True, control_endpoint=endpoint,
                           schedule_authority=None, renewal_input=grant, renewal_policy=policy,
                           renewal_previous_policy=prior)
    app = console.application(opts)
    server = SimpleNamespace(app=app)
    try:
        if step == "interrupt":
            interrupt(server, previous == "installed")
            return
        if step == "replace":
            replace(server, previous)
        check(app.renewal is None and app.renewed["revision"] == 3 and app.control.refresh()
              and app.control.pin == policy.read_bytes() and app.control.authority == grant.read_bytes(),
              "active third policy")
        paused(server, 1)
        plan = app.scheduler.record
        check("renewalPending" not in plan and plan["renewal"]["previous"] == sha256(prior.read_bytes()).hexdigest()
              and plan["policy"] == sha256(policy.read_bytes()).hexdigest()
              and plan["renewal"]["grant"] == sha256(grant.read_bytes()).hexdigest(), "installed binding")
    finally:
        app.lock.close()


if __name__ == "__main__":
    check(os.environ.get("OUTPOST_SCHEDULE_OUTAGE_FLOW") == "1" and len(sys.argv) == 7
          and sys.argv[5] in ("unchanged", "installed") and sys.argv[6] in ("first", "interrupt", "replace", "reopen"),
          "explicit interrupted schedule renewal only")
    run(*sys.argv[1:])
    print("SOURCE_SCHEDULE_OUTAGE_STEP_PASS")
