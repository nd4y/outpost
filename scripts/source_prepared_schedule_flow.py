"""Drive an isolated prepared source schedule through the real Unix-socket panel."""
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_prepared_console_flow import check, request, verify_export


def submit(directory, page, action, **fields):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
    form, = (form for form in forms if f'name="action" value="{action}"' in form)
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check('method="post" action="/action"' in form
          and re.search(r'<input type="checkbox" name="confirm" value="yes"[^>]*\brequired\b', form)
          and all(f'name="{key}"' in form for key in ("lang", *fields))
          and re.search(r'<button type="submit"(?: data-schedule-pause)?>', form),
          "missing or disabled reviewed action")
    request(directory, dict(action=action, token=token, lang="en", confirm="yes", **fields))


def await_page(directory, stage, ready, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            page = request(directory)
            state = json.loads((directory / "state.json").read_bytes())
            if ready(page, state):
                check("The policy matches the local copy." in page, "receiver policy did not match over mTLS")
                return page, state
        except (FileNotFoundError, ConnectionRefusedError):
            pass
        time.sleep(0.10)
    raise RuntimeError(f"console deadline at {stage}")


def settled(state, count):
    plan = state.get("schedulePlan")
    return (plan is not None and plan["inFlight"] is None and plan["desired"] is None
            and state["phase"] == ("COMPLETE" if count else "READY")
            and state["sequence"] == count and len(state["history"]) == count)


def inspect(page, state, sequence, snapshot):
    check(state["selected"] == "database" and "manualOperation" not in state
          and "dispatch" not in state["schedulePlan"], "schedule ownership changed")
    for action in ("capture", "resume", "schedule-create", "schedule-delegate", "schedule-hold", "schedule-release"):
        check(f'name="action" value="{action}"' not in page, "unexpected action on the owned schedule")
    rows = state["history"]
    check(rows[-1]["generation"] == state["generation"]
          and [row["sequence"] for row in rows] == list(range(1, len(rows) + 1))
          and all(row["generation"] in page for row in rows), "history does not match the panel")
    verify_export(page, sequence, snapshot)


def run(directory, step, sequence, snapshot):
    stalled = step == "stall"
    count = 2 if step == "second" else 1

    def retry(page, state):
        return settled(state, 1) and "Waiting to retry" in page and "EXPORT_NOT_ADVANCED" in page

    def pause(page, prior):
        submit(directory, page, "schedule-pause")
        page, state = await_page(directory, "paused", lambda page, state:
                                 settled(state, prior["sequence"]) and 'value="schedule-enable"' in page)
        check(state["history"] == prior["history"], "pausing changed the generation history")
        return page, state

    if step in ("reopened", "pause"):
        page, state = await_page(directory, step, retry)
        if step == "pause":
            page, state = pause(page, state)
        inspect(page, state, sequence, snapshot)
        return state["generation"]
    if step == "first":
        page, _ = await_page(directory, "startup", lambda _, state: state["phase"] == "UNCONFIGURED")
        submit(directory, page, "configure", profile="database")
        page, _ = await_page(directory, "configuration", lambda _, state: state["phase"] == "READY")
        submit(directory, page, "schedule-create", intervalMinutes="15")
        page, _ = await_page(directory, "disabled creation",
                             lambda page, state: settled(state, 0) and "Paused" in page)
        start_requested = int(time.time())
        submit(directory, page, "schedule-enable", intervalMinutes="15")
    else:
        check(step in ("stall", "second"), "unknown step")

    if step == "second":
        page, prior = await_page(directory, "before second export", lambda page, state:
                                 settled(state, 1) and 'value="schedule-enable"' in page)
    else:
        prior_count = 0 if step == "first" else 1
        page, prior = await_page(directory, "before pause", lambda page, state:
                                 settled(state, prior_count) and 'value="schedule-pause"' in page)
        if step == "first":
            config = prior["schedulePlan"]["current"]
            check(config["enabled"] and config["intervalSeconds"] == 900
                  and config["startUnix"] >= start_requested + 900, "default enable did not defer the first pass")
        page, prior = pause(page, prior)
    # Bring the next planned pass forward through a new confirmed configuration.
    submit(directory, page, "schedule-enable", intervalMinutes="15", startNow="yes")
    page, state = await_page(directory, step, retry if stalled else
                             lambda page, state: settled(state, count) and
                             'value="schedule-pause"' in page and "EXPORT_NOT_ADVANCED" not in page, 75)
    history = state["history"] if stalled else state["history"][:-1]
    check(history == prior["history"], "scheduled pass changed earlier history")
    inspect(page, state, sequence, snapshot)
    return state["generation"]


def serve(base):
    import source_console
    import source_control

    # Only the mounted paths differ from the production server.
    source_control.PRIVATE = base
    source_control.POLICY = base / "receiver-policy.json"
    del sys.argv[1:3]
    source_console.main()


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(Path(sys.argv[2]))
    else:
        panel, step, sequence, snapshot = sys.argv[1:]
        print(run(Path(panel), step, sequence, snapshot))
