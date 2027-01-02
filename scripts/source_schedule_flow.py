"""Private synthetic schedule and source exclusion process fixtures."""
from html import unescape
import http.client
from pathlib import Path
import re
import socket
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_console as console
from source_console_agent import receiver_window
from source_console_schedule import PassProgress


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


def request(server, fields=None, *, lang="en", post_status=303):
    """Run the same handler and forms as the local socket, without publishing any ports."""
    host = server.app.host
    if fields is None:
        data = f"GET /?lang={lang} HTTP/1.0\r\nHost: {host}\r\n\r\n"
    else:
        body = urlencode(fields)
        route = "/setup" if isinstance(server.app, console.Enrollment) else "/action"
        data = (f"POST {route} HTTP/1.0\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}")
    client, peer = socket.socketpair()
    with client, peer:
        client.settimeout(8)
        client.sendall(data.encode("ascii"))
        console.Request(peer, None, server)
        with http.client.HTTPResponse(client) as response:
            response.begin()
            check(response.status == (200 if fields is None else post_status), f"HTTP {response.status}")
            return response.read().decode("utf-8")


def submit(server, action, **kw):
    forms = re.findall(r"<form\b[^>]*>.*?</form>", request(server), re.S)
    form, = [f for f in forms if f'name="action" value="{action}"' in f]
    token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
    check(all(f'name="{k}"' in form for k in ("confirm", "lang", *kw)), "missing form field")
    request(server, dict(action=action, token=token, confirm="yes", lang="en", **kw))


class FixtureEnrollment(console.Enrollment):
    """Use the fixture's signed receiver configuration instead of a container mount."""

    def inventory(self):
        return tuple(console.read(self.args.enroll / name) for name in
                     ("volume.json", "tree.json", "authority.json", "receiver-policy.json", "public.json"))


def exclusion_console(binary, revision, installation, step):
    directory = installation.parent / "console"
    args = SimpleNamespace(directory=directory, enroll=installation, port=18765, op=Path(binary),
                           revision=revision, schedule_console=True, config=None, upgrade_from=None)
    if step == 1:
        directory.mkdir(mode=0o700)
    else:
        check((directory / "enrollment").is_dir(), "missing enrollment on restart")
    app = FixtureEnrollment(args) if step == 1 else console.local_application(args)
    server = SimpleNamespace(app=app)
    try:
        # A local readback exercises the scheduler pin only. This fixture has
        # no central policy transport. The grant and receiver are real.
        policy = console.private(installation / "receiver-policy.json")
        pin = policy.read_bytes()
        def bind(boot):
            check(boot["authorityFile"] == str(installation / "authority.json") and
                  boot["profile"]["copyTargets"] == [console.read(policy)["node"]], "changed setup scope")

        _, end = receiver_window(console.read(policy), console.read(installation / "authority.json"))
        app.control = SimpleNamespace(pin=pin, refresh=lambda: policy.read_bytes() == pin, bind=bind, end=end,
                                      decorate=lambda page, lang: page)
        if step == 1:
            form, = re.findall(r'<form\b[^>]*action="/setup"[^>]*>.*?</form>', request(server), re.S)
            token, = re.findall(r'name="token" value="([a-f0-9]{64})"', form)
            tree, receiver = map(unescape, re.findall(r'<option value="([^"]+)">', form))
            check('name="exclusions"' in form, "missing exclusions field")
            request(server, dict(token=token, tree=tree, receiver=receiver, label="Documents",
                                 targetLabel="Trusted", limit="1", confirm="yes", lang="en",
                                 exclusions="restricted\r\ndenied.bin\r\n"))
            check(server.app is app and not app.dest.exists() and app.token() != token,
                  "setup review must not install a profile")
            page = request(server)
            check(all(f"<code>{name}</code>" in page for name in ("denied.bin", "restricted")),
                  "missing exclusions in review")
            submit(server, "apply")
            check(isinstance(server.app, console.Console) and server.app.state["phase"] == "UNCONFIGURED",
                  "profile should await activation")
        name, = server.app.paths
        profile = directory / "enrollment" / "source.json"
        check(server.app.paths[name] == profile, "unexpected profile location")
        installed = console.read(profile)
        if step == 1:
            check(not Path(installed["local"]["directory"]).exists(), "unexpected runtime during setup")
        else:
            check(server.app.state["selected"] == name, "profile changed on restart")
        selection = installed["profile"]["selection"]
        domain, = selection["domains"]
        check(selection["rules"] == [dict(prefix=".", domain=domain), dict(prefix="denied.bin", deny=True),
                                    dict(prefix="restricted", deny=True)], "exclusion rules changed")
        check(server.app.agents[name].exclusions == ("denied.bin", "restricted"), "agent exclusions")
        return server.app, name
    except Exception:
        server.app.lock.close()
        raise


def schedule_console(binary, revision, profile, step):
    base = Path(profile).parent
    path = base / "console.json"
    if step == 1:
        directory = base / "console"
        directory.mkdir(mode=0o700)
        console.persist(path, dict(format="outpost-source-console-1", port=18765, directory=str(directory),
                                   op=binary, revision=revision, profiles=[
                                       dict(id="documents", label="Documents", target="Trusted", bootstrap=profile)]))
    app = console.Console(path, scheduling=True)
    # Scope the fixture to the console and data path. Policy outages and
    # disagreement are exercised separately in test_source_control.py.
    app.control = SimpleNamespace(pin=b"fixture policy", refresh=lambda: True, end=int(time.time()) + 2000,
                                  decorate=lambda page, lang: page)
    return app, "documents"


def run(binary, revision, profile, step, exclusions=False, extended=False):
    if exclusions:
        app, name = exclusion_console(binary, revision, Path(profile), step)
    else:
        app, name = schedule_console(binary, revision, profile, step)
    server = SimpleNamespace(app=app)
    try:
        if step == 1:
            submit(server, "configure", profile=name)
            check(app.state["phase"] == "READY", "fresh initialization")
            check(('name="attemptMinutes"' in request(server)) == extended, "prepared profile time selector")
            submit(server, "schedule-create", intervalMinutes="15", **({"attemptMinutes": "120"} if extended else {}))
            check(app.scheduler.view()["phase"] == "PAUSED", "disabled at creation")
            before = int(time.time())
            submit(server, "schedule-enable", intervalMinutes="15")
            console.Server.service_actions(server)
            check(app.scheduler.job is None and app.scheduler.view()["nextUnix"] >= before + 900,
                  "no early capture with default start")
        else:
            console.Server.service_actions(server)
            check(app.scheduler.job is None and not app.scheduler.error, "restart readback")
            check(app.state["sequence"] == step - 1 and len(app.state["history"]) == step - 1, "history")
            check(app.state["history"][-1]["generation"] == app.state["generation"], "accepted head")
            check(app.scheduler.view()["attempts"] == step - 1, "no duplicate attempts")
        submit(server, "schedule-pause")
        check(app.scheduler.view()["attemptMinutes"] == (120 if extended else 10), "saved attempt duration")
        if step == 3:
            check(app.scheduler.view()["phase"] == "PAUSED", "durable pause")
            return
        # Observe the actual child through the production adapter. The
        # fixture records only counters and never delays progress delivery.
        deliveries = []
        original = PassProgress.observe

        def observe(progress, sample):
            original(progress, sample)
            deliveries.append(progress.view())

        PassProgress.observe = observe
        submit(server, "schedule-enable", intervalMinutes="15", startNow="yes")
        console.Server.service_actions(server)
        job = app.scheduler.job
        check(job is not None, "immediate pass not admitted")
        job.join(115)
        check(not job.is_alive(), "pass did not finish")
        check(deliveries and any(row.get("totalFiles", 0) > 0 for row in deliveries), "no live measurements")
        check(all(set(row) <= {"elapsedSeconds", "phase", "completedFiles", "totalFiles", "observedUnix",
                               "currentFileBytes", "currentFileSize"} for row in deliveries), "private fields")
        final = app.scheduler.view()["progress"]
        check(final["phase"] == "VERIFYING" and "completedFiles" not in final, "pending signed readback")
        # Simulate the missing console acknowledgement by exiting before
        # service_actions can append history. The next process must reconcile.
        check(app.state["sequence"] == step - 1 and app.scheduler.record["inFlight"], "lost reply boundary")
    finally:
        app.lock.close()


if __name__ == "__main__":
    check(sys.argv[5:] in ([], ["--exclusions"], ["--extended"]), "unexpected fixture mode")
    run(*sys.argv[1:4], int(sys.argv[4]), exclusions="--exclusions" in sys.argv[5:], extended="--extended" in sys.argv[5:])
    print("ok")
