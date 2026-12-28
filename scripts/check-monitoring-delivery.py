"""Exercise two independent notification paths on loopback in an isolated lab."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode


MONITOR = "synthetic-primary"
TELEMETRY_MAX_AGE = 6
SPACE_MINIMUM = 10
COMPLETE_MINIMUM = 2
COMPLETE_ALERT = "OutpostLocalCompleteCopyMissing"
RPO_ALERT = "OutpostLocalRPOExceeded"
RPO_SECONDS = 120
SNAPSHOT = "outpost_latest_complete_snapshot_timestamp_seconds"
HEALTHY_SAMPLES = {
    "space_free_bytes": SPACE_MINIMUM,
    "external_audit_result": 1,
    "complete_generations": COMPLETE_MINIMUM,
    "snapshot_lag_seconds": 10,
}
AUDIT_TARGET = "external"
USER = "synthetic"
PASSWORD = secrets.token_urlsafe(24)
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def verify_binary(path, expected):
    path = path.resolve(strict=True)
    with path.open("rb") as binary:
        actual = hashlib.file_digest(binary, "sha256").hexdigest()
    if not path.is_file() or actual != expected:
        raise ValueError(f"unexpected binary digest: {path.name}")
    return path


class Fixture:
    def __init__(self):
        self.lock = threading.Lock()
        self.blocked = 0
        self.damaged = 0
        self.samples = HEALTHY_SAMPLES.copy()
        self.report = None
        self.replay_report = False
        self.replayed_scrapes = 0
        self.last_heartbeat = None
        self.events = []
        self.rejected_callbacks = 0

    def metrics(self, path):
        with self.lock:
            now = int(time.time())
            if path == "/primary-metrics":
                if self.replay_report:
                    self.replayed_scrapes += 1
                else:
                    self.report = (now, self.blocked, self.damaged, self.samples.copy())
                observed, blocked, damaged, samples = self.report
                scope = 'outpost_node="node",outpost_domain="domain"'
                target = f'{scope},outpost_target="{AUDIT_TARGET}"'
                snapshot = ""
                if samples["complete_generations"] > 0:
                    snapshot = f"{SNAPSHOT}{{{scope}}} {observed - samples['snapshot_lag_seconds']} {observed * 1000}\n"
                return (
                    f"outpost_expected_telemetry_max_age_seconds{{{scope}}} {TELEMETRY_MAX_AGE}\n"
                    f"outpost_report_observed_timestamp_seconds{{{scope}}} {observed} {observed * 1000}\n"
                    f"outpost_inventory_available{{{scope}}} 1 {observed * 1000}\n"
                    f"outpost_expected_local_complete_generations_minimum{{{scope}}} {COMPLETE_MINIMUM}\n"
                    f"outpost_complete_generations{{{scope}}} {samples['complete_generations']} {observed * 1000}\n"
                    f"outpost_complete_generations_known{{{scope}}} 1 {observed * 1000}\n"
                    f"outpost_expected_rpo_seconds{{{scope}}} {RPO_SECONDS}\n"
                    f"{snapshot}"
                    f"{SNAPSHOT}_known{{{scope}}} {int(bool(snapshot))} {observed * 1000}\n"
                    f"outpost_expected_free_bytes{{{scope}}} {SPACE_MINIMUM}\n"
                    f"outpost_space_free_bytes{{{scope}}} {samples['space_free_bytes']} {observed * 1000}\n"
                    f"outpost_space_free_bytes_known{{{scope}}} 1 {observed * 1000}\n"
                    f"outpost_external_audit_result{{{target}}} {samples['external_audit_result']} {observed * 1000}\n"
                    f"outpost_external_audit_result_known{{{target}}} 1 {observed * 1000}\n"
                    f"outpost_external_audit_expires_timestamp_seconds{{{target}}} {observed + 60} {observed * 1000}\n"
                    f"outpost_external_audit_expires_timestamp_seconds_known{{{target}}} 1 {observed * 1000}\n"
                    f"outpost_jobs_blocked{{{scope}}} {blocked} {observed * 1000}\n"
                    f"outpost_damaged_local_generations{{{scope}}} {damaged} {observed * 1000}\n"
                    f"outpost_damaged_local_generations_known{{{scope}}} 1 {observed * 1000}\n"
                )
            scope = f'outpost_monitor="{MONITOR}"'
            metrics = f"outpost_expected_monitor_max_age_seconds{{{scope}}} 5\n"
            if self.last_heartbeat is not None:
                metrics += f"outpost_monitor_heartbeat_received_timestamp_seconds{{{scope}}} {self.last_heartbeat}\n"
            return metrics

    def receive(self, path, message):
        labels = message["commonLabels"]
        alert = labels["alertname"]
        phase = message["status"]
        expected = {
            "/heartbeat": ("OutpostMonitorHeartbeat",),
            "/primary": (
                "OutpostJobsBlocked", "OutpostTelemetryMissing", "OutpostLocalReplicaCorrupt",
                "OutpostSpaceLow", "OutpostExternalAuditFailed", COMPLETE_ALERT, RPO_ALERT,
            ),
            "/watchdog": ("OutpostMonitoringDeliveryMissing",),
        }
        if alert not in expected.get(path, ()) or phase not in ("firing", "resolved"):
            return False
        if labels.get("outpost_monitor") != MONITOR:
            return False
        if path == "/primary" and (labels.get("outpost_node"), labels.get("outpost_domain")) != ("node", "domain"):
            return False
        expected_target = AUDIT_TARGET if alert == "OutpostExternalAuditFailed" else None
        if labels.get("outpost_target") != expected_target:
            return False
        with self.lock:
            if alert == RPO_ALERT:
                if self.report is None:
                    return False
                observed, _, _, samples = self.report
                expected_lag = RPO_SECONDS * 2 if phase == "firing" else HEALTHY_SAMPLES["snapshot_lag_seconds"]
                if (samples["snapshot_lag_seconds"] != expected_lag
                        or not 0 <= time.time() - observed <= TELEMETRY_MAX_AGE):
                    return False
            if alert == COMPLETE_ALERT:
                # The receiver must not credit a resolution between changing
                # the input and the evaluator actually scraping the recovery.
                if self.report is None:
                    return False
                observed, _, _, samples = self.report
                expected_count = 1 if phase == "firing" else COMPLETE_MINIMUM
                if (samples["complete_generations"] != expected_count
                        or not 0 <= time.time() - observed <= TELEMETRY_MAX_AGE):
                    return False
            if path == "/heartbeat" and phase == "firing":
                self.last_heartbeat = int(time.time())
            self.events.append((alert, phase))
        return True

    def count(self, alert, phase):
        with self.lock:
            return self.events.count((alert, phase))


def server_for(fixture):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path not in ("/primary-metrics", "/watchdog-metrics"):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(fixture.metrics(self.path).encode())

        def do_POST(self):
            if self.headers.get("Authorization") != AUTH:
                self.send_error(401)
                return
            try:
                length = int(self.headers["Content-Length"])
                message = json.loads(self.rfile.read(length)) if 0 < length <= 16384 else {}
                accepted = fixture.receive(self.path, message)
            except (KeyError, TypeError, ValueError, AttributeError):
                accepted = False
            if not accepted:
                with fixture.lock:
                    fixture.rejected_callbacks += 1
            self.send_response(204 if accepted else 400)
            self.end_headers()

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def reserve_ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for connection in sockets:
            connection.bind(("127.0.0.1", 0))
        return [connection.getsockname()[1] for connection in sockets]


def wait_for(condition, description, seconds=24):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError(description)


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def alertmanager_config(port, primary):
    def receiver(name):
        return {
            "name": name,
            "webhook_configs": [{
                "url": f"http://127.0.0.1:{port}/{name}",
                "send_resolved": True,
                "http_config": {"basic_auth": {"username": USER, "password": PASSWORD}},
            }],
        }

    route = {
        "receiver": "primary" if primary else "watchdog",
        "group_by": ["alertname", "outpost_node", "outpost_domain", "outpost_target", "outpost_monitor"],
        "group_wait": "0s",
        "group_interval": "1s",
        "repeat_interval": "1h",
    }
    receivers = [receiver(route["receiver"])]
    if primary:
        route["routes"] = [{
            "receiver": "heartbeat",
            "matchers": ['alertname="OutpostMonitorHeartbeat"'],
            "repeat_interval": "1s",
        }]
        receivers.append(receiver("heartbeat"))
    return {"route": route, "receivers": receivers}


def prometheus_config(rules, scrape_port, alert_port, primary):
    return {
        "global": {
            "scrape_interval": "1s", "scrape_timeout": "1s", "evaluation_interval": "1s",
            "external_labels": {"outpost_monitor": MONITOR} if primary else {},
        },
        "rule_files": [str(rules / ("outpost.rules.yml" if primary else "watchdog.rules.yml"))],
        "scrape_configs": [{
            "job_name": "fixture",
            "metrics_path": "/primary-metrics" if primary else "/watchdog-metrics",
            "static_configs": [{"targets": [f"127.0.0.1:{scrape_port}"]}],
        }],
        "alerting": {"alertmanagers": [{"static_configs": [{"targets": [f"127.0.0.1:{alert_port}"]}]}]},
    }


def prometheus_args(data):
    return [f"--storage.tsdb.path={data}", "--rules.alert.resend-delay=1s"]


def primary_query(port, query):
    connection = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("GET", "/api/v1/query?" + urlencode({"query": query}))
        response = connection.getresponse()
        body = response.read(16385)
        if response.status != 200 or len(body) > 16384:
            return None
        reply = json.loads(body)
        if reply["status"] == "success" and reply["data"]["resultType"] == "vector":
            result = reply["data"]["result"]
            if isinstance(result, list):
                return result
    except (OSError, HTTPException, ValueError, KeyError, TypeError):
        pass
    finally:
        connection.close()
    return None


def matches_sample(result, expected, target):
    try:
        return (
            result is not None and len(result) == 1
            and result[0]["metric"].get("outpost_target") == target
            and float(result[0]["value"][1]) == expected
        )
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return False


def primary_scrapes_value(port, metric, expected, target=None):
    query = (
        f'{metric}{{outpost_node="node",outpost_domain="domain"}} '
        'and on (job, instance) (up{job="fixture"} == 1)'
    )
    return matches_sample(primary_query(port, query), expected, target)


def primary_complete_observation(port, count):
    scope = 'outpost_node="node",outpost_domain="domain"'
    report = f"outpost_report_observed_timestamp_seconds{{{scope}}}"
    copies = f"outpost_complete_generations{{{scope}}}"
    snapshot = f"{SNAPSHOT}{{{scope}}}"
    known = f"{SNAPSHOT}_known{{{scope}}}"
    age = f"outpost:local_complete_snapshot_age_seconds{{{scope}}}"
    lag = HEALTHY_SAMPLES["snapshot_lag_seconds"]
    query = (
        f"({copies} == {count}) and (timestamp({copies}) == {report}) "
        f"and ({known} == {int(count > 0)}) and (timestamp({known}) == {report}) "
        f"and (timestamp({report}) == {report}) and ((time() - {report} >= 0) <= {TELEMETRY_MAX_AGE}) "
        'and on (job, instance) (up{job="fixture"} == 1)'
    )
    if count:
        query += f" and (timestamp({snapshot}) == {report}) and ({report} - {snapshot} == {lag})"
    else:
        # Explicit timestamps can keep the previous value in lookback. Only
        # an older snapshot may remain when the current report has none.
        query += f" unless (timestamp({snapshot}) >= {report})"
    if not matches_sample(primary_query(port, query), count, None):
        return False
    if primary_query(port, f'ALERTS{{alertname="{RPO_ALERT}",{scope}}}') != []:
        return False
    if not count:
        return primary_query(port, age) == []
    current_age = (
        f"(({age} >= {lag}) <= bool {lag + TELEMETRY_MAX_AGE}) "
        f"and (time() - timestamp({age}) <= {TELEMETRY_MAX_AGE})"
    )
    return matches_sample(primary_query(port, current_age), 1, None)


def check_primary_alert(fixture, port, alert, sample, fault, changed, target=None):
    # The space rule need not preserve scrape labels. Check ALERTS independently
    # from the raw sample, whose scrape must still be healthy.
    active = (
        f'ALERTS{{alertname="{alert}",alertstate="firing",'
        'outpost_node="node",outpost_domain="domain"}'
    )

    def observed(value):
        if sample == "complete_generations":
            return primary_complete_observation(port, value)
        if sample == "snapshot_lag_seconds":
            # Use two timestamps from the same scrape. Their difference stays
            # fixed while the sample timestamp moves on each fresh report.
            labels = '{outpost_node="node",outpost_domain="domain"}'
            query = (
                f'(outpost_report_observed_timestamp_seconds{labels} - {SNAPSHOT}{labels}) '
                'and on (job, instance) (up{job="fixture"} == 1)'
            )
            return matches_sample(primary_query(port, query), value, target)
        return primary_scrapes_value(port, f"outpost_{sample}", value, target)

    def transition(value, firing, resolved):
        with fixture.lock:
            if (fixture.events.count((alert, "firing")), fixture.events.count((alert, "resolved"))) != (firing, resolved):
                raise AssertionError(f"{alert} expected {firing} firing and {resolved} resolved notifications")
            fixture.samples[sample] = value

    with fixture.lock:
        healthy = fixture.samples[sample]
    wait_for(lambda: observed(healthy) and primary_query(port, active) == [], f"{alert} baseline missing")
    transition(fault, 0, 0)
    wait_for(
        lambda: observed(fault) and matches_sample(primary_query(port, active), 1, target)
        and fixture.count(alert, "firing") == 1,
        f"{alert} was not active and delivered",
    )
    transition(changed, 1, 0)
    wait_for(lambda: observed(changed), f"evaluator did not observe {sample}={changed}")
    heartbeat = "OutpostMonitorHeartbeat"
    before = fixture.count(heartbeat, "firing")
    quiet_until = time.monotonic() + 4
    wait_for(
        lambda: time.monotonic() >= quiet_until and fixture.count(heartbeat, "firing") > before
        and observed(changed) and matches_sample(primary_query(port, active), 1, target),
        f"{alert} did not remain active during the quiet interval",
    )
    transition(healthy, 1, 0)
    wait_for(
        lambda: observed(healthy) and primary_query(port, active) == [] and fixture.count(alert, "resolved") == 1,
        f"{alert} did not resolve after recovery",
    )


def test_delivery(prometheus, alertmanager, rules, work):
    fixture = Fixture()
    primary_prom, primary_am, watch_prom, watch_am = reserve_ports(4)
    logs = []
    with ExitStack() as stack:
        httpd = stack.enter_context(server_for(fixture))
        thread = threading.Thread(target=httpd.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(httpd.shutdown)

        def start(binary, name, config, port, extra):
            profile = work / f"{name}.json"
            profile.write_text(json.dumps(config), encoding="utf-8")
            data = work / name
            data.mkdir(exist_ok=True)
            log_path = work / f"{name}.log"
            logs.append(log_path)
            log = stack.enter_context(log_path.open("ab"))
            process = subprocess.Popen(
                [str(binary), f"--config.file={profile}", f"--web.listen-address=127.0.0.1:{port}", *extra(data)],
                stdout=log, stderr=log,
            )
            stack.callback(stop, process)
            return process

        def primary_notifier():
            return start(alertmanager, "primary-notifier", alertmanager_config(httpd.server_port, True), primary_am,
                         lambda data: ["--cluster.listen-address=", f"--storage.path={data}"])

        try:
            primary = primary_notifier()
            start(prometheus, "primary-evaluator", prometheus_config(rules, httpd.server_port, primary_am, True),
                  primary_prom, prometheus_args)
            heartbeat = "OutpostMonitorHeartbeat"
            wait_for(lambda: fixture.count(heartbeat, "firing") > 0, "heartbeat was not delivered")
            start(alertmanager, "watchdog-notifier", alertmanager_config(httpd.server_port, False), watch_am,
                  lambda data: ["--cluster.listen-address=", f"--storage.path={data}"])
            start(prometheus, "watchdog-evaluator", prometheus_config(rules, httpd.server_port, watch_am, False),
                  watch_prom, prometheus_args)

            with fixture.lock:
                fixture.blocked = 1
            blocked = "OutpostJobsBlocked"
            delivery = "OutpostMonitoringDeliveryMissing"
            wait_for(lambda: fixture.count(blocked, "firing") == 1, "blocked-job alert was not delivered")
            time.sleep(4)
            if fixture.count(blocked, "firing") != 1 or fixture.count(delivery, "firing") != 0:
                raise AssertionError("unchanged state repeated or the healthy notification route was reported missing")
            with fixture.lock:
                fixture.blocked = 0
            wait_for(lambda: fixture.count(blocked, "resolved") == 1, "recovery was not delivered")

            corrupt = "OutpostLocalReplicaCorrupt"
            with fixture.lock:
                fixture.damaged = 1
            wait_for(lambda: fixture.count(corrupt, "firing") == 1, "local corruption alert was not delivered")
            with fixture.lock:
                fixture.damaged = 2
            wait_for(
                lambda: primary_scrapes_value(primary_prom, "outpost_damaged_local_generations", 2),
                "evaluator did not observe the changed positive damage count",
            )
            time.sleep(4)
            if fixture.count(corrupt, "firing") != 1 or fixture.count(corrupt, "resolved") != 0:
                raise AssertionError("the same local corruption alert repeated or resolved while damage was observed")
            with fixture.lock:
                fixture.damaged = 0
            wait_for(lambda: fixture.count(corrupt, "resolved") == 1, "fresh local corruption recovery was not delivered")
            if not primary_scrapes_value(primary_prom, "outpost_damaged_local_generations", 0):
                raise AssertionError("local corruption resolved without the evaluator observing an explicit zero")

            low = "OutpostSpaceLow"
            audit = "OutpostExternalAuditFailed"
            check_primary_alert(fixture, primary_prom, low, "space_free_bytes", 5, 4)
            check_primary_alert(fixture, primary_prom, audit, "external_audit_result", 3, 2, AUDIT_TARGET)
            check_primary_alert(fixture, primary_prom, COMPLETE_ALERT, "complete_generations", 1, 0)

            check_primary_alert(fixture, primary_prom, RPO_ALERT, "snapshot_lag_seconds", RPO_SECONDS * 2, RPO_SECONDS * 3)

            missing = "OutpostTelemetryMissing"
            if fixture.count(missing, "firing") != 0:
                raise AssertionError("fresh reports triggered a telemetry outage before replay")
            with fixture.lock:
                observed, blocked_jobs, damaged_generations, samples = fixture.report
                if blocked_jobs or damaged_generations or samples != HEALTHY_SAMPLES:
                    raise AssertionError("replay requires healthy copies, free space and a successful audit")
                fixture.replay_report = True
            try:
                wait_for(lambda: fixture.count(missing, "firing") == 1, "replayed stale telemetry was treated as fresh")
                quiet_until = time.monotonic() + 4
                with fixture.lock:
                    scrapes_at_firing = fixture.replayed_scrapes
                heartbeats_at_firing = fixture.count(heartbeat, "firing")

                def continued_replay():
                    with fixture.lock:
                        continued = fixture.replayed_scrapes >= scrapes_at_firing + 2
                    return (
                        continued
                        and time.monotonic() >= quiet_until
                        and fixture.count(heartbeat, "firing") > heartbeats_at_firing
                        and primary_scrapes_value(primary_prom, "outpost_report_observed_timestamp_seconds", observed)
                    )

                wait_for(continued_replay, "original report or heartbeat was not observed after the stale-report alert")
                with fixture.lock:
                    replayed_scrapes = fixture.replayed_scrapes
                heartbeats_after_firing = fixture.count(heartbeat, "firing") - heartbeats_at_firing
                if (
                    fixture.count(missing, "firing") != 1
                    or fixture.count(missing, "resolved") != 0
                ):
                    raise AssertionError("replay must continue with one firing and no resolution")
                if fixture.count(delivery, "firing") != 0:
                    raise AssertionError("independent heartbeat route failed during telemetry replay")
            finally:
                with fixture.lock:
                    fixture.replay_report = False
            wait_for(lambda: fixture.count(missing, "resolved") == 1, "fresh-report recovery was not delivered")

            stop(primary)
            wait_for(lambda: fixture.count(delivery, "firing") == 1, "independent route missed the notifier outage")
            primary_notifier()
            wait_for(lambda: fixture.count(delivery, "resolved") == 1, "independent route missed recovery")
            if fixture.count(missing, "firing") != 1 or fixture.count(missing, "resolved") != 1:
                raise AssertionError("fresh reports did not stay quiet after recovery")
            if fixture.count(corrupt, "firing") != 1 or fixture.count(corrupt, "resolved") != 1:
                raise AssertionError("local corruption did not stay quiet after recovery")
            for alert in (low, audit, COMPLETE_ALERT, RPO_ALERT):
                if fixture.count(alert, "firing") != 1 or fixture.count(alert, "resolved") != 1:
                    raise AssertionError(f"{alert} did not stay quiet after recovery")
            with fixture.lock:
                rejected = fixture.rejected_callbacks
            if rejected:
                raise AssertionError(f"receiver rejected {rejected} authenticated callbacks")
            return {
                "rejectedCallbacks": rejected,
                "spaceLowFiring": fixture.count(low, "firing"),
                "spaceLowResolved": fixture.count(low, "resolved"),
                "externalAuditFailedFiring": fixture.count(audit, "firing"),
                "externalAuditFailedResolved": fixture.count(audit, "resolved"),
                "blockedFiring": fixture.count(blocked, "firing"),
                "blockedResolved": fixture.count(blocked, "resolved"),
                "localCorruptionFiring": fixture.count(corrupt, "firing"),
                "localCorruptionResolved": fixture.count(corrupt, "resolved"),
                "localCompleteCopyMissingFiring": fixture.count(COMPLETE_ALERT, "firing"),
                "localCompleteCopyMissingResolved": fixture.count(COMPLETE_ALERT, "resolved"),
                "localRPOExceededFiring": fixture.count(RPO_ALERT, "firing"),
                "localRPOExceededResolved": fixture.count(RPO_ALERT, "resolved"),
                "telemetryMissingFiring": fixture.count(missing, "firing"),
                "telemetryMissingResolved": fixture.count(missing, "resolved"),
                "telemetryReplayedScrapes": replayed_scrapes,
                "telemetryReplayedScrapesAfterFiring": replayed_scrapes - scrapes_at_firing,
                "telemetryReplayObservedTimestampSeconds": observed,
                "heartbeatReceiptsAfterReplayFiring": heartbeats_after_firing,
                "watchdogFiring": fixture.count(delivery, "firing"),
                "watchdogResolved": fixture.count(delivery, "resolved"),
                "heartbeatReceipts": fixture.count(heartbeat, "firing"),
            }
        except Exception:
            for path in dict.fromkeys(logs):
                print(path.name, path.read_text(errors="replace").splitlines()[-8:])
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("prometheus", "alertmanager"):
        parser.add_argument(f"--{tool}", type=Path, required=True)
        parser.add_argument(f"--{tool}-sha256", required=True)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    prom = verify_binary(args.prometheus, args.prometheus_sha256)
    alerts = verify_binary(args.alertmanager, args.alertmanager_sha256)
    with tempfile.TemporaryDirectory(prefix="outpost-monitoring-", dir=args.work.resolve(strict=True)) as directory:
        print(json.dumps(test_delivery(prom, alerts, args.rules.resolve(strict=True), Path(directory))))
