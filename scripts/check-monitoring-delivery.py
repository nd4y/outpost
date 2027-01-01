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
WATCHDOG_MAX_AGE = 5
SPACE_MINIMUM = 10
COMPLETE_MINIMUM = 2
COMPLETE_ALERT = "OutpostLocalCompleteCopyMissing"
RPO_ALERT = "OutpostLocalRPOExceeded"
RPO_UNKNOWN_ALERT = "OutpostLocalRPOUnknown"
RPO_SECONDS = 120
SNAPSHOT = "outpost_latest_complete_snapshot_timestamp_seconds"
DISCOVERY_FAILED_ALERT = "OutpostPeerDiscoveryFailed"
DISCOVERY_UNKNOWN_ALERT = "OutpostPeerDiscoveryUnknown"
DISCOVERY_MAX_AGE = 90
DISCOVERY_HOLD = 60
DISCOVERY_CHECK = "outpost_peer_discovery_oldest_check_timestamp_seconds"
DISCOVERY_COUNT = "outpost_peer_discovery_unavailable_routes"
OBSERVATION_ALERTS = (RPO_UNKNOWN_ALERT, DISCOVERY_FAILED_ALERT, DISCOVERY_UNKNOWN_ALERT)
INVENTORY_ALERT = "OutpostInventoryUnknown"
SPACE_UNKNOWN_ALERT = "OutpostSpaceUnknown"
VERIFICATION_ALERT = "OutpostReplicaVerificationOverdue"
VERIFICATION_SECONDS = 120
REPLICA_TARGET = "replica"
AUDIT_TARGET = "external"
AUDIT_UNKNOWN_ALERT = "OutpostExternalAuditUnknown"
PRIMARY_TRANSITIONS = {
    INVENTORY_ALERT: ("inventory_available", 0, 0, None),
    SPACE_UNKNOWN_ALERT: ("space_free_bytes_known", 0, 0, None),
    VERIFICATION_ALERT: ("copy_lag_seconds", VERIFICATION_SECONDS * 2, VERIFICATION_SECONDS * 3, REPLICA_TARGET),
    AUDIT_UNKNOWN_ALERT: ("external_audit_state", "missing", "expired", AUDIT_TARGET),
    RPO_UNKNOWN_ALERT: ("snapshot_state", "unknown", "missing", None),
    DISCOVERY_FAILED_ALERT: ("discovery_unavailable", 1, 2, None),
    DISCOVERY_UNKNOWN_ALERT: ("discovery_state", "unknown", "expired", None),
}
HEALTHY_SAMPLES = {
    "inventory_available": 1,
    "space_free_bytes_known": 1,
    "copy_lag_seconds": 10,
    "space_free_bytes": SPACE_MINIMUM,
    "external_audit_result": 1,
    "external_audit_state": "known",
    "complete_generations": COMPLETE_MINIMUM,
    "snapshot_lag_seconds": 10,
    "snapshot_state": "known",
    "discovery_state": "known",
    "discovery_unavailable": 0,
}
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
        self.audit_unknown_fired_at = None
        self.observation_firings = {}
        self.last_heartbeat = None
        self.watchdog_scrapes = 0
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
                replica = f'{scope},outpost_target="{REPLICA_TARGET}"'
                inventory = samples["inventory_available"]

                def optional(metric, value, known):
                    measurement = f"{metric}{{{scope}}} {value} {observed * 1000}\n" if known else ""
                    return measurement + f"{metric}_known{{{scope}}} {int(known)} {observed * 1000}\n"

                snapshot = "" if samples["snapshot_state"] == "missing" else optional(
                    SNAPSHOT, observed - samples["snapshot_lag_seconds"],
                    inventory and samples["complete_generations"] > 0 and samples["snapshot_state"] == "known")
                discovery = samples["discovery_state"]
                oldest = observed - (DISCOVERY_MAX_AGE + 1 if discovery == "expired" else 10)
                checks = optional(DISCOVERY_CHECK, oldest, discovery != "unknown")
                routes = optional(DISCOVERY_COUNT, samples["discovery_unavailable"], discovery != "unknown")
                copies = optional("outpost_complete_generations", samples["complete_generations"], inventory)
                damage = optional("outpost_damaged_local_generations", damaged, inventory)
                space = optional("outpost_space_free_bytes", samples["space_free_bytes"], samples["space_free_bytes_known"])
                verified = observed - samples["copy_lag_seconds"]
                audit = samples["external_audit_state"]
                audit_known = "" if audit == "missing" else (
                    f"outpost_external_audit_result_known{{{target}}} 1 {observed * 1000}\n"
                )
                expires = observed - 1 if audit == "expired" else observed + 60
                return (
                    f"outpost_expected_telemetry_max_age_seconds{{{scope}}} {TELEMETRY_MAX_AGE}\n"
                    f"outpost_report_observed_timestamp_seconds{{{scope}}} {observed} {observed * 1000}\n"
                    f"outpost_inventory_available{{{scope}}} {inventory} {observed * 1000}\n"
                    f"outpost_expected_local_complete_generations_minimum{{{scope}}} {COMPLETE_MINIMUM}\n"
                    f"{copies}"
                    f"outpost_expected_rpo_seconds{{{scope}}} {RPO_SECONDS}\n"
                    f"{snapshot}"
                    f"outpost_expected_peer_discovery_max_age_seconds{{{scope}}} {DISCOVERY_MAX_AGE}\n"
                    f"{checks}{routes}"
                    f"outpost_jobs_queued{{{scope}}} 0 {observed * 1000}\n"
                    f"outpost_jobs_running{{{scope}}} 0 {observed * 1000}\n"
                    f"outpost_jobs_retry_wait{{{scope}}} 0 {observed * 1000}\n"
                    f"outpost_expected_free_bytes{{{scope}}} {SPACE_MINIMUM}\n"
                    f"{space}"
                    f"outpost_expected_copy_max_age_seconds{{{replica}}} {VERIFICATION_SECONDS}\n"
                    f"outpost_copy_verified_timestamp_seconds{{{replica}}} {verified} {observed * 1000}\n"
                    f"outpost_copy_verified_timestamp_seconds_known{{{replica}}} 1 {observed * 1000}\n"
                    f"outpost_expected_external_audit{{{target}}} 1\n"
                    f"outpost_external_audit_result{{{target}}} {samples['external_audit_result']} {observed * 1000}\n"
                    f"{audit_known}"
                    f"outpost_external_audit_expires_timestamp_seconds{{{target}}} {expires} {observed * 1000}\n"
                    f"outpost_external_audit_expires_timestamp_seconds_known{{{target}}} 1 {observed * 1000}\n"
                    f"outpost_jobs_blocked{{{scope}}} {blocked} {observed * 1000}\n"
                    f"{damage}"
                )
            scope = f'outpost_monitor="{MONITOR}"'
            self.watchdog_scrapes += 1
            metrics = f"outpost_expected_monitor_max_age_seconds{{{scope}}} {WATCHDOG_MAX_AGE}\n"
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
                *PRIMARY_TRANSITIONS,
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
        if alert in PRIMARY_TRANSITIONS:
            expected_target = PRIMARY_TRANSITIONS[alert][3]
        if labels.get("outpost_target") != expected_target:
            return False
        if alert in OBSERVATION_ALERTS:
            expected_labels = {"alertname": alert, "outpost_monitor": MONITOR, "outpost_node": "node",
                               "outpost_domain": "domain", "severity": "warning"}
            alerts = message.get("alerts")
            if (labels != expected_labels or not isinstance(alerts, list) or len(alerts) != 1
                    or not isinstance(alerts[0], dict)
                    or alerts[0].get("labels") != expected_labels or alerts[0].get("status") != phase):
                return False
        with self.lock:
            if alert in PRIMARY_TRANSITIONS:
                if self.report is None:
                    return False
                observed, blocked, damaged, samples = self.report
                sample, fault, _, _ = PRIMARY_TRANSITIONS[alert]
                expected_value = fault if phase == "firing" else HEALTHY_SAMPLES[sample]
                previous = [status for name, status in self.events if name == alert]
                if (previous != ([] if phase == "firing" else ["firing"])
                        or samples[sample] != expected_value
                        or not 0 <= time.time() - observed <= TELEMETRY_MAX_AGE):
                    return False
                if alert in OBSERVATION_ALERTS:
                    # The expected resolution requires a new healthy report.
                    # Losing telemetry, inventory or a different signal cannot clear this drill.
                    if self.replay_report or blocked or damaged or samples != {**HEALTHY_SAMPLES, sample: expected_value}:
                        return False
                    if phase == "firing":
                        self.observation_firings[alert] = observed
                    elif alert not in self.observation_firings or observed <= self.observation_firings[alert]:
                        return False
                if alert == AUDIT_UNKNOWN_ALERT:
                    # A lost report or a new, known failure can also clear
                    # Unknown. Neither is the successful recovery under test.
                    if self.replay_report or samples["external_audit_result"] != 1:
                        return False
                    if phase == "firing":
                        self.audit_unknown_fired_at = observed
                    elif self.audit_unknown_fired_at is None or observed <= self.audit_unknown_fired_at:
                        return False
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
            if path == "/watchdog":
                previous = [status for name, status in self.events if name == alert]
                if previous != ([] if phase == "firing" else ["firing"]) or self.last_heartbeat is None:
                    return False
                age = time.time() - self.last_heartbeat
                if age < 0 or (age > WATCHDOG_MAX_AGE) != (phase == "firing"):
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


def primary_snapshot_or_discovery(port, sample, value, after, scope, report, fresh):
    """Compare the original scrape with the evaluator's independent recording rule."""
    fields = {}
    if sample == "snapshot_state":
        if value not in ("known", "unknown", "missing"):
            return False
        limit, seconds = "outpost_expected_rpo_seconds", RPO_SECONDS
        fields["outpost_inventory_available"] = 1
        fields["outpost_complete_generations"] = COMPLETE_MINIMUM
        fields["outpost_complete_generations_known"] = 1
        fields[SNAPSHOT + "_known"] = None if value == "missing" else int(value == "known")
        lag = HEALTHY_SAMPLES["snapshot_lag_seconds"]
        fields[SNAPSHOT] = f"({report} - {lag})" if value == "known" else None
        record = f"outpost:local_complete_snapshot_age_seconds{{{scope}}}"
        unknown = value != "known"
        confirmed = f"(({record} >= {lag}) <= bool {lag + TELEMETRY_MAX_AGE})"
    else:
        state = value if sample == "discovery_state" else "known"
        count = value if sample == "discovery_unavailable" else 0
        if state not in ("known", "unknown", "expired") or type(count) is not int or not 0 <= count <= 128:
            return False
        limit, seconds = "outpost_expected_peer_discovery_max_age_seconds", DISCOVERY_MAX_AGE
        for phase in ("queued", "running", "retry_wait", "blocked"):
            fields["outpost_jobs_" + phase] = 0
        lag = DISCOVERY_MAX_AGE + 1 if state == "expired" else 10
        fields[DISCOVERY_COUNT] = None if state == "unknown" else count
        fields[DISCOVERY_CHECK] = None if state == "unknown" else f"({report} - {lag})"
        fields[DISCOVERY_COUNT + "_known"] = fields[DISCOVERY_CHECK + "_known"] = int(state != "unknown")
        record = f"outpost:peer_discovery_observed_unavailable_routes{{{scope}}}"
        unknown = state != "known"
        confirmed = f"({record} == bool {count})"

    query = f"({report} > bool 0) and ({fresh}) and ({limit}{{{scope}}} == {seconds})"
    for name, expected in fields.items():
        field = f"{name}{{{scope}}}"
        if expected is None:
            # A prior value can remain in lookback after a field disappears.
            query += f" unless (timestamp({field}) >= {report})"
        else:
            query += f" and ({field} == {expected}) and (timestamp({field}) == {report})"
    if not matches_sample(primary_query(port, query), 1, None):
        return False
    if unknown:
        return primary_query(port, record) == []
    current = (f"{confirmed} and (timestamp({record}) > {after}) "
               f"and ((time() - timestamp({record}) >= 0) <= {TELEMETRY_MAX_AGE})")
    return matches_sample(primary_query(port, current), 1, None)


def primary_fresh_observation(port, sample, value, after=0):
    scope = 'outpost_node="node",outpost_domain="domain"'
    report = f"outpost_report_observed_timestamp_seconds{{{scope}}}"
    fresh = (
        f"({report} > {after}) and (timestamp({report}) == {report}) "
        f"and ((time() - {report} >= 0) <= {TELEMETRY_MAX_AGE}) "
        'and on (job, instance) (up{job="fixture"} == 1)'
    )
    if sample in ("snapshot_state", "discovery_state", "discovery_unavailable"):
        return primary_snapshot_or_discovery(port, sample, value, after, scope, report, fresh)
    if sample == "external_audit_state":
        if value not in ("known", "missing", "expired"):
            return False
        target = f'{{{scope},outpost_target="{AUDIT_TARGET}"}}'
        result = f"outpost_external_audit_result{target}"
        known = f"outpost_external_audit_result_known{target}"
        expires = f"outpost_external_audit_expires_timestamp_seconds{target}"
        expires_known = f"outpost_external_audit_expires_timestamp_seconds_known{target}"
        lifetime = -1 if value == "expired" else 60
        query = (
            f"({result} == 1) and (outpost_expected_external_audit{target} == 1) "
            f"and ({expires_known} == 1) "
            f"and ({expires} - ignoring (outpost_target) group_left {report} == {lifetime}) "
            f"and ignoring (outpost_target) ({fresh})"
        )
        for field in (result, expires, expires_known):
            query += f" and (timestamp({field}) == ignoring (outpost_target) group_left {report})"
        if value == "missing":
            # A previous explicitly timestamped marker may stay in lookback.
            query += f" unless (timestamp({known}) >= ignoring (outpost_target) group_left {report})"
        else:
            query += f" and ({known} == 1) and (timestamp({known}) == ignoring (outpost_target) group_left {report})"
        if value == "known":
            # A scrape may already be ahead of the evaluator. Both readings
            # must be fresh and newer than the switch back to healthy input.
            current = f"outpost:external_audit_observed_result{target}"
            query += (
                f" and ({current} == 1) and (timestamp({current}) > {after})"
                f" and ((time() - timestamp({current}) >= 0) <= {TELEMETRY_MAX_AGE})"
            )
        return matches_sample(primary_query(port, query), 1, AUDIT_TARGET)

    if sample == "copy_lag_seconds":
        replica = f'{{{scope},outpost_target="{REPLICA_TARGET}"}}'
        verified = f"outpost_copy_verified_timestamp_seconds{replica}"
        known = f"outpost_copy_verified_timestamp_seconds_known{replica}"
        query = (
            f"({report} - ignoring (outpost_target) group_right {verified}) "
            f"and (outpost_expected_copy_max_age_seconds{replica} == {VERIFICATION_SECONDS}) "
            f"and ({known} == 1) "
            f"and (timestamp({verified}) == ignoring (outpost_target) group_left {report}) "
            f"and (timestamp({known}) == ignoring (outpost_target) group_left {report}) "
            f"and ignoring (outpost_target) ({fresh})"
        )
        return matches_sample(primary_query(port, query), value, REPLICA_TARGET)

    flag = f"outpost_{sample}{{{scope}}}"
    query = f"{flag} and (timestamp({flag}) == {report}) and ({fresh})"
    if sample == "inventory_available":
        metrics = ("outpost_complete_generations", "outpost_damaged_local_generations", SNAPSHOT)
    else:
        metrics = ("outpost_space_free_bytes",)
    for metric in metrics:
        known = f"{metric}_known{{{scope}}}"
        measurement = f"{metric}{{{scope}}}"
        query += f" and ({known} == {value}) and (timestamp({known}) == {report})"
        if value:
            query += f" and (timestamp({measurement}) == {report})"
        else:
            # Prometheus may still return explicitly timestamped older data.
            query += f" unless (timestamp({measurement}) >= {report})"
    return matches_sample(primary_query(port, query), value, None)


def check_primary_alert(fixture, port, alert, sample, fault, changed, target=None):
    # The space rule need not preserve scrape labels. Check ALERTS independently
    # from the raw sample, whose scrape must still be healthy.
    active = (
        f'ALERTS{{alertname="{alert}",alertstate="firing",'
        'outpost_node="node",outpost_domain="domain"}'
    )

    def observed(value, after=0):
        if alert in PRIMARY_TRANSITIONS:
            return primary_fresh_observation(port, sample, value, after=after)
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
            return time.time() if alert in (AUDIT_UNKNOWN_ALERT, *OBSERVATION_ALERTS) else 0

    with fixture.lock:
        healthy = fixture.samples[sample]
    wait_for(lambda: observed(healthy) and primary_query(port, active) == [], f"{alert} baseline missing")
    transition(fault, 0, 0)
    if alert == DISCOVERY_FAILED_ALERT:
        pending = active.replace('alertstate="firing"', 'alertstate="pending"')
        wait_for(
            lambda: observed(fault) and matches_sample(primary_query(port, pending), 1, None)
            and fixture.count(alert, "firing") == 0,
            f"{alert} was not pending before delivery",
        )
    wait_for(
        lambda: observed(fault) and matches_sample(primary_query(port, active), 1, target)
        and fixture.count(alert, "firing") == 1,
        f"{alert} was not active and delivered",
        seconds=24 + DISCOVERY_HOLD if alert == DISCOVERY_FAILED_ALERT else 24,
    )
    transition(changed, 1, 0)
    wait_for(lambda: observed(changed), f"evaluator did not observe {sample}={changed}")
    heartbeat = "OutpostMonitorHeartbeat"
    before = fixture.count(heartbeat, "firing")
    if alert in PRIMARY_TRANSITIONS:
        with fixture.lock:
            first_report = fixture.report[0]
            event_offset = len(fixture.events)
    quiet_until = time.monotonic() + 4

    def quiet():
        if alert in PRIMARY_TRANSITIONS:
            with fixture.lock:
                if fixture.rejected_callbacks or any(name != heartbeat for name, _ in fixture.events[event_offset:]):
                    raise AssertionError(f"unexpected notification while {alert} was active")
            if not observed(changed) or not matches_sample(primary_query(port, active), 1, target):
                raise AssertionError(f"{alert} lost its fresh observation during the quiet interval")
            return (time.monotonic() >= quiet_until and fixture.count(heartbeat, "firing") > before
                    and primary_fresh_observation(port, sample, changed, after=first_report))
        return (time.monotonic() >= quiet_until and fixture.count(heartbeat, "firing") > before
                and observed(changed) and matches_sample(primary_query(port, active), 1, target))

    wait_for(quiet, f"{alert} did not remain active during the quiet interval")
    recovery_started = transition(healthy, 1, 0)
    wait_for(
        lambda: observed(healthy, after=recovery_started) and primary_query(port, active) == []
        and fixture.count(alert, "resolved") == 1,
        f"{alert} did not resolve after recovery",
    )


def check_watchdog(fixture, port, halt, restart):
    """Prove that the evaluator remains live while the primary notifier is stopped."""
    alert = "OutpostMonitoringDeliveryMissing"
    beat = "OutpostMonitorHeartbeat"
    active = f'ALERTS{{alertname="{alert}",alertstate="firing",outpost_monitor="{MONITOR}"}}'
    observed = (
        f'outpost_monitor_heartbeat_received_timestamp_seconds{{outpost_monitor="{MONITOR}"}} '
        'and on (job, instance) (up{job="fixture"} == 1)'
    )

    def state():
        with fixture.lock:
            return (fixture.events.count((alert, "firing")), fixture.events.count((alert, "resolved")),
                    fixture.events.count((beat, "firing")), fixture.last_heartbeat, fixture.watchdog_scrapes)

    def fresh_after(previous):
        result = primary_query(port, observed)
        try:
            value = float(result[0]["value"][1])
        except (ValueError, KeyError, TypeError, IndexError, OverflowError):
            return False
        return (value.is_integer() and matches_sample(result, value, None) and value > previous
                and 0 <= time.time() - value <= WATCHDOG_MAX_AGE
                and primary_query(port, active) == [])

    wait_for(lambda: fresh_after(0), "watchdog did not observe a healthy route")
    if state()[:2] != (0, 0):
        raise AssertionError("watchdog fired before the outage")
    halt()
    wait_for(lambda: state()[0] == 1, "independent route missed the notifier outage")
    fired, resolved, beats, last, _ = state()
    if (fired, resolved) != (1, 0) or not last or time.time() - last <= WATCHDOG_MAX_AGE:
        raise AssertionError("watchdog notification without a stale heartbeat")

    def still_active():
        if state()[:4] != (1, 0, beats, last):
            raise AssertionError("unexpected heartbeat or watchdog transition during the outage")
        return (matches_sample(primary_query(port, observed), last, None)
                and matches_sample(primary_query(port, active), 1, None))

    wait_for(still_active, "watchdog alert not active at the independent evaluator")
    scrapes = state()[4]
    start = time.monotonic_ns()

    def quiet_interval():
        if not still_active():
            raise AssertionError("independent evaluator lost the watchdog alert during the outage")
        return time.monotonic_ns() - start >= 4_000_000_000 and state()[4] >= scrapes + 2

    wait_for(quiet_interval, "watchdog did not remain active across new scrapes")
    elapsed = (time.monotonic_ns() - start) // 1_000_000
    quiet = state()
    if quiet[:4] != (1, 0, beats, last):
        raise AssertionError("watchdog changed before the primary notifier restarted")
    restart()
    wait_for(lambda: state()[1] == 1 and fresh_after(last), "independent route missed fresh recovery")
    fired, resolved, returned, restored, _ = state()
    if (fired, resolved) != (1, 1) or returned <= beats or restored <= last:
        raise AssertionError("watchdog recovery without a new heartbeat")
    return {"watchdogQuietMillis": elapsed, "watchdogQuietScrapes": quiet[4] - scrapes,
            "watchdogHeartbeatReceiptsAfterRestart": returned - beats}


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
            for alert, inputs in PRIMARY_TRANSITIONS.items():
                check_primary_alert(fixture, primary_prom, alert, *inputs)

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

            watchdog = check_watchdog(fixture, watch_prom, lambda: stop(primary), primary_notifier)
            if fixture.count(missing, "firing") != 1 or fixture.count(missing, "resolved") != 1:
                raise AssertionError("fresh reports did not stay quiet after recovery")
            if fixture.count(corrupt, "firing") != 1 or fixture.count(corrupt, "resolved") != 1:
                raise AssertionError("local corruption did not stay quiet after recovery")
            for alert in (low, audit, COMPLETE_ALERT, RPO_ALERT, *PRIMARY_TRANSITIONS):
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
                "externalAuditUnknownFiring": fixture.count(AUDIT_UNKNOWN_ALERT, "firing"),
                "externalAuditUnknownResolved": fixture.count(AUDIT_UNKNOWN_ALERT, "resolved"),
                "blockedFiring": fixture.count(blocked, "firing"),
                "blockedResolved": fixture.count(blocked, "resolved"),
                "localCorruptionFiring": fixture.count(corrupt, "firing"),
                "localCorruptionResolved": fixture.count(corrupt, "resolved"),
                "localCompleteCopyMissingFiring": fixture.count(COMPLETE_ALERT, "firing"),
                "localCompleteCopyMissingResolved": fixture.count(COMPLETE_ALERT, "resolved"),
                "localRPOExceededFiring": fixture.count(RPO_ALERT, "firing"),
                "localRPOExceededResolved": fixture.count(RPO_ALERT, "resolved"),
                "localRPOUnknownFiring": fixture.count(RPO_UNKNOWN_ALERT, "firing"),
                "localRPOUnknownResolved": fixture.count(RPO_UNKNOWN_ALERT, "resolved"),
                "peerDiscoveryFailedFiring": fixture.count(DISCOVERY_FAILED_ALERT, "firing"),
                "peerDiscoveryFailedResolved": fixture.count(DISCOVERY_FAILED_ALERT, "resolved"),
                "peerDiscoveryUnknownFiring": fixture.count(DISCOVERY_UNKNOWN_ALERT, "firing"),
                "peerDiscoveryUnknownResolved": fixture.count(DISCOVERY_UNKNOWN_ALERT, "resolved"),
                "inventoryUnknownFiring": fixture.count(INVENTORY_ALERT, "firing"),
                "inventoryUnknownResolved": fixture.count(INVENTORY_ALERT, "resolved"),
                "spaceUnknownFiring": fixture.count(SPACE_UNKNOWN_ALERT, "firing"),
                "spaceUnknownResolved": fixture.count(SPACE_UNKNOWN_ALERT, "resolved"),
                "replicaVerificationOverdueFiring": fixture.count(VERIFICATION_ALERT, "firing"),
                "replicaVerificationOverdueResolved": fixture.count(VERIFICATION_ALERT, "resolved"),
                "telemetryMissingFiring": fixture.count(missing, "firing"),
                "telemetryMissingResolved": fixture.count(missing, "resolved"),
                "telemetryReplayedScrapes": replayed_scrapes,
                "telemetryReplayedScrapesAfterFiring": replayed_scrapes - scrapes_at_firing,
                "telemetryReplayObservedTimestampSeconds": observed,
                "heartbeatReceiptsAfterReplayFiring": heartbeats_after_firing,
                **watchdog,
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
