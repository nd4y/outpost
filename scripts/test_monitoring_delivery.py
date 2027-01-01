#!/usr/bin/env python3
"""Check synthetic monitoring samples and notification admission without a server."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("delivery_checks", Path(__file__).with_name("check-monitoring-delivery.py"))
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)

NOW = 1_800_000_000
SCOPE = 'outpost_node="node",outpost_domain="domain"'
REPLICA = SCOPE + ',outpost_target="replica"'
OVERDUE = "OutpostReplicaVerificationOverdue"
AUDIT = SCOPE + ',outpost_target="external"'
AUDIT_UNKNOWN = "OutpostExternalAuditUnknown"
# Alert, source reading, healthy, first fault, continued fault.
PRIMARY = (
    ("OutpostInventoryUnknown", "inventory_available", 1, 0, 0),
    ("OutpostSpaceUnknown", "space_free_bytes_known", 1, 0, 0),
    (OVERDUE, "copy_lag_seconds", 10, 240, 360),
)


def notification(alert, phase):
    labels = {"alertname": alert, "outpost_monitor": "synthetic-primary",
              "outpost_node": "node", "outpost_domain": "domain"}
    if alert == OVERDUE:
        labels["outpost_target"] = "replica"
    elif alert == AUDIT_UNKNOWN:
        labels["outpost_target"] = "external"
    return {"commonLabels": labels, "status": phase}


class MonitoringDeliveryTests(unittest.TestCase):
    def assert_primary_metrics(self, fixture, now):
        inventory = fixture.samples["inventory_available"]
        space_known = fixture.samples["space_free_bytes_known"]
        lag = fixture.samples["copy_lag_seconds"]
        lines = fixture.metrics("/primary-metrics").splitlines()

        def sample(name, value, labels=SCOPE, timestamped=True):
            prefix = "outpost_" + name + "{"
            expected = [] if value is None else [
                prefix + labels + "} " + str(value) + (f" {now * 1000}" if timestamped else "")
            ]
            self.assertEqual([line for line in lines if line.startswith(prefix)], expected)

        sample("report_observed_timestamp_seconds", now)
        sample("inventory_available", inventory)
        sample("space_free_bytes_known", space_known)
        sample("space_free_bytes", checks.SPACE_MINIMUM if space_known else None)
        for metric, value in (("complete_generations", checks.COMPLETE_MINIMUM),
                              ("damaged_local_generations", 0),
                              ("latest_complete_snapshot_timestamp_seconds", now - 10)):
            sample(metric, value if inventory else None)
            sample(metric + "_known", inventory)
        sample("expected_copy_max_age_seconds", 120, REPLICA, timestamped=False)
        sample("copy_verified_timestamp_seconds", now - lag, REPLICA)
        sample("copy_verified_timestamp_seconds_known", 1, REPLICA)

    def test_primary_unknown_inputs_and_replica_delivery(self):
        for alert, key, healthy, fault, changed in PRIMARY:
            with self.subTest(alert=alert), mock.patch.object(checks, "time") as clock:
                clock.time.return_value = NOW
                fixture = checks.Fixture()
                firing = notification(alert, "firing")
                resolved = notification(alert, "resolved")
                self.assertFalse(fixture.receive("/primary", firing))
                target = "replica" if alert == OVERDUE else None
                self.assertEqual(checks.PRIMARY_TRANSITIONS[alert], (key, fault, changed, target))
                self.assertEqual(fixture.samples[key], healthy)
                self.assert_primary_metrics(fixture, NOW)
                self.assertFalse(fixture.receive("/primary", resolved))

                fixture.samples[key] = changed if alert == OVERDUE else 2
                clock.time.return_value += 1
                fixture.metrics("/primary-metrics")
                self.assertFalse(fixture.receive("/primary", firing))
                fixture.samples[key] = fault
                self.assertFalse(fixture.receive("/primary", firing))
                clock.time.return_value += 1
                self.assert_primary_metrics(fixture, clock.time.return_value)
                self.assertTrue(fixture.receive("/primary", firing))
                self.assertFalse(fixture.receive("/primary", firing))
                fixture.samples[key] = changed
                clock.time.return_value += 1
                self.assert_primary_metrics(fixture, clock.time.return_value)
                fixture.samples[key] = healthy
                # A changed input is not a scrape. Replaying the fault cannot clear it either.
                fixture.replay_report = True
                clock.time.return_value += 1
                fixture.metrics("/primary-metrics")
                self.assertFalse(fixture.receive("/primary", resolved))
                fixture.replay_report = False
                self.assert_primary_metrics(fixture, clock.time.return_value)
                self.assertTrue(fixture.receive("/primary", resolved))
                self.assertFalse(fixture.receive("/primary", resolved))
                self.assertEqual(fixture.events, [(alert, "firing"), (alert, "resolved")])

    def test_primary_delivery_rejects_wrong_scope_and_target(self):
        for alert, key, healthy, fault, _ in PRIMARY:
            with self.subTest(alert=alert), mock.patch.object(checks, "time") as clock:
                clock.time.return_value = NOW
                fixture = checks.Fixture()
                for phase, value in (("firing", fault), ("resolved", healthy)):
                    clock.time.return_value += 1
                    fixture.samples[key] = value
                    fixture.metrics("/primary-metrics")
                    valid = notification(alert, phase)
                    before = fixture.events.copy()
                    self.assertFalse(fixture.receive("/watchdog", valid))
                    for field in ("outpost_monitor", "outpost_node", "outpost_domain", "outpost_target"):
                        invalid = notification(alert, phase)
                        invalid["commonLabels"][field] = "external"
                        self.assertFalse(fixture.receive("/primary", invalid), field)
                    if alert == OVERDUE:
                        missing = notification(alert, phase)
                        del missing["commonLabels"]["outpost_target"]
                        self.assertFalse(fixture.receive("/primary", missing))
                    self.assertEqual(fixture.events, before)
                    self.assertTrue(fixture.receive("/primary", valid))

    def test_primary_delivery_requires_fresh_observations(self):
        for alert, key, healthy, fault, _ in PRIMARY:
            with self.subTest(alert=alert), mock.patch.object(checks, "time") as clock:
                clock.time.return_value = NOW
                fixture = checks.Fixture()
                for phase, value in (("firing", fault), ("resolved", healthy)):
                    clock.time.return_value = NOW if phase == "firing" else NOW + 60
                    fixture.samples[key] = value
                    fixture.metrics("/primary-metrics")
                    message = notification(alert, phase)
                    observed = clock.time.return_value
                    before = fixture.events.copy()
                    for age in (-1, checks.TELEMETRY_MAX_AGE + 1):
                        clock.time.return_value = observed + age
                        self.assertFalse(fixture.receive("/primary", message), age)
                    self.assertEqual(fixture.events, before)
                    clock.time.return_value = observed + checks.TELEMETRY_MAX_AGE
                    self.assertTrue(fixture.receive("/primary", message))

    def assert_audit_metrics(self, fixture, observed, state):
        lines = fixture.metrics("/primary-metrics").splitlines()
        stamp = observed * 1000
        self.assertIn(f"outpost_report_observed_timestamp_seconds{{{SCOPE}}} {observed} {stamp}", lines)
        expiry = observed - 1 if state == "expired" else observed + 60
        expected = [
            f"outpost_expected_external_audit{{{AUDIT}}} 1",
            f"outpost_external_audit_result{{{AUDIT}}} 1 {stamp}",
            f"outpost_external_audit_expires_timestamp_seconds{{{AUDIT}}} {expiry} {stamp}",
            f"outpost_external_audit_expires_timestamp_seconds_known{{{AUDIT}}} 1 {stamp}",
        ]
        if state != "missing":
            expected.append(f"outpost_external_audit_result_known{{{AUDIT}}} 1 {stamp}")
        prefixes = ("outpost_expected_external_audit", "outpost_external_audit_")
        self.assertCountEqual([line for line in lines if line.startswith(prefixes)], expected)

    def test_external_audit_unknown_requires_observed_missing_then_fresh_success(self):
        self.assertEqual(checks.PRIMARY_TRANSITIONS[AUDIT_UNKNOWN],
                         ("external_audit_state", "missing", "expired", "external"))
        fixture = checks.Fixture()
        firing, resolved = (notification(AUDIT_UNKNOWN, phase) for phase in ("firing", "resolved"))
        with mock.patch.object(checks, "time") as clock:
            clock.time.return_value = NOW
            self.assertEqual(fixture.samples["external_audit_state"], "known")
            self.assertFalse(fixture.receive("/primary", firing))
            self.assert_audit_metrics(fixture, NOW, "known")
            self.assertFalse(fixture.receive("/primary", resolved))
            fixture.samples["external_audit_state"] = "missing"
            self.assertFalse(fixture.receive("/primary", firing))
            clock.time.return_value += 1
            self.assert_audit_metrics(fixture, NOW + 1, "missing")
            self.assertTrue(fixture.receive("/primary", firing))
            self.assertFalse(fixture.receive("/primary", firing))
            self.assertFalse(fixture.receive("/primary", resolved))
            # The known marker returns, but expiry keeps the same alert active.
            fixture.samples["external_audit_state"] = "expired"
            clock.time.return_value += 1
            self.assert_audit_metrics(fixture, NOW + 2, "expired")
            self.assertFalse(fixture.receive("/primary", firing))
            self.assertFalse(fixture.receive("/primary", resolved))
            fixture.samples["external_audit_state"] = "known"
            self.assertFalse(fixture.receive("/primary", resolved))
            clock.time.return_value += 1
            self.assert_audit_metrics(fixture, NOW + 3, "known")
            self.assertTrue(fixture.receive("/primary", resolved))
            self.assertFalse(fixture.receive("/primary", resolved))
            self.assertEqual(fixture.events, [(AUDIT_UNKNOWN, "firing"), (AUDIT_UNKNOWN, "resolved")])

    def test_external_audit_unknown_rejects_wrong_target_stale_or_replayed_report(self):
        fixture = checks.Fixture()
        with mock.patch.object(checks, "time") as clock:
            for phase, state, observed in (("firing", "missing", NOW), ("resolved", "known", NOW + 60)):
                with self.subTest(phase=phase):
                    clock.time.return_value = observed
                    fixture.samples["external_audit_state"] = state
                    self.assert_audit_metrics(fixture, observed, state)
                    valid = notification(AUDIT_UNKNOWN, phase)
                    before = fixture.events.copy()
                    self.assertFalse(fixture.receive("/watchdog", valid))
                    for field in ("outpost_monitor", "outpost_node", "outpost_domain", "outpost_target"):
                        invalid = notification(AUDIT_UNKNOWN, phase)
                        invalid["commonLabels"][field] = "replica"
                        self.assertFalse(fixture.receive("/primary", invalid), field)
                        del invalid["commonLabels"][field]
                        self.assertFalse(fixture.receive("/primary", invalid), field)
                    for age in (-1, checks.TELEMETRY_MAX_AGE + 1):
                        clock.time.return_value = observed + age
                        self.assertFalse(fixture.receive("/primary", valid), age)
                    clock.time.return_value = observed + 1
                    fixture.replay_report = True
                    self.assert_audit_metrics(fixture, observed, state)
                    self.assertFalse(fixture.receive("/primary", valid))
                    self.assertEqual(fixture.events, before)
                    fixture.replay_report = False
                    self.assert_audit_metrics(fixture, observed + 1, state)
                    clock.time.return_value += checks.TELEMETRY_MAX_AGE
                    self.assertTrue(fixture.receive("/primary", valid))

    def test_external_audit_unknown_rejects_false_recovery(self):
        fixture = checks.Fixture()
        firing, resolved = (notification(AUDIT_UNKNOWN, phase) for phase in ("firing", "resolved"))
        with mock.patch.object(checks, "time") as clock:
            clock.time.return_value = NOW - 1
            fixture.samples["external_audit_state"] = "missing"
            fixture.samples["external_audit_result"] = 2
            fixture.metrics("/primary-metrics")
            self.assertFalse(fixture.receive("/primary", firing))
            clock.time.return_value = NOW
            fixture.samples["external_audit_result"] = 1
            fixture.metrics("/primary-metrics")
            self.assertTrue(fixture.receive("/primary", firing))
            fixture.samples["external_audit_state"] = "known"
            # A success with an earlier or identical observation time cannot clear this alert.
            for observed in (NOW - 1, NOW):
                clock.time.return_value = observed
                self.assert_audit_metrics(fixture, observed, "known")
                clock.time.return_value = NOW + 1
                self.assertFalse(fixture.receive("/primary", resolved))
            for code in (0, 2, 3, 4, 5):
                clock.time.return_value += 1
                fixture.samples["external_audit_result"] = code
                fixture.metrics("/primary-metrics")
                fixture.samples["external_audit_result"] = 1
                self.assertFalse(fixture.receive("/primary", resolved), code)
            self.assertEqual(fixture.events, [(AUDIT_UNKNOWN, "firing")])
            clock.time.return_value += 1
            self.assert_audit_metrics(fixture, clock.time.return_value, "known")
            self.assertTrue(fixture.receive("/primary", resolved))

    def test_watchdog_delivery_requires_observed_heartbeat_age(self):
        alert = "OutpostMonitoringDeliveryMissing"
        beat = notification("OutpostMonitorHeartbeat", "firing")
        start, end = (notification(alert, phase) for phase in ("firing", "resolved"))
        fixture = checks.Fixture()
        with mock.patch.object(checks, "time") as clock:
            clock.time.return_value = NOW
            self.assertFalse(fixture.receive("/watchdog", start))
            self.assertTrue(fixture.receive("/heartbeat", beat))
            for age in (-1, 0, checks.WATCHDOG_MAX_AGE):
                clock.time.return_value = NOW + age
                self.assertFalse(fixture.receive("/watchdog", start))
                self.assertFalse(fixture.receive("/watchdog", end))
            clock.time.return_value = NOW + checks.WATCHDOG_MAX_AGE + 1
            self.assertTrue(fixture.receive("/watchdog", start))
            self.assertFalse(fixture.receive("/watchdog", start))
            self.assertFalse(fixture.receive("/watchdog", end))
            self.assertTrue(fixture.receive("/heartbeat", beat))
            self.assertTrue(fixture.receive("/watchdog", end))
            self.assertFalse(fixture.receive("/watchdog", end))
            self.assertEqual(fixture.count(alert, "firing"), 1)
            self.assertEqual(fixture.count(alert, "resolved"), 1)

    def simulate_watchdog(self, fault=None):
        fixture = checks.Fixture()
        alert = "OutpostMonitoringDeliveryMissing"
        beat = notification("OutpostMonitorHeartbeat", "firing")
        elapsed = 0
        stopped = False
        restored = False

        def halt():
            nonlocal stopped, elapsed
            stopped = True
            elapsed = checks.WATCHDOG_MAX_AGE + 1
            self.assertTrue(fixture.receive("/watchdog", notification(alert, "firing")))

        def tick(delay):
            nonlocal elapsed
            self.assertGreater(delay, 0)
            elapsed += 1
            if stopped and not restored:
                if fault != "no-scrapes":
                    fixture.metrics("/watchdog-metrics")
                if fault == "heartbeat-returned":
                    fixture.receive("/heartbeat", beat)
                if fault == "duplicate":
                    fixture.events.append((alert, "firing"))

        def restart():
            nonlocal restored
            restored = True
            if fault != "no-recovery":
                self.assertTrue(fixture.receive("/heartbeat", beat))
                self.assertTrue(fixture.receive("/watchdog", notification(alert, "resolved")))

        def query(port, expression):
            self.assertEqual(port, 123)
            if expression.startswith("ALERTS"):
                self.assertIn(alert, expression)
                if not stopped or restored or (fault == "lost-alert" and fixture.watchdog_scrapes):
                    return []
                value = 1
            else:
                self.assertIn("outpost_monitor_heartbeat_received_timestamp_seconds", expression)
                self.assertIn('up{job="fixture"} == 1', expression)
                value = NOW if restored and fault == "stale-evaluator" else fixture.last_heartbeat
            return [{"metric": {"outpost_monitor": checks.MONITOR}, "value": [NOW + elapsed, str(value)]}]

        with mock.patch.object(checks, "time") as clock, mock.patch.object(checks, "primary_query", query):
            clock.time.side_effect = lambda: NOW + elapsed
            clock.monotonic.side_effect = lambda: elapsed
            clock.monotonic_ns.side_effect = lambda: elapsed * 1_000_000_000
            clock.sleep.side_effect = tick
            self.assertTrue(fixture.receive("/heartbeat", beat))
            return checks.check_watchdog(fixture, 123, halt, restart)

    def test_watchdog_stays_quiet_until_fresh_recovery(self):
        self.assertEqual(self.simulate_watchdog(), {
            "watchdogQuietMillis": 4000, "watchdogQuietScrapes": 4,
            "watchdogHeartbeatReceiptsAfterRestart": 1,
        })
        for fault, reason in (
            ("duplicate", "unexpected heartbeat or watchdog transition"),
            ("heartbeat-returned", "unexpected heartbeat or watchdog transition"),
            ("lost-alert", "independent evaluator lost"),
            ("no-scrapes", "watchdog did not remain active"),
            ("no-recovery", "independent route missed fresh recovery"),
            ("stale-evaluator", "independent route missed fresh recovery"),
        ):
            with self.subTest(fault=fault), self.assertRaisesRegex(AssertionError, reason):
                self.simulate_watchdog(fault)


if __name__ == "__main__":
    unittest.main()
