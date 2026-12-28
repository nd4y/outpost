#!/usr/bin/env python3
"""Exercise installation identity checks with synthetic CLI responses, without Docker."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("container_checks", Path(__file__).with_name("check-container.py"))
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)

CURRENT = "a" * 40
PREVIOUS = "b" * 40
DEV = "dev-" + "c" * 64


def version(revision):
    return {"format": "outpost-cli-1", "revision": revision,
            "result": {"revision": revision, "cli": "outpost-cli-1", "fileKit": "outpost-filekit-1"}}


def restore(revision):
    return {"format": "outpost-filekit-1", "revision": revision, "operation": "restore",
            "result": {"io": {}, "size": 19456, "aliases": 1}}


class ContainerVersionTests(unittest.TestCase):
    def test_old_reader_requires_unchanged_replica_and_specific_refusal(self):
        before = {"state.json": (9, 0o600, 17, "digest")}
        report = {"format": "outpost-cli-1", "error": {"code": "UNAVAILABLE", "exitCode": 7}}
        refused = SimpleNamespace(returncode=7, stdout="", stderr=json.dumps(report))
        checks.verify_old_reader_refusal(refused, before, dict(before))
        for changed in ({}, {"state.json": (10, 0o600, 17, "digest")},
                        {"state.json": (9, 0o600, 18, "digest")}, {"state.json": (9, 0o600, 17, "different")}):
            with self.assertRaises(ValueError):
                checks.verify_old_reader_refusal(refused, before, changed)
        for override in ({"returncode": 0}, {"stdout": "partial"}, {"stderr": "{}"},
                         {"stderr": refused.stderr.replace("UNAVAILABLE", "VOLUME_UNAVAILABLE")},
                         {"stderr": refused.stderr.replace("exitCode", "notExitCode")}):
            with self.assertRaises(ValueError):
                checks.verify_old_reader_refusal(SimpleNamespace(**(vars(refused) | override)), before, before)

    def test_native_ci_and_selected_candidate_pairs(self):
        current = {"revision": CURRENT, "sourceDigest": "d" * 64, "architectures": ["amd64", "arm64"]}
        previous = {"revision": PREVIOUS, "sourceDigest": "c" * 64, "architectures": ["arm64"]}
        for revision in (PREVIOUS, DEV):
            checks.verify_upgrade_pair(current, dict(previous, revision=revision), "arm64")
        for change in ({"revision": CURRENT}, {"sourceDigest": current["sourceDigest"]},
                       {"revision": "dev-" + "e" * 64}, {"architectures": ["amd64"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                checks.verify_upgrade_pair(current, {**previous, **change}, "arm64")

    def test_oci_revision_required_for_each_image(self):
        label = "org.opencontainers.image.revision"
        for revision, other in ((CURRENT, DEV), (PREVIOUS, CURRENT), (DEV, CURRENT)):
            checks.verify_image_revision({"Labels": {label: revision}}, revision)
            for labels in (None, {}, {label: other}, {label: "development"}):
                with self.subTest(labels=labels), self.assertRaises(ValueError):
                    checks.verify_image_revision({"Labels": labels}, revision)

    def test_both_version_fields_and_declared_formats(self):
        for revision in (CURRENT, PREVIOUS, DEV):
            reported = version(revision)
            self.assertEqual(checks.outpost_result(json.dumps(reported), revision, "version"), reported["result"])
        for section, key, wrong in (("outer", "revision", "development"), ("outer", "format", "wrong"),
                                    ("result", "revision", PREVIOUS), ("result", "cli", "wrong"),
                                    ("result", "fileKit", "wrong")):
            for missing in (True, False):
                report = version(CURRENT)
                target = report if section == "outer" else report["result"]
                if missing:
                    del target[key]
                else:
                    target[key] = wrong
                with self.subTest(section=section, key=key, missing=missing), self.assertRaises(ValueError):
                    checks.outpost_result(json.dumps(report), CURRENT, "version")

    def test_configuration_revision_cannot_substitute_for_binary_revision(self):
        for expected, other in ((PREVIOUS, CURRENT), (CURRENT, PREVIOUS), (DEV, CURRENT)):
            status = {"format": "outpost-cli-1", "revision": expected, "result": {"configurationRevision": 2}}
            self.assertEqual(checks.outpost_result(json.dumps(status), expected, "worker-status"), status["result"])
            with self.assertRaises(ValueError):
                checks.outpost_result(json.dumps(status), other, "worker-status")
        replica = {"format": "outpost-cli-1", "revision": PREVIOUS, "result": {"generation": "sample"}}
        with self.assertRaises(ValueError):
            checks.outpost_result(json.dumps(replica), CURRENT, "restore-replica")

    def test_kit_requires_selected_restore_report(self):
        valid = restore(CURRENT)
        checks.verify_kit_restore(json.dumps(valid), CURRENT, 19456)
        for key, wrong in (("revision", PREVIOUS), ("operation", "inspect"), ("format", "outpost-cli-1"),
                           ("result", None), ("result", {"size": 19455}), ("result", {"size": 19456.0})):
            for change in ({**valid, key: wrong}, {k: v for k, v in valid.items() if k != key}):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    checks.verify_kit_restore(json.dumps(change), CURRENT, 19456)

    def test_ambiguous_reports_are_rejected(self):
        for payload, verify in ((version(CURRENT), lambda raw: checks.outpost_result(raw, CURRENT, "version")),
                                (restore(CURRENT), lambda raw: checks.verify_kit_restore(raw, CURRENT, 19456))):
            good = json.dumps(payload)
            for raw in ('{"revision":"development",' + good[1:], good + good, "[]", "null"):
                with self.subTest(raw=raw), self.assertRaises(ValueError):
                    verify(raw)

    def test_kit_stage_mounts_and_actual_report(self):
        suite = SimpleNamespace(uid=1000, gid=1000, fixture=Path("fixture"), once=Mock())
        meta = {"version": "fixture-version", "bytes": 19456}
        for persistent, revision in ((False, PREVIOUS), (False, CURRENT), (True, CURRENT)):
            suite.once.return_value = (SimpleNamespace(stdout=json.dumps(restore(revision))), "container")
            checks.Suite.restore_kit(suite, "selected", revision, meta, persistent=persistent)
            args, kwargs = suite.once.call_args
            self.assertEqual(args[0], "selected")
            self.assertEqual(args[1][0], "restore")
            self.assertEqual(kwargs["entrypoint"], "/outpost-kit")
            self.assertEqual(args[1][-1], "/restored/standalone" if persistent else "/tmp/standalone")
            self.assertEqual([dest for _, dest, ro in kwargs["mounts"] if not ro], ["/restored"] if persistent else [])
            with self.assertRaises(ValueError):
                checks.Suite.restore_kit(suite, "selected", "development", meta, persistent=persistent)


if __name__ == "__main__":
    unittest.main()
