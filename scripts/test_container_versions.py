#!/usr/bin/env python3
"""Exercise installation identity checks with synthetic CLI responses, without Docker."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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


def replica_report(generation):
    return {"format": "outpost-cli-1", "revision": CURRENT,
            "result": {"generation": generation, "checkpointMatch": True, "epoch": 1, "sequence": 1,
                       "restored": {"files": 1, "directories": 0, "symlinks": 0, "aliases": 0,
                                    "bytes": 19456, "implicitDirectories": 0}}}


def inspection(image, mounts):
    return {"Image": image, "Mounts": [{"Type": "bind", "Source": str(path), "Destination": dest, "RW": not ro}
                                      for path, dest, ro in mounts]}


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
        suite.inspect = lambda name: inspection("selected", suite.once.call_args.kwargs["mounts"])
        meta = {"version": "fixture-version", "bytes": 19456}
        for persistent, revision in ((False, PREVIOUS), (False, CURRENT), (True, CURRENT)):
            with tempfile.TemporaryDirectory() as work:
                suite.work = Path(work)
                suite.once.return_value = (SimpleNamespace(stdout=json.dumps(restore(revision))), "container")
                checks.Suite.restore_kit(suite, "selected", revision, meta, persistent=persistent)
                args, kwargs = suite.once.call_args
                self.assertEqual(args[0], "selected")
                self.assertEqual(args[1][0], "restore")
                self.assertEqual(kwargs["entrypoint"], "/outpost-kit")
                self.assertEqual(args[1][-1], "/restored/standalone" if persistent else "/tmp/standalone")
                expected = [(suite.fixture / "standalone-kit", "/kit", True), (suite.work / "reader-key", "/run/recovery", True)]
                if persistent:
                    expected.append((suite.work / "standalone-output", "/restored", False))
                    with self.assertRaises(FileExistsError):
                        checks.Suite.restore_kit(suite, "selected", revision, meta, persistent=True)
                self.assertEqual(kwargs["mounts"], expected)
            with tempfile.TemporaryDirectory() as work, self.assertRaises(ValueError):
                suite.work = Path(work)
                checks.Suite.restore_kit(suite, "selected", "development", meta, persistent=persistent)

    def test_replica_requires_selected_generation_and_complete_checkpoint(self):
        generation = "c" * 64
        checks.verify_replica_restore(json.dumps(replica_report(generation)), CURRENT, generation, 19456)
        for field, wrong in (("generation", "d" * 64), ("epoch", True), ("sequence", 2), ("checkpointMatch", 1),
                             ("checkpointMatch", False), ("files", True), ("bytes", 19456.0), ("bytes", 19455),
                             ("aliases", 1), ("directories", 1), ("symlinks", 1), ("implicitDirectories", 1)):
            for missing in (True, False):
                report = replica_report(generation)
                target = report["result"] if field in report["result"] else report["result"]["restored"]
                if missing:
                    del target[field]
                else:
                    target[field] = wrong
                with self.subTest(field=field, missing=missing), self.assertRaises(ValueError):
                    checks.verify_replica_restore(json.dumps(report), CURRENT, generation, 19456)

    def test_reader_rejects_wrong_image_and_extra_or_writable_mounts(self):
        mounts = [(Path("reader-key"), "/run/recovery", True), (Path("replica-output"), "/restored", False)]
        for changed in ([*mounts, (Path("data"), "/var/lib/outpost", True)],
                        [(Path("recovery-private"), "/run/recovery", True), mounts[1]],
                        [(Path("reader-key"), "/run/recovery", False), mounts[1]],
                        [mounts[0], (Path("standalone-output"), "/restored", False)], mounts[:1]):
            with self.assertRaises(ValueError):
                checks.verify_reader_mounts(inspection("selected", changed), "selected", mounts)
        with self.assertRaises(ValueError):
            checks.verify_reader_mounts(inspection("other", mounts), "selected", mounts)
        info = inspection("selected", mounts)
        info["Mounts"].append({"Type": "volume", "Destination": "/state"})
        with self.assertRaises(ValueError):
            checks.verify_reader_mounts(info, "selected", mounts)

    def test_isolated_readers_exclude_writer_and_worker_state(self):
        for fault in (None, "signing", "other-key", "writer", "kit-state", "source", "generation",
                      "corrupt-object", "replica", "standalone", "extra-output"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work, patch("builtins.print") as log:
                suite = object.__new__(checks.Suite)
                suite.work = Path(work).resolve()
                suite.fixture = suite.work / "fixture"
                suite.image, suite.current = "selected", {"revision": CURRENT}
                suite.uid, suite.gid = 1000, 1000
                generation = self.reader_fixture(suite, fault)
                with patch.object(checks, "recover_prior_kit", return_value={"proof": "prior"}):
                    if fault:
                        with self.assertRaises(ValueError):
                            checks.test_independent_recovery_after_source_removal(suite)
                        log.assert_not_called()
                        self.assertEqual(len(suite.results), 1)
                        continue
                    checks.test_independent_recovery_after_source_removal(suite)
                log.assert_any_call("READER_ISOLATION_PASS outputs=2 signing=false source=false workerState=false bytes=19456",
                                    flush=True)
                self.assertEqual(suite.results[-1]["generation"], generation)
                self.assertEqual(suite.results[-1]["priorKit"], {"proof": "prior"})

    def reader_fixture(self, suite, fault):
        work, fixture = suite.work, suite.fixture
        private, kit = fixture / "recovery-private", fixture / "standalone-kit"
        replica = fixture / "data/worker/domains/fixture/replica"
        for directory in (private, kit, replica / "objects", replica / "catalogs"):
            directory.mkdir(parents=True)
        sample = b"synthetic isolated container recovery\n" * 512
        trust = {"domain": "d" * 64, "repository": "a" * 64, "epoch": 1, "writer": "public", "maintenance": "public"}
        key = {"format": checks.KIT_FORMAT, "domain": trust["domain"], "master": "read", "verifyKey": "public"}
        owner = dict(key, signingKey="write")
        meta = {"replica": "/var/lib/outpost/worker/domains/fixture/replica", "trust": trust, "version": "e" * 64,
                "digest": hashlib.sha256(sample).hexdigest(), "bytes": len(sample)}
        checks.write_json(fixture / "metadata.json", meta)
        checks.write_json(private / "trust.json", trust)
        checks.write_json(private / "owner.json", owner)
        checks.write_json(private / "writer.json", "private")
        checks.write_json(replica / "state.json", {"queue": "exclude"})
        checks.write_json(kit / "kit.json", {"version": meta["version"]})

        def part(data):
            digest = hashlib.sha256(data).hexdigest()
            (replica / "objects" / digest).write_bytes(data)
            return {"id": digest, "bytes": len(data)}

        root, block = part(b"root"), part(b"block")
        part(b"unreferenced")
        raw = json.dumps({"kits": [{"version": meta["version"], "root": root, "objects": [block]}]}).encode()
        generation = hashlib.sha256(raw).hexdigest()
        (replica / "catalogs" / generation).write_bytes(raw)
        checks.write_json(fixture / "seed-receipt.json",
                          {"generation": generation, "version": meta["version"], "sha256": meta["digest"]})
        suite.results = [{"test": "branch_state_requires_current_reader", "state": "PASS",
                          "generation": "f" * 64 if fault == "generation" else generation}]

        def once(image, args, *, mounts, user, entrypoint=None):
            self.assertEqual((image, user), ("selected", "1000:1000"))
            if args[0] == "recovery-key":
                self.assertEqual(entrypoint, "/outpost-kit")
                self.assertEqual(mounts, [(private, "/writer", True), (work / "reader-key", "/recovery", False)])
                checks.write_json(work / "reader-key/owner.json", key)
                report = {"format": checks.KIT_FORMAT, "revision": CURRENT, "operation": "recovery-key", "result": None}
            else:
                method = "replica" if args[0] == "restore-replica" else "standalone"
                output = work / (method + "-output")
                self.assertEqual(list(output.iterdir()), [])
                if method == "replica":
                    view = work / "reader-replica"
                    self.assertIn("--require-isolation", args)
                    self.assertEqual(args[args.index("--generation") + 1], generation)
                    self.assertEqual(mounts, [(view, "/replica", True), (work / "reader-key", "/run/recovery", True),
                                              (work / "reader-trust", "/run/trust", True), (output, "/restored", False)])
                    self.assertEqual({p.name for p in view.iterdir()}, {"objects", "catalogs"})
                    self.assertEqual({p.name for p in (view / "objects").iterdir()}, {root["id"], block["id"]})
                    self.assertEqual({p.name for p in (view / "catalogs").iterdir()}, {generation})
                    report = replica_report(generation)
                else:
                    self.assertEqual(mounts, [(kit, "/kit", True), (work / "reader-key", "/run/recovery", True),
                                              (output, "/restored", False)])
                    report = restore(CURRENT)
                (output / method).mkdir()
                (output / method / "sample.txt").write_bytes(sample if fault != method else b"x" * len(sample))
                if fault == "extra-output":
                    (output / "owner.json").touch()
            return SimpleNamespace(stdout=json.dumps(report)), "reader"

        suite.once = Mock(side_effect=once)
        suite.inspect = lambda name: inspection(suite.image, suite.once.call_args.kwargs["mounts"])
        checks.prepare_recovery_key(suite, meta)
        if fault in ("signing", "other-key"):
            (work / "reader-key/owner.json").write_text(json.dumps(owner if fault == "signing" else dict(key, master="other")))
        elif fault == "writer":
            (work / "reader-key/writer.json").touch()
        elif fault == "kit-state":
            (kit / "queue").touch()
        elif fault == "source":
            (fixture / "sample.input").touch()
        elif fault == "corrupt-object":
            (replica / "objects" / block["id"]).write_bytes(b"wrong")
        return generation


if __name__ == "__main__":
    unittest.main()
