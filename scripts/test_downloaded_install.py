#!/usr/bin/env python3
"""Check candidate download identity and ZIP contents without network access."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("download_checks", Path(__file__).with_name("check-downloaded-install.py"))
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)

COMMIT = "a" * 40
ARCHIVE = b"synthetic archive bytes\x00\xff"
PEER_JOURNAL_READERS = ["outpost-peer-1", "outpost-peer-journal-2"]
MEMBER = "outpost-candidate-amd64.tar.gz"
WORKER = "outpost-ci-candidate-2"
ROLES = "outpost-ci-candidate-3"
ROLE_FILES = {f"roles/{name}.py" for name in (
    "source_console", "source_console_agent", "source_console_ui", "source_console_schedule",
    "source_control", "source_dispatch", "management_socket", "management_setup", "report_setup",
)}
REPORT_READERS = [f"outpost-management-report-{i}" for i in range(1, 11)]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def incompatible_report_contracts(formats):
    yield {key: value for key, value in formats.items() if key != "managementReportRead"}
    for readers in (
        REPORT_READERS[:-1], REPORT_READERS[1:], REPORT_READERS[::-1],
        REPORT_READERS[:-1] + [REPORT_READERS[-2]], REPORT_READERS + ["outpost-management-report-11"],
        REPORT_READERS[-1], None,
    ):
        yield dict(formats, managementReportRead=readers)


def incompatible_peer_journal_contracts(formats):
    yield {key: value for key, value in formats.items() if key != "peerJournalRead"}
    legacy, paged = PEER_JOURNAL_READERS
    for readers in (
        [legacy], [paged], [paged, legacy], [legacy, legacy],
        ["outpost-peer-journal-1", paged], [legacy, "outpost-peer-2"],
        [legacy, paged, "outpost-peer-journal-3"], paged, None,
    ):
        yield dict(formats, peerJournalRead=readers)


class DownloadedInstallTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        self.artifact = root / "download.zip"
        self.output = root / MEMBER

    def package(self, arch="amd64", members=None, *, kind=WORKER):
        if members is None:
            members = [(f"outpost-candidate-{arch}.tar.gz", ARCHIVE)]
        with zipfile.ZipFile(self.artifact, "w") as archive, warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            for name, body in members:
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100600 << 16
                archive.writestr(entry, body)
        self.artifact.chmod(0o600)
        raw = self.artifact.read_bytes()
        selection = {
            "format": "outpost-ci-artifact-selection-1", "kind": kind,
            "repository": "sample/outpost", "commit": COMMIT, "runId": 127, "runAttempt": 2,
            "nativeArchitecture": arch, "artifactId": 918, "artifactSHA256": sha256(raw),
            "manifestSHA256": sha256(b"manifest"), "archiveSHA256": sha256(ARCHIVE),
            "artifactURL": "https://github.com/sample/outpost/actions/runs/127/artifacts/918",
        }
        metadata = {
            "id": 918, "name": f"outpost-candidate-{COMMIT}-{arch}-127-2",
            "workflow_run": {"id": 127, "head_sha": COMMIT}, "expired": False,
            "size_in_bytes": len(raw), "digest": "sha256:" + sha256(raw),
        }
        return selection, metadata

    def reject(self, selection, metadata):
        with self.assertRaises(ValueError):
            checks.unpack_download(selection, metadata, self.artifact, self.output)
        self.assertFalse(self.output.exists() or self.output.is_symlink())

    def test_extracts_only_the_selected_archive(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                selection, metadata = self.package(arch)
                output = self.output.with_name(f"outpost-candidate-{arch}.tar.gz")
                checks.unpack_download(selection, metadata, self.artifact, output)
                self.assertEqual(output.read_bytes(), ARCHIVE)

    def test_role_candidate_zip_accepts_only_the_selected_archive(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                selection, metadata = self.package(arch, kind=ROLES)
                output = self.output.with_name(f"selected-{arch}.tar.gz")
                checks.unpack_download(selection, metadata, self.artifact, output)
                self.assertEqual(output.read_bytes(), ARCHIVE)
        # Roles belong inside the verified tar, never alongside it in the ZIP.
        self.reject(*self.package(members=[(MEMBER, ARCHIVE), ("roles/source_console.py", b"extra")], kind=ROLES))
        self.reject(*self.package(members=[(MEMBER, b"wrong bytes")], kind=ROLES))
        for kind in ("outpost-ci-candidate-1", "outpost-ci-candidate-4"):
            with self.subTest(kind=kind):
                self.reject(*self.package(kind=kind))

    def test_rejects_mismatched_selection(self):
        selection, metadata = self.package()
        for key, wrong in (
            ("format", "outpost-ci-artifact-selection-2"), ("kind", "outpost-browser-visual-evidence-1"),
            ("artifactId", 919), ("artifactId", 918.0), ("runId", 128), ("runAttempt", 3), ("commit", "b" * 40),
            ("manifestSHA256", "0" * 64), ("manifestSHA256", ""),
            ("nativeArchitecture", "arm64"), ("repository", "other/outpost"),
            ("artifactURL", selection["artifactURL"] + "1"), ("artifactSHA256", sha256(b"another download")),
        ):
            with self.subTest(field=key):
                self.reject({**selection, key: wrong}, metadata)

    def test_rejects_mismatched_or_expired_metadata(self):
        selection, metadata = self.package()
        for key, wrong in (
            ("id", 919), ("id", 918.0), ("expired", True), ("size_in_bytes", metadata["size_in_bytes"] + 1),
            ("size_in_bytes", float(metadata["size_in_bytes"])),
            ("digest", "sha256:" + sha256(b"another download")),
            ("name", metadata["name"].replace("amd64", "arm64")),
            ("workflow_run", {"id": 128, "head_sha": COMMIT}),
            ("workflow_run", {"id": 127, "head_sha": "b" * 40}),
        ):
            with self.subTest(field=key, value=wrong):
                self.reject(selection, {**metadata, key: wrong})

    def test_checks_actual_zip_and_archive_digests_independently(self):
        selection, metadata = self.package()
        wrong = sha256(b"another download")
        self.reject(dict(selection, artifactSHA256=wrong), dict(metadata, digest="sha256:" + wrong))
        self.reject(*self.package(members=[(MEMBER, b"substituted archive")]))

    def test_rejects_wrong_zip_inventory_even_with_matching_digest(self):
        member = (MEMBER, ARCHIVE)
        for case, entries in (
            ("empty", []), ("renamed", [("other.tar.gz", ARCHIVE)]),
            ("nested", [("nested/" + MEMBER, ARCHIVE)]),
            ("other-architecture", [("outpost-candidate-arm64.tar.gz", ARCHIVE)]),
            ("extra", [member, ("extra.txt", b"unexpected")]), ("duplicate", [member, member]),
        ):
            with self.subTest(case=case):
                self.reject(*self.package(members=entries))

    def materials(self, selection, kind):
        result = dict(format=kind, manifestSHA256=selection["manifestSHA256"],
                      bootstrapScriptSHA256=sha256(b"selected script"),
                      workerGuideSHA256={name: sha256(name.encode()) for name in checks.candidate.GUIDES})
        if kind == ROLES:
            result["roleScriptSHA256"] = {name: sha256(name.encode()) for name in ROLE_FILES}
        return result

    def test_worker_materials_require_matching_candidate_formats(self):
        self.assertEqual(checks.candidate.WORKER_FORMAT, WORKER)
        self.assertEqual(checks.candidate.FORMAT, ROLES)
        self.assertEqual(checks.candidate.ROLES, ROLE_FILES)
        selection, _ = self.package()
        for kind, other in ((WORKER, ROLES), (ROLES, WORKER)):
            selected = dict(selection, kind=kind)
            checked = self.materials(selected, kind)
            with self.subTest(kind=kind):
                checks.worker_materials(selected, checked)
                with self.assertRaises(ValueError):
                    checks.worker_materials(selected, self.materials(selected, other))
                for wrong in (dict(manifestSHA256=sha256(b"other manifest")),
                              dict(bootstrapScriptSHA256=None), dict(workerGuideSHA256={})):
                    with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                        checks.worker_materials(selected, dict(checked, **wrong))

    def test_worker_materials_require_exact_role_digests(self):
        selection, _ = self.package()
        legacy = self.materials(selection, WORKER)
        selected = dict(selection, kind=ROLES)
        checked = self.materials(selected, ROLES)
        roles = checked.pop("roleScriptSHA256")
        for value in (None, {}, roles):
            with self.subTest(legacy=value), self.assertRaises(ValueError):
                checks.worker_materials(selection, dict(legacy, roleScriptSHA256=value))
        with self.assertRaises(ValueError):
            checks.worker_materials(selected, checked)

        def reject(value):
            with self.assertRaises(ValueError):
                checks.worker_materials(selected, dict(checked, roleScriptSHA256=value))

        for value in (None, {}, sorted(roles), {**roles, "roles/extra.py": sha256(b"extra")}):
            with self.subTest(roles=value):
                reject(value)
        for name in sorted(roles):
            remaining = {key: value for key, value in roles.items() if key != name}
            with self.subTest(missing=name):
                reject(remaining)
                reject({**remaining, "roles/extra.py": roles[name]})
            for bad in (None, True, "", "0" * 64, "a" * 63, "a" * 65, "A" * 64, "z" * 64):
                with self.subTest(name=name, digest=bad):
                    reject({**roles, name: bad})

    def selected_notes(self, selection):
        # Use the actual pair as the independent declaration. Bind the bytes to
        # a synthetic candidate inventory just as the real archive does.
        root = self.artifact.parent / "notes-fixture"
        root.mkdir()
        entries = {}
        for name in sorted(checks.candidate.NOTES):
            path = root / name
            path.parent.mkdir(parents=True)
            data = (Path(__file__).resolve().parents[1] / "docs" / name.removeprefix("notes/")).read_bytes()
            path.write_bytes(data)
            entries[name] = dict(sha256=sha256(data), bytes=len(data))
        materials = checks.candidate.GUIDES | {checks.candidate.BOOTSTRAP}
        if selection["kind"] == ROLES:
            materials |= ROLE_FILES
        for name in materials:
            entries[name] = dict(sha256=sha256(name.encode()), bytes=len(name))
        manifest = dict(**checks.selection_fields(selection), format=selection["kind"], state="DEVELOPMENT_CANDIDATE",
                        distributionManifestSHA256="c" * 64, sbomManifestSHA256="d" * 64, files=entries)

        def select():
            raw = json.dumps(manifest).encode()
            (root / "candidate.json").write_bytes(raw)
            selection["manifestSHA256"] = sha256(raw)
            return checks.selected_reader_notes(root, selection)

        return root, entries, select

    def cli(self, selection, metadata, *options):
        root = self.artifact.parent
        receipt, details = root / "selection.json", root / "metadata.json"
        receipt.write_text(json.dumps(selection), encoding="utf-8")
        details.write_text(json.dumps(metadata), encoding="utf-8")
        argv = ["check-downloaded-install.py", "--selection", str(receipt), "--metadata", str(details),
                "--artifact", str(self.artifact), "--work", str(root / "проверка ZIP"), *options]
        with (mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output,
              mock.patch.object(checks.subprocess, "Popen", side_effect=AssertionError("unexpected process"))):
            checks.main()
        return output.getvalue()

    def test_role_probe_rejects_mixed_inputs_before_unpacking(self):
        selection, metadata = self.package(kind=ROLES)
        with mock.patch.object(checks, "unpack_download", side_effect=AssertionError("unexpected ZIP access")):
            for option in (["--verify-only"], ["--previous-root", "previous"], ["--fixture-binary", "fixture"],
                           ["--previous-manifest-sha256", "d" * 64]):
                with self.subTest(option=option), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    self.cli(selection, metadata, "--probe-roles", *option)
                self.assertEqual(error.exception.code, 2)

    def test_role_probe_requires_native_selection_and_live_checks(self):
        selection, metadata = self.package("arm64", kind=ROLES)
        with (mock.patch.object(checks.platform, "machine", return_value="x86_64"),
              mock.patch.object(checks, "unpack_download", side_effect=AssertionError("unexpected ZIP access"))):
            with self.assertRaisesRegex(ValueError, "native runner" if __debug__ else "assertions enabled"):
                self.cli(selection, metadata, "--probe-roles")
        self.assertFalse((self.artifact.parent / "проверка ZIP").exists())

    def test_role_probe_rejects_legacy_worker_without_staging(self):
        selection, metadata = self.package()
        with (mock.patch.object(checks, "verified_download", return_value=(selection, None, {}, None)),
              mock.patch.object(checks, "native_roles", side_effect=AssertionError("unexpected role execution"))):
            with self.assertRaisesRegex(ValueError, "does not supply role files"):
                self.cli(selection, metadata, "--probe-roles")

    def test_role_probe_rebinds_files_and_receipt_to_selected_download(self):
        selection, _ = self.package(kind=ROLES)
        selected = checks.selection_fields(selection)
        root, entries, select = self.selected_notes(selection)
        binary = "distribution/linux_amd64/outpost"
        entries[binary] = dict(sha256=sha256(binary.encode()), bytes=len(binary))
        select()
        digest = selection["manifestSHA256"]
        output = root.parent / "private"
        files = {}
        for role, names in (("web", checks.candidate.WEB), ("report-setup", checks.candidate.SETUP),
                            ("source", checks.candidate.SOURCE | {"outpost"})):
            directory = output / role
            directory.mkdir(parents=True)
            for name in names:
                key = binary if name == "outpost" else "roles/" + name
                (directory / name).write_bytes(key.encode())
                files[role + "/" + name] = entries[key]
        receipt = dict(**selected, files=files, manifestSHA256=digest, format="outpost-prepared-roles-1",
                       probePassed=True, started=False, runtimeAcceptance=False)
        def record(value):
            data = json.dumps(value).encode()
            (output / "roles.json").write_bytes(data)
            return dict(value, receiptSHA256=sha256(data))

        def verify(result):
            return checks.check_staged_roles(output, selected, digest, entries, result)

        good = record(receipt)
        self.assertEqual(verify(good), good["receiptSHA256"])
        for change in ({"started": True}, {"probePassed": 1}, {"runtimeAcceptance": True},
                       {"runId": 2}, {"manifestSHA256": "e" * 64}, {"files": {}}):
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                verify(record(dict(receipt, **change)))
        record(receipt)
        with self.assertRaises(ValueError):
            verify(dict(good, receiptSHA256="1" * 64))
        for name in ("source/outpost", "web/management_socket.py", "report-setup/management_socket.py",
                     "source/source_console.py", "report-setup/report_setup.py"):
            target = output / name
            original = target.read_bytes()
            target.write_bytes(b"other")
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(good)
            target.write_bytes(original)
        (output / "source/unused.py").touch()
        with self.assertRaises(ValueError):
            verify(good)

    def test_verify_only_checks_selected_download_without_native_execution(self):
        self.check_verify_only(WORKER)

    def test_verify_only_reports_role_digests_without_native_execution(self):
        self.check_verify_only(ROLES)

    def check_verify_only(self, kind):
        selection, metadata = self.package("arm64", kind=kind)
        if not __debug__:
            # Optimized Python strips assertions used in distribution checks.
            # Every mode must refuse before unpacking or execution.
            native = ("--previous-root", "previous", "--previous-manifest-sha256", "d" * 64,
                      "--fixture-binary", "fixture")
            with mock.patch.object(checks, "unpack_download", side_effect=AssertionError("unexpected ZIP access")):
                for options in (("--verify-only",), ("--probe-roles",), native):
                    with self.subTest(mode=options[0]), self.assertRaisesRegex(
                            ValueError, "^candidate verification requires assertions enabled$"):
                        self.cli(selection, metadata, *options)
            self.assertFalse((self.artifact.parent / "проверка ZIP").exists())
            return
        root, entries, select = self.selected_notes(selection)
        _, notes = select()

        # Keep the actual ZIP and reader checks. Substitute only the inner build.
        def extract(archive, output, expected, selected):
            self.assertEqual(archive.read_bytes(), ARCHIVE)
            self.assertEqual(expected, selection["manifestSHA256"])
            self.assertEqual(selected, checks.selection_fields(selection))
            root.rename(output)
            checked = dict(selected, format=selection["kind"], state="VERIFIED_CANDIDATE_BYTES",
                           runtimeAcceptance=False, manifestSHA256=expected, distributionManifestSHA256="c" * 64,
                           bootstrapScriptSHA256=entries[checks.candidate.BOOTSTRAP]["sha256"],
                           workerGuideSHA256={k: entries[k]["sha256"] for k in checks.candidate.GUIDES})
            if kind == ROLES:
                checked["roleScriptSHA256"] = {k: entries[k]["sha256"] for k in ROLE_FILES}
            return checked

        with (mock.patch.object(checks.platform, "machine", return_value="x86_64"),
              mock.patch.object(checks.candidate, "extract", side_effect=extract)):
            result = self.cli(selection, metadata, "--verify-only")
        marker, payload = result.split(" ", 1)
        self.assertEqual(marker, "DOWNLOADED_CANDIDATE_VERIFIED")
        proof = json.loads(payload)
        self.assertEqual(proof["state"], "VERIFIED_CANDIDATE_BYTES")
        self.assertIs(proof["runtimeAcceptance"], False)
        self.assertEqual(proof["notesSHA256"], notes)
        self.assertEqual(proof["format"], kind)
        if kind == ROLES:
            self.assertEqual(proof["roleScriptSHA256"], {k: sha256(k.encode()) for k in ROLE_FILES})
        else:
            self.assertNotIn("roleScriptSHA256", proof)
        for key in ("commit", "nativeArchitecture", "artifactId", "artifactSHA256", "archiveSHA256", "manifestSHA256"):
            self.assertEqual(proof[key], selection[key])
        selected = Path(proof["selectedRoot"])
        self.assertTrue(selected.is_absolute())
        self.assertEqual(sha256((selected / "candidate.json").read_bytes()), selection["manifestSHA256"])

    def test_cli_rejects_mixed_and_incomplete_install_options_before_unpacking(self):
        selection, metadata = self.package()
        install = ["--previous-root", "previous", "--previous-manifest-sha256", "d" * 64, "--fixture-binary", "fixture"]
        cases = [[], ["--verify-only", *install]]
        for i in range(0, len(install), 2):
            cases.extend([["--verify-only", *install[i:i + 2]], install[:i] + install[i + 2:]])
        with mock.patch.object(checks, "unpack_download", side_effect=AssertionError("unexpected ZIP access")):
            for options in cases:
                with self.subTest(options=options), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        self.cli(selection, metadata, *options)
                    self.assertEqual(error.exception.code, 2)

    def test_verify_only_rejects_wrong_metadata_before_candidate_extraction(self):
        selection, metadata = self.package()
        with (mock.patch.object(checks.candidate, "extract", side_effect=AssertionError("unexpected extraction")),
              self.assertRaises(ValueError)):
            self.cli(selection, dict(metadata, id=metadata["id"] + 1), "--verify-only")

    def test_selected_notes_match_each_other_and_the_manifest(self):
        selection, _ = self.package()
        root, entries, select = self.selected_notes(selection)
        formats, digests = select()
        self.assertEqual(len(formats), 24)
        self.assertEqual(formats["preparedExport"], "outpost-prepared-export-1")
        self.assertEqual(formats["preparedMetadataExport"], "outpost-prepared-export-2")
        self.assertEqual(formats["peerJournalRead"], PEER_JOURNAL_READERS)
        self.assertEqual(set(digests), checks.candidate.NOTES)
        self.assertEqual(formats["workerRead"], [f"outpost-worker-{i}" for i in range(1, 5)])
        self.assertEqual(formats["managementReportRead"], REPORT_READERS)
        opening = checks.BEGIN + "\n```json\n"
        closing = "\n```\n" + checks.END
        body = json.dumps(formats)
        block = (opening + body + closing).encode()
        self.assertEqual(checks.note_formats(block), formats)
        for name in sorted(checks.candidate.NOTES):
            path = root / name
            original = path.read_bytes()
            prior = entries[name]
            path.write_bytes(original + b"\n")
            with self.assertRaises(ValueError):
                select()
            invalid = [
                b"missing", block + block, block.replace(b"```json", b"```"),
                block.replace(checks.END.encode(), b""),
                (opening + body.replace("{", '{"cli":"outpost-cli-1",', 1) + closing).encode(),
            ]
            for other in (
                    dict(formats, revision=COMMIT), dict(formats, worker=1),
                    dict(formats, bootstrap="outpost-bootstrap-3"),
                    dict(formats, workerRead=formats["workerRead"][1:]),
                    dict(formats, configRead=formats["configRead"][::-1]),
                    dict(formats, fileKitRead=formats["fileKitRead"] * 2),
                    {k: v for k, v in formats.items() if k != "sourceSettlement"},
                    {k: v for k, v in formats.items() if k != "preparedMetadataExport"},
            ):
                invalid.append((opening + json.dumps(other) + closing).encode())
            for changed in invalid:
                path.write_bytes(changed)
                entries[name] = dict(sha256=sha256(changed), bytes=len(changed))
                with self.subTest(name=name, digest=sha256(changed)), self.assertRaises(ValueError):
                    select()
            path.write_bytes(original)
            entries[name] = prior
        self.assertEqual(select(), (formats, digests))
        with self.assertRaises(ValueError):
            checks.selected_reader_notes(root, dict(selection, manifestSHA256="f" * 64))

    def test_rejects_incompatible_report_readers_even_when_both_notes_agree(self):
        selection, _ = self.package()
        root, entries, select = self.selected_notes(selection)
        formats, _ = select()
        for bad in incompatible_report_contracts(formats):
            block = (checks.BEGIN + "\n```json\n" + json.dumps(bad) + "\n```\n" + checks.END).encode()
            for name in checks.candidate.NOTES:
                (root / name).write_bytes(block)
                entries[name] = dict(sha256=sha256(block), bytes=len(block))
            with self.subTest(readers=bad.get("managementReportRead")), self.assertRaises(ValueError):
                select()

    def test_rejects_incompatible_peer_journal_readers_even_when_both_notes_agree(self):
        selection, _ = self.package()
        root, entries, select = self.selected_notes(selection)
        formats, _ = select()
        for bad in incompatible_peer_journal_contracts(formats):
            block = (checks.BEGIN + "\n```json\n" + json.dumps(bad) + "\n```\n" + checks.END).encode()
            for name in checks.candidate.NOTES:
                (root / name).write_bytes(block)
                entries[name] = dict(sha256=sha256(block), bytes=len(block))
            with self.subTest(contract=bad.get("peerJournalRead")), self.assertRaises(ValueError):
                select()

    def test_receipt_requires_both_selected_images_and_the_full_native_sequence(self):
        selection, _ = self.package()
        _, _, select = self.selected_notes(selection)
        reader_notes = select()
        formats, digests = reader_notes
        supported = dict(formats, revision=COMMIT)
        # A selected candidate need not have the same script as this checkout.
        checked = {"distributionManifestSHA256": "c" * 64, "format": selection["kind"],
                   "manifestSHA256": selection["manifestSHA256"], "bootstrapScriptSHA256": sha256(b"selected script"),
                   "workerGuideSHA256": {name: sha256(name.encode()) for name in checks.candidate.GUIDES}}
        previous = "d" * 64
        clean = {"node": "2" * 64, "phase": "ACTIVE", "configurationRevision": 1}
        branch = {"node": "1" * 64, "phase": "ACTIVE", "configurationRevision": 2}
        rows = [{"test": name, "state": "PASS"} for name in checks.CASES]
        rows[2].update(node=branch["node"])
        bootstrap = dict(clean, node="3" * 64)
        staged = dict(planSHA256="4" * 64, scriptSHA256=checked["bootstrapScriptSHA256"], origin="candidate",
                      node=bootstrap["node"], refusals=5, previewWrites=0, autoStarted=False, cachedRevision=1)
        rows[-3].update(revision=1, volumeUnchanged=True, reinitialization="VOLUME_UNAVAILABLE", bootstrap=staged)
        rows[-2].update(readerContract=supported, before="outpost-replica-state-2", after="outpost-replica-state-6",
                        previousExit=7, previousCode="UNAVAILABLE", unchangedReplicaEntries=12,
                        currentRevision=2, generation="e" * 64, conflictSequence=1)
        prior = dict(writerRevision="b" * 40, readerRevision=COMMIT, version="f" * 64,
                     sha256=sha256(bytes(range(256)) * 256), bytes=65536)
        # Pin the sample from TestContainerPackagingFixture independently of the ZIP.
        sample_sha = "64d0df35d001f0834e61831fa3139d8a205473196231b9913fd0be08115c0d74"
        rows[-1].update(sha256=sample_sha, bytes=19456, generation=rows[-2]["generation"], priorKit=prior)
        receipt = {"format": "outpost-container-check-1", "architecture": "amd64", "fullProductAcceptance": False,
                   "image": "sha256:" + "1" * 64, "previousImage": "sha256:" + "2" * 64, "checks": rows,
                   "current": {"revision": COMMIT, "manifestSHA256": "c" * 64, "sourceDigest": "f" * 64},
                   "previous": {"revision": "b" * 40, "manifestSHA256": previous, "sourceDigest": "3" * 64}}

        def verify(r=receipt, installed=clean, upgraded=branch, boot=bootstrap):
            return checks.verify_installation(selection, checked, r, installed, upgraded, receipt["previous"], boot, reader_notes)

        for bad in (None, {}, dict(staged, origin="checkout"), dict(staged, scriptSHA256=sha256(b"other")),
                    dict(staged, node=clean["node"]), dict(staged, autoStarted=0), dict(staged, autoStarted=True),
                    dict(staged, planSHA256=""), dict(staged, scriptSHA256="a" * 64), dict(staged, refusals=4),
                    dict(staged, previewWrites=False), dict(staged, cachedRevision=True), dict(staged, extra=True)):
            with self.subTest(bootstrap=bad), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-3] + [dict(rows[-3], bootstrap=bad)] + rows[-2:]))
        for wrong in (clean, branch, dict(bootstrap, phase="NO_CONFIGURATION"), dict(bootstrap, configurationRevision=True)):
            with self.subTest(boot=wrong), self.assertRaises(ValueError):
                verify(boot=wrong)

        proof = verify()
        self.assertEqual((proof["checks"], proof["oldReaderExit"], proof["restoredSHA256"], proof["restoredBytes"]),
                         (9, 7, sample_sha, 19456))
        self.assertFalse(proof["fullProductAcceptance"] or proof["coldHostBootVerified"])
        canonical = json.dumps(formats, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(proof["readerFormats"], dict(contractSHA256=sha256(canonical), notesSHA256=digests))
        for bad in (None, {}, formats, dict(supported, revision="b" * 40), dict(supported, extra="unknown"),
                    dict(supported, cli="outpost-cli-2"), dict(supported, workerRead=["outpost-worker-1"]),
                    dict(supported, configRead=formats["configRead"][::-1]),
                    *incompatible_peer_journal_contracts(supported),
                    *incompatible_report_contracts(supported)):
            with self.subTest(supported=bad), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-2] + [dict(rows[-2], readerContract=bad), rows[-1]]))
        self.assertEqual(proof["priorKit"], prior)
        self.assertEqual(proof["bootstrapOrigin"], "candidate")
        self.assertEqual(proof["bootstrapScriptSHA256"], checked["bootstrapScriptSHA256"])
        self.assertEqual(proof["workerGuideSHA256"], checked["workerGuideSHA256"])
        for bad in (dict(format=checks.candidate.LEGACY_FORMAT), dict(manifestSHA256="0" * 64),
                    dict(workerGuideSHA256={}), dict(workerGuideSHA256={"ru": "a" * 64}),
                    dict(bootstrapScriptSHA256=None), dict(bootstrapScriptSHA256="bad")):
            with self.subTest(materials=bad), self.assertRaises(ValueError):
                checks.worker_materials(selection, dict(checked, **bad))
        for field in ("generation", "bytes", "sha256"):
            incomplete = {k: v for k, v in rows[-1].items() if k != field}
            with self.subTest(missing=field), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-1] + [incomplete]))
        for alternative in (ARCHIVE, bytes(19456)):
            substituted = dict(rows[-1], sha256=sha256(alternative), bytes=len(alternative))
            with self.subTest(substitutedBytes=len(alternative)), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-1] + [substituted]))
        for invalid in ("", "e" * 63, "0" * 64):
            with self.subTest(generation=invalid), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-2] + [dict(row, generation=invalid) for row in rows[-2:]]))
        ordinary = {k: v for k, v in rows[-1].items() if k != "priorKit"}
        with self.assertRaises(ValueError):
            verify(dict(receipt, checks=rows[:-1] + [ordinary]))
        for bad in (None, {}, dict(prior, version="0" * 63), dict(prior, version="F" * 64), dict(prior, version="0" * 64),
                    dict(prior, readerRevision=prior["writerRevision"]), dict(prior, writerRevision=COMMIT),
                    dict(prior, bytes=65535), dict(prior, bytes=65536.0), dict(prior, sha256=sha256(ARCHIVE)),
                    dict(prior, extra="unexpected")):
            with self.subTest(prior=bad), self.assertRaises(ValueError):
                verify(dict(receipt, checks=rows[:-1] + [dict(ordinary, priorKit=bad)]))
        # Two matching claims from the same receipt cannot select a different old writer.
        altered = dict(prior, writerRevision="c" * 40)
        with self.assertRaises(ValueError):
            verify(dict(receipt, previous=dict(receipt["previous"], revision=altered["writerRevision"]),
                        checks=rows[:-1] + [dict(ordinary, priorKit=altered)]))
        for bad in (dict(checks=rows[:-1]), dict(checks=rows[::-1]), dict(checks=rows + rows[-1:]),
                    dict(image=receipt["previousImage"]), dict(image="sha256:" + "0" * 64), dict(architecture="arm64"),
                    dict(current=dict(receipt["current"], revision="b" * 40)),
                    dict(current=dict(receipt["current"], sourceDigest="0" * 64)),
                    dict(previous=dict(receipt["previous"], manifestSHA256="c" * 64)), dict(fullProductAcceptance=True)):
            with self.assertRaises(ValueError):
                verify(dict(receipt, **bad))
        for index, key, value in ((0, "state", "SKIP"), (-3, "volumeUnchanged", False),
                                  (-3, "revision", True), (-3, "revision", 1.0), (-2, "currentRevision", 2.0),
                                  (-2, "previousExit", 0), (-2, "previousExit", 7.0), (-2, "conflictSequence", True),
                                  (-2, "unchangedReplicaEntries", 0), (-2, "unchangedReplicaEntries", True),
                                  (-2, "unchangedReplicaEntries", 12.0),
                                  (-2, "generation", "d" * 64), (-1, "generation", "f" * 64),
                                  (-1, "sha256", None), (-1, "sha256", ""), (-1, "sha256", "0" * 64),
                                  (-1, "bytes", 0), (-1, "bytes", 19455),
                                  (-1, "bytes", 19456.0), (-1, "bytes", True)):
            changed = list(rows)
            changed[index] = dict(rows[index], **{key: value})
            with self.subTest(row=index, field=key, value=value), self.assertRaises(ValueError):
                verify(dict(receipt, checks=changed))
        with self.assertRaises(ValueError):
            verify(installed=dict(clean, node=branch["node"]))
        with self.assertRaises(ValueError):
            verify(installed=dict(clean, configurationRevision=True))
        with self.assertRaises(ValueError):
            verify(upgraded=dict(branch, configurationRevision=2.0))
        with self.assertRaises(ValueError):
            verify(upgraded=dict(branch, configurationRevision=1))

    def test_preserves_existing_output(self):
        selection, metadata = self.package()
        self.output.write_bytes(b"keep this file")
        with self.assertRaises(ValueError):
            checks.unpack_download(selection, metadata, self.artifact, self.output)
        self.assertEqual(self.output.read_bytes(), b"keep this file")


if __name__ == "__main__":
    unittest.main()
