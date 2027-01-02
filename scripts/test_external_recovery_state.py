#!/usr/bin/env python3
"""Exercise private external reader bindings without invoking a CLI or a provider."""

import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import external_recovery_state as state


def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, data):
    if not isinstance(data, bytes):
        data = json.dumps(data, sort_keys=True).encode()
    path.write_bytes(data)
    path.chmod(0o600)


def target(profile):
    # Fixture insertion order is storage.Profile's declaration order, while
    # the bootstrap file is deliberately sorted by JSON key.
    raw = json.dumps(profile, separators=(",", ":"), ensure_ascii=False)
    return hash_bytes(raw.replace("&", r"\u0026").encode())


class ExternalRecoveryStateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve(strict=True)
        for folder in ("web", "state", "output", "inputs"):
            (root / folder).mkdir(mode=0o700)
        files = root / "inputs"
        self.args = args = SimpleNamespace(
            directory=root / "web", state=root / "state", output=root / "output" / "new",
            generation="3" * 64, destination="Выбор версии", timeout_seconds=3600,
            outpost=Path(sys.executable).resolve(strict=True), bootstrap=files / "reader.json",
            key=files / "owner", trust=files / "trust.json")
        self.trust = dict(domain="1" * 64, repository="2" * 64, epoch=9,
                          writer=base64.b64encode(bytes(range(32))).decode(),
                          maintenance=base64.b64encode(bytes(range(1, 33))).decode())
        self.credential, self.ca = files / "access", files / "roots"
        write(args.key, b"opaque owner data")
        write(self.credential, b"opaque access data")
        write(self.ca, b"private test roots")
        write(args.trust, self.trust)
        namespace = hash_bytes((self.trust["domain"] + "/" + self.trust["repository"]).encode())
        self.profile = dict(kind="s3", endpoint="https://example.invalid/a&b", namespace=namespace,
                            region="test-1", maxObjectBytes=65536, concurrency=1, requestsPerSecond=1000,
                            attempts=1, timeoutMillis=2000, credentialScope="namespace", noDelete=True)
        self.reader = dict(format="outpost-external-recovery-1", profile=self.profile,
                           target=target(self.profile), credentialFile=str(self.credential), caFile=str(self.ca))
        write(args.bootstrap, self.reader)

        # A single-UID user namespace can map the interpreter's real owner
        # to the overflow UID. This harness never launches the binary.
        # Give the synthetic reader an owned marker in that case, leaving
        # the production ownership and executable checks in force.
        if args.outpost.stat().st_uid not in (0, os.geteuid()):
            args.outpost = files / "reader-marker"
            write(args.outpost, b"synthetic executable identity")
            args.outpost.chmod(0o700)
        # A negative case must not pass because its baseline was rejected.
        state.Profile(args)

    def rejected(self):
        with self.assertRaises((ValueError, OSError)):
            state.Profile(self.args)

    def test_s3_binds_scope_without_reading_credentials_or_owner_key(self):
        args = self.args
        with patch.object(state, "private", wraps=state.private) as read:
            profile = state.Profile(args)
        self.assertEqual((profile.epoch, profile.timeout), (9, 3600))
        self.assertEqual(profile.labels, dict(storageKind="s3", target=self.reader["target"],
                                             domain=self.trust["domain"], generation=args.generation,
                                             destination=args.destination))
        self.assertEqual(profile.inputs, (args.outpost, args.bootstrap, args.key, args.trust,
                                          self.credential, self.ca))
        self.assertRegex(profile.binding, "^[0-9a-f]{64}$")
        for path in (self.credential, args.key):
            calls = [call for call in read.call_args_list if call.args[0] == path]
            self.assertTrue(calls and all(call.kwargs.get("read") is False for call in calls))
        self.assertEqual(set(vars(profile)), {"epoch", "timeout", "binding", "labels", "inputs"})
        self.assertFalse(any(args.state.iterdir()))
        self.assertFalse(args.output.exists())
        args.output.mkdir(mode=0o700)
        self.assertEqual(state.Profile(args).binding, profile.binding)

    def test_webdav_move_profile_with_system_roots_and_account_scope(self):
        self.profile.pop("region")
        self.profile.update(kind="webdav", credentialScope="account", writeMode="webdav-move-1",
                            maxStagingAttempts=8)
        self.reader.pop("caFile")
        self.reader["target"] = target(self.profile)
        self.profile["region"] = ""  # omitempty in the Go target hash
        write(self.args.bootstrap, self.reader)
        self.args.timeout_seconds = 86400
        profile = state.Profile(self.args)
        self.assertEqual(profile.labels["storageKind"], "webdav")
        self.assertNotIn(self.ca, profile.inputs)
        self.assertEqual(profile.timeout, 86400)

    def test_rejects_inconsistent_webdav_staging(self):
        self.profile.pop("region")
        self.profile.update(kind="webdav", writeMode="webdav-move-1", maxStagingAttempts=1)
        for changed in (dict(writeMode="other"), dict(maxStagingAttempts=0),
                        dict(maxStagingAttempts=True), dict(maxStagingAttempts=9)):
            with self.subTest(change=changed):
                profile = dict(self.profile, **changed)
                write(self.args.bootstrap, dict(self.reader, profile=profile, target=target(profile)))
                self.rejected()

    def test_rejects_archive_extra_fields_duplicate_keys_and_invalid_paths(self):
        for changed in (dict(archive={}), dict(archive=None), dict(unexpected=True),
                        dict(format="unsupported"), dict(target="7" * 64), dict(credentialFile="relative"),
                        dict(caFile=str(self.args.key)), dict(credentialFile=str(self.ca)),
                        dict(caFile=None), dict(caFile=str(self.ca.parent) + "/./roots")):
            with self.subTest(change=list(changed)):
                write(self.args.bootstrap, dict(self.reader, **changed))
                self.rejected()
        write(self.args.bootstrap, b'{"format":"other",' + json.dumps(self.reader).encode()[1:])
        self.rejected()

    def test_rejects_invalid_storage_even_with_recomputed_target(self):
        for changed in (dict(kind="other"), dict(region=""), dict(region="bad/name"),
                        dict(kind="webdav"), dict(namespace="4" * 64), dict(noDelete=False),
                        dict(noDelete=1), dict(credentialScope="other"), dict(extra=True),
                        dict(maxObjectBytes=65535), dict(maxObjectBytes=(8 << 20) + 1),
                        dict(requestsPerSecond=1001), dict(concurrency=True), dict(concurrency=5),
                        dict(attempts=4), dict(timeoutMillis=0), dict(timeoutMillis=300001),
                        dict(writeMode="webdav-move-1", maxStagingAttempts=1),
                        dict(maxStagingAttempts=1)):
            with self.subTest(change=changed):
                profile = dict(self.profile, **changed)
                write(self.args.bootstrap, dict(self.reader, profile=profile, target=target(profile)))
                self.rejected()

    def test_rejects_ambiguous_endpoint(self):
        for endpoint in ("http://example.invalid", "https:///data", "https://user@example.invalid",
                         "https://example.invalid:65536", "https://example.invalid/data?",
                         "https://example.invalid/data#fragment", "https://example.invalid/%2e%2e/data",
                         "https://example.invalid/data%00", "https://example.invalid/sub%5cname",
                         "https://example.invalid/%zz", "https://example.invalid/\n"):
            with self.subTest(endpoint=endpoint):
                profile = dict(self.profile, endpoint=endpoint)
                write(self.args.bootstrap, dict(self.reader, profile=profile, target=target(profile)))
                self.rejected()

    def test_rejects_wrong_trust_and_invalid_local_scope(self):
        for changed in (dict(domain="a" * 64), dict(repository="b" * 64), dict(epoch=0),
                        dict(epoch=True), dict(epoch=1 << 64), dict(writer=self.trust["maintenance"]),
                        dict(maintenance="AA=="), dict(writer="!" * 44), dict(unknown=True)):
            with self.subTest(change=list(changed)):
                write(self.args.trust, dict(self.trust, **changed))
                self.rejected()
        write(self.args.trust, self.trust)
        for changed in (dict(timeout_seconds=0), dict(timeout_seconds=86401), dict(timeout_seconds=True),
                        dict(destination="path/name"), dict(destination="\u202e"), dict(destination=" "),
                        dict(generation="A" * 64), dict(output=Path("relative"))):
            with self.subTest(change=changed), patch.dict(vars(self.args), changed):
                self.rejected()

    def test_rejects_public_files_aliases_and_unsafe_destination_parent(self):
        for path in (self.args.bootstrap, self.args.trust, self.args.key, self.credential, self.ca):
            with self.subTest(file=path.name):
                path.chmod(0o644)
                self.rejected()
                path.chmod(0o600)
        alias = self.credential.with_name("alias")
        os.link(self.credential, alias)
        self.rejected()
        alias.unlink()
        alias.symlink_to(self.credential)
        write(self.args.bootstrap, dict(self.reader, credentialFile=str(alias)))
        self.rejected()
        write(self.args.bootstrap, self.reader)
        self.args.output.parent.chmod(0o755)
        self.rejected()

    def test_binding_detects_replacements_same_bytes_and_new_destination(self):
        args = self.args
        previous = state.Profile(args).binding
        for path in (args.bootstrap, args.trust, args.key, self.credential, self.ca):
            with self.subTest(file=path.name):
                replacement = path.with_name("replacement")
                write(replacement, path.read_bytes())
                os.replace(replacement, path)
                current = state.Profile(args).binding
                self.assertNotEqual(current, previous)
                previous = current
        for changed in (dict(generation="a" * 64), dict(destination="B"), dict(timeout_seconds=1),
                        dict(output=args.output.with_name("other"))):
            with self.subTest(change=changed), patch.dict(vars(args), changed):
                self.assertNotEqual(state.Profile(args).binding, previous)
        args.output.parent.rename(args.output.parent.with_name("old"))
        args.output.parent.mkdir(mode=0o700)
        self.assertNotEqual(state.Profile(args).binding, previous)

    def test_executable_identity_and_modification_time_are_pinned(self):
        binary = self.args.key.with_name("synthetic-executable")
        write(binary, b"marker")
        self.args.outpost = binary
        # The fixture directory may be mounted noexec. No child is launched.
        with patch.object(state.os, "access", return_value=True):
            binary.chmod(0o700)
            original = state.Profile(self.args).binding
            os.utime(binary, (100, 100))
            self.assertNotEqual(state.Profile(self.args).binding, original)
            binary.chmod(0o722)
            self.rejected()
        with patch.object(state.os, "access", return_value=False):
            binary.chmod(0o700)
            self.rejected()


if __name__ == "__main__":
    unittest.main()
