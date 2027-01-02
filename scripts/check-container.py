#!/usr/bin/env python3
"""Run bounded synthetic installation/recovery checks on a native Linux Docker host.

Requires independently selected current/previous distributions and a native,
static cmd/outpost test executable. Never loads a real profile or contacts peers.
All fixture material stays in a new private work directory. Only containers
created by this invocation are removed; images and evidence are retained.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import uuid

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("outpost_verify", Path(__file__).with_name("verify-release.py"))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
MEMORY = 768 << 20
TMPFS = "/tmp:rw,nosuid,nodev,noexec,size=67108864,mode=1777"
LABEL = "org.outpost.synthetic-check"
REVISION_LABEL = "org.opencontainers.image.revision"
CLI_FORMAT = "outpost-cli-1"
KIT_FORMAT = "outpost-filekit-1"


def command(args, timeout=45, env=None):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError("bounded command failed: " + result.stderr[-2400:])
    return result.stdout


def write_json(path, value):
    with path.open("x", encoding="utf-8") as output:
        os.chmod(path, 0o600)
        json.dump(value, output, sort_keys=True)
        output.write("\n")


def verify_upgrade_pair(current, previous, arch):
    for selected in (current, previous):
        if arch not in selected["architectures"]:
            raise ValueError("selected distribution lacks native architecture")
        # CI builds the previous checkout with a source-bound development revision.
        if selected["revision"].startswith("dev-") and selected["revision"] != "dev-" + selected["sourceDigest"]:
            raise ValueError("development revision differs from selected sources")
    if current["sourceDigest"] == previous["sourceDigest"] or current["revision"] == previous["revision"]:
        raise ValueError("upgrade requires distinct selected source versions")


def verify_image_revision(config, revision):
    labels = config.get("Labels")
    if not isinstance(labels, dict) or labels.get(REVISION_LABEL) != revision:
        raise ValueError("OCI revision differs from selected manifest")


def outpost_result(stdout, revision, operation):
    report = json.loads(stdout, object_pairs_hook=verifier.unique)
    if (not isinstance(report, dict) or report.get("format") != CLI_FORMAT
            or report.get("revision") != revision or not isinstance(report.get("result"), dict)):
        raise ValueError(f"unexpected outpost {operation} report or revision")
    result = report["result"]
    if operation == "version" and (result.get("revision") != revision or result.get("cli") != CLI_FORMAT
                                    or result.get("fileKit") != KIT_FORMAT):
        raise ValueError("unexpected outpost version or supported formats")
    return result


def kit_result(stdout, revision, operation):
    report = json.loads(stdout, object_pairs_hook=verifier.unique)
    if (not isinstance(report, dict) or report.get("format") != KIT_FORMAT
            or report.get("operation") != operation or report.get("revision") != revision
            or "result" not in report):
        raise ValueError("unexpected outpost-kit report or revision")
    return report["result"]


def verify_kit_restore(stdout, revision, size):
    result = kit_result(stdout, revision, "restore")
    if not isinstance(result, dict) or type(result.get("size")) is not int or result["size"] != size:
        raise ValueError("unexpected outpost-kit restore size")


def verify_replica_restore(stdout, revision, generation, size):
    result = outpost_result(stdout, revision, "restore-replica")
    summary = {"files": 1, "directories": 0, "symlinks": 0, "aliases": 0, "bytes": size, "implicitDirectories": 0}
    if (result.get("generation") != generation or result.get("checkpointMatch") is not True
            or any(type(result.get(key)) is not int or result[key] != 1 for key in ("epoch", "sequence"))
            or result.get("restored") != summary or any(type(v) is not int for v in result["restored"].values())):
        raise ValueError("replica recovery differs from the selected generation or sample")


def verify_reader_mounts(info, image, mounts):
    # Docker may report the private scratch tmpfs separately from the bind mounts.
    actual = sorted((m["Source"], m["Destination"], m["RW"]) for m in info["Mounts"] if m["Type"] == "bind")
    expected = sorted((str(path), dest, not readonly) for path, dest, readonly in mounts)
    if (info["Image"] != image or actual != expected or any(
            m["Type"] != "bind" and (m["Type"], m["Destination"]) != ("tmpfs", "/tmp") for m in info["Mounts"])):
        raise ValueError("unexpected recovery image or mounts")


def prepare_recovery_key(s, meta):
    # Only the key exporter sees the original owner. Each reader gets a whole
    # dedicated directory, since localfs rejects file mounts crossing its root.
    private, recovery = s.fixture / "recovery-private", s.work / "reader-key"
    recovery.mkdir(mode=0o700)
    mounts = [(private, "/writer", True), (recovery, "/recovery", False)]
    result, name = s.once(s.image, ["recovery-key", "--owner", "/writer/owner.json", "--dest", "/recovery/owner.json"],
                          entrypoint="/outpost-kit", user=f"{s.uid}:{s.gid}", mounts=mounts)
    verify_reader_mounts(s.inspect(name), s.image, mounts)
    if kit_result(result.stdout, s.current["revision"], "recovery-key") is not None:
        raise ValueError("unexpected recovery-key report")
    verify_recovery_key(s, meta)


def verify_recovery_key(s, meta):
    recovery = s.work / "reader-key"
    if set(recovery.iterdir()) != {recovery / "owner.json"}:
        raise ValueError("unexpected recovery-key files")
    with verifier.regular(s.fixture / "recovery-private" / "owner.json", 4096) as stream:
        owner = json.load(stream, object_pairs_hook=verifier.unique)
    with verifier.regular(recovery / "owner.json", 4096) as stream:
        key = json.load(stream, object_pairs_hook=verifier.unique)
    if (not isinstance(owner, dict) or not owner.pop("signingKey", None) or key != owner
            or set(key) != {"format", "domain", "master", "verifyKey"}
            or key["format"] != KIT_FORMAT or key["domain"] != meta["trust"]["domain"]):
        raise ValueError("expected only the recovery material for the selected owner")


class Suite:
    def __init__(self, args):
        self.args = args
        self.arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
        self.uid, self.gid = os.getuid(), os.getgid()
        if self.uid == 0 or self.gid == 0:
            raise ValueError("run as the explicit non-root owner of a fresh fixture directory")
        self.work = args.work
        if (not self.work.is_absolute() or self.work.exists() or self.work.is_symlink()
                or not self.work.parent.is_dir() or self.work.parent.resolve() != self.work.parent):
            raise ValueError("new absolute work directory with an existing nonsymlink parent required")
        self.current = verifier.verify(args.root, args.manifest_sha256)
        self.bootstrap, self.bootstrap_origin = read_bootstrap(args.root, args.candidate_bootstrap_sha256)
        if (args.candidate_manifest_sha256 is None) != (args.candidate_bootstrap_sha256 is None):
            raise ValueError("candidate manifest and bootstrap pins must be supplied together")
        if self.bootstrap_origin == "candidate":
            with verifier.regular(args.root.parent / "candidate.json", 2 << 20) as stream:
                raw = stream.read((2 << 20) + 1)
            if len(raw) > 2 << 20 or hashlib.sha256(raw).hexdigest() != args.candidate_manifest_sha256:
                raise ValueError("candidate manifest changed")
            selected = json.loads(raw, object_pairs_hook=verifier.unique)
            if (selected["format"] not in ("outpost-ci-candidate-2", "outpost-ci-candidate-3")
                    or selected["distributionManifestSHA256"] != args.manifest_sha256
                    or selected["files"]["install/bootstrap-worker.py"] != {"sha256": args.candidate_bootstrap_sha256, "bytes": len(self.bootstrap)}):
                raise ValueError("candidate distribution or bootstrap differs from selection")
        self.previous = verifier.verify(args.previous_root, args.previous_manifest_sha256)
        with verifier.regular(args.root / "manifest.json", 2 << 20) as manifest:
            raw = manifest.read()
        if hashlib.sha256(raw).hexdigest() != args.manifest_sha256:
            raise ValueError("selected manifest changed")
        self.payloads = json.loads(raw)["files"]
        verify_upgrade_pair(self.current, self.previous, self.arch)
        verifier.builder.verify_elf(args.fixture_binary, self.arch)
        os.mkdir(self.work, 0o700)
        self.token = uuid.uuid4().hex
        self.containers = []
        self.results = []
        self.fixture = self.work / "fixtures" / "container-fixture-current"
        self.fixture.parent.mkdir(mode=0o700)
        self.image = (prepare_candidate(self) if self.bootstrap_origin == "candidate"
                      else self.build_image(args.root, self.current, "current"))
        self.old_image = self.build_image(args.previous_root, self.previous, "previous")
        helper = self.work / "helper"
        helper.mkdir(mode=0o700)
        shutil.copyfile(args.fixture_binary, helper / "fixture")
        (helper / "Dockerfile").write_text("FROM scratch\nCOPY --chmod=0555 fixture /fixture\nUSER 65532:65532\nENTRYPOINT [\"/fixture\"]\n", encoding="utf-8")
        self.helper_image = self.docker_build(helper, "fixture")

    def docker_build(self, root, name, extra=(), revision=None):
        output = command(["docker", "build", "--quiet", "--network=none", "--pull=false", "--platform", "linux/" + self.arch,
                          "--label", LABEL + "=" + self.token, *extra, str(root)], timeout=90).strip().splitlines()[-1]
        return self.record_image(output, name, revision)

    def record_image(self, output, name, revision):
        info = json.loads(command(["docker", "image", "inspect", output]))[0]
        assert info["Architecture"] == self.arch and info["Os"] == "linux"
        if revision is not None:
            verify_image_revision(info["Config"], revision)
        write_json(self.work / (name + "-image.json"), {"id": info["Id"], "architecture": info["Architecture"], "config": info["Config"]})
        return info["Id"]

    def build_image(self, root, manifest, name):
        image = self.docker_build(root, name, ["--build-arg", "TARGETARCH=" + self.arch,
                                               "--build-arg", "REVISION=" + manifest["revision"]], revision=manifest["revision"])
        verifier.verify(root, manifest["manifestSHA256"])
        return image

    def create(self, image, args, mounts=(), user=None, readonly=True, nnp=True, entrypoint=None, env=()):
        name = "outpost-check-" + self.token[:12] + "-" + str(len(self.containers))
        options = ["docker", "create", "--name", name, "--label", LABEL + "=" + self.token, "--network=none", "--cgroupns=private",
                   "--cpus=1", "--memory=" + str(MEMORY), "--memory-swap=" + str(MEMORY), "--pids-limit=128", "--cap-drop=ALL",
                   "--tmpfs", TMPFS, "--log-driver=local", "--log-opt=max-size=1m", "--log-opt=max-file=2"]
        if user is not None:
            options += ["--user", user]
        if readonly:
            options += ["--read-only"]
        if nnp:
            options += ["--security-opt=no-new-privileges"]
        if entrypoint:
            options += ["--entrypoint", entrypoint]
        for source, dest, ro in mounts:
            if source.is_symlink() or not source.exists() or "," in str(source):
                raise ValueError("pre-existing nonsymlink bind source required")
            options += ["--mount", "type=bind,src=" + str(source) + ",dst=" + dest + (",readonly" if ro else "")]
        for name_value in env:
            options += ["--env", name_value]
        command([*options, image, *args])
        self.containers.append(name)
        return name

    def inspect(self, name):
        result = json.loads(command(["docker", "inspect", name]))[0]
        assert result["Config"]["Labels"].get(LABEL) == self.token
        return result

    def once(self, image, args, expected=0, **kwargs):
        name = self.create(image, args, **kwargs)
        result = subprocess.run(["docker", "start", "--attach", name], capture_output=True, text=True, timeout=45)
        state = self.inspect(name)["State"]
        assert not state["Running"] and not state["OOMKilled"]
        if state["ExitCode"] != expected or result.returncode != expected:
            raise AssertionError("container " + name + " exit=" + str(state["ExitCode"]) + " stdout=" + result.stdout[:1200] + " stderr=" + result.stderr[:1200])
        return result, name

    def result(self, name, **values):
        self.results.append({"test": name, "state": "PASS", **values})
        print("PASS " + name, flush=True)

    def worker_mounts(self, data_readonly=False, *, fixture=None):
        fixture = self.fixture if fixture is None else fixture
        return [(fixture / "data", "/var/lib/outpost", data_readonly), (fixture / "private", "/run/outpost", True)]

    def worker(self, operation, extra=(), old=False, expected=0, **kwargs):
        return self.once(self.old_image if old else self.image,
                         [operation, *([] if old else ["--require-isolation"]), "--bootstrap", "/run/outpost/worker.json", *extra],
                         expected=expected, user=str(self.uid) + ":" + str(self.gid), mounts=kwargs.pop("mounts", self.worker_mounts()), **kwargs)

    def restore_kit(self, image, revision, meta, *, persistent=False):
        # The standalone kit has kit.json, not the versions/ tree used by inspect.
        # Each stage has a fresh bounded tmpfs. Only the final recovery persists.
        mounts = [(self.fixture / "standalone-kit", "/kit", True),
                  (self.work / "reader-key", "/run/recovery", True)]
        destination = "/tmp/standalone"
        if persistent:
            output = self.work / "standalone-output"
            output.mkdir(mode=0o700)
            mounts.append((output, "/restored", False))
            destination = "/restored/standalone"
        result, name = self.once(image, ["restore", "--owner", "/run/recovery/owner.json", "--store", "/kit",
                                         "--version", meta["version"], "--dest", destination],
                                 entrypoint="/outpost-kit", user=str(self.uid) + ":" + str(self.gid), mounts=mounts)
        verify_reader_mounts(self.inspect(name), image, mounts)
        verify_kit_restore(result.stdout, revision, meta["bytes"])

    def cleanup(self):
        for name in reversed(self.containers):
            # No wildcard, general pruning, shared image removal or host change.
            self.inspect(name)
            command(["docker", "rm", "--force", name])


def test_image_and_enforced_isolation(s):
    result, name = s.once(s.image, ["runtime-check"])
    observation = outpost_result(result.stdout, s.current["revision"], "runtime-check")
    assert observation["uid"] == 65532 and observation["effectiveUid"] == 65532
    assert observation["violations"] == [] and not observation["runtimeAcceptance"]
    assert observation["networkNamespace"] != os.stat("/proc/self/ns/net").st_ino
    assert observation["memory"] == {"state": "LIMITED", "value": MEMORY}
    assert observation["swap"] == {"state": "LIMITED"}
    assert observation["pids"] == {"state": "LIMITED", "value": 128}
    assert observation["cpuQuota"]["value"] == observation["cpuPeriod"]
    info = s.inspect(name)
    host = info["HostConfig"]
    assert host["NetworkMode"] == "none" and not host["Privileged"] and not host["Devices"]
    assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["PortBindings"]
    assert not [m for m in info["Mounts"] if m["Type"] == "bind"]
    archive_path = s.work / "image-root.tar"
    command(["docker", "export", "--output", str(archive_path), name])
    binaries = set()
    with tarfile.open(archive_path) as archive:
        for member in archive:
            assert not member.mode & 0o6000 and not any("capability" in k for k in member.pax_headers)
            if member.isfile() and member.mode & 0o111:
                # Docker exports these generated mountpoint placeholders as
                # empty regular files. They contain no executable payload.
                if member.name in (".dockerenv", "dev/console", "etc/hostname", "etc/hosts", "etc/resolv.conf"):
                    assert member.size == 0
                    continue
                assert member.name in ("outpost", "outpost-kit")
                binaries.add(member.name)
                assert hashlib.sha256(archive.extractfile(member).read()).hexdigest() == s.payloads["linux_" + s.arch + "/" + member.name]["sha256"]
            assert member.name not in ("bin/sh", "bin/bash", "usr/bin/apt", "sbin/apk")
    assert binaries == {"outpost", "outpost-kit"}
    write_json(s.work / "isolation.json", observation)
    s.result("image_and_enforced_isolation", architecture=s.arch)


def test_unsafe_runtime_rejected_before_profile(s):
    for overrides in ({"user": "0:0"}, {"readonly": False}, {"nnp": False}):
        result, _ = s.once(s.image, ["worker-init", "--require-isolation", "--bootstrap", "/missing-private-profile"], expected=5, **overrides)
        assert json.loads(result.stderr)["error"]["code"] == "CAPABILITY_UNAVAILABLE"
    s.result("unsafe_runtime_rejected_before_profile", cases=3)


def prepare_empty_fixture(s, fixture):
    s.once(s.helper_image, ["-test.run=^TestContainerPackagingFixture$", "-test.count=1"],
           user=str(s.uid) + ":" + str(s.gid), mounts=[(fixture.parent, "/fixtures", False)],
           env=["OUTPOST_CONTAINER_FIXTURE=/fixtures/" + fixture.name])
    meta = json.loads((fixture / "metadata.json").read_text())
    if any((fixture / "data").iterdir()):
        raise ValueError("expected an empty installation volume")
    return meta


def prepare_installation(s, fixture):
    meta = prepare_empty_fixture(s, fixture)
    mounts = [(fixture / "data", "/var/lib/outpost", False), (fixture / "private", "/run/outpost", False)]
    for args in (["volume-probe", "--store", "/var/lib/outpost", "--output", "/run/outpost/probe.json"],
                 ["volume-enroll", "--store", "/var/lib/outpost", "--input", "/run/outpost/probe.json", "--node", meta["node"], "--epoch", "1", "--output", "/run/outpost/binding.json"]):
        s.once(s.image, [*args, "--require-isolation"], user=str(s.uid) + ":" + str(s.gid), mounts=mounts)
    bootstrap = json.loads((fixture / "private/bootstrap-template.json").read_text())
    bootstrap["volume"] = json.loads((fixture / "private/binding.json").read_text())
    write_json(fixture / "private/worker.json", bootstrap)
    return meta, bootstrap["volume"]


def stage_replica(s, stage):
    s.once(s.helper_image, ["-test.run=^TestContainerPackagingFixture$", "-test.count=1"],
           user=str(s.uid) + ":" + str(s.gid), mounts=[(s.fixture.parent, "/fixtures", False), (s.fixture / "data", "/var/lib/outpost", False)],
           env=["OUTPOST_CONTAINER_FIXTURE=/fixtures/container-fixture-current", "OUTPOST_CONTAINER_FIXTURE_STAGE=" + stage])


def test_explicit_installation(s):
    meta, _ = prepare_installation(s, s.fixture)
    # First real initialization and revision1 use the previous candidate.
    s.worker("worker-init", old=True)
    s.worker("config-apply", ["--input", "/run/outpost/policy.json"], old=True)
    stage_replica(s, "seed")
    assert not (s.fixture / "source-store").exists() and not (s.fixture / "sample.input").exists()
    prepare_recovery_key(s, meta)
    s.result("explicit_installation", node=meta["node"], clearSourceAbsent=True)


def run_cached_worker(s, stage, fixture, meta, old, revision):
    image = s.old_image if old else s.image
    expected = (s.previous if old else s.current)["revision"]
    state_path = fixture / "data/worker/state/worker.json"
    bind_mounts = s.worker_mounts(fixture=fixture)
    prior = state_path.stat()
    name = s.create(image, ["worker-run", *([] if old else ["--require-isolation"]), "--bootstrap", "/run/outpost/worker.json"],
                    user=str(s.uid) + ":" + str(s.gid), mounts=bind_mounts)
    command(["docker", "start", name])
    deadline = time.monotonic() + 45
    while True:
        running = s.inspect(name)
        if not running["State"]["Running"]:
            raise AssertionError(f"{stage} worker exited before policy admission: {running['State']['ExitCode']}")
        with state_path.open("rb") as f:
            current = os.fstat(f.fileno())
            observed = json.load(f)
        replaced = (current.st_ino, current.st_ctime_ns) != (prior.st_ino, prior.st_ctime_ns)
        if replaced and observed["phase"] == "ACTIVE" and observed["configurationRevision"] == revision:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"{stage} did not admit cached revision {revision}: "
                                 f"{observed['phase']} revision {observed['configurationRevision']}")
        time.sleep(0.25)
    mounts = {(m["Destination"], m["RW"]) for m in running["Mounts"] if m["Type"] == "bind"}
    assert mounts == {("/var/lib/outpost", True), ("/run/outpost", False)}
    result, _ = s.worker("worker-status", old=old, mounts=bind_mounts)
    if running["Image"] != image:
        raise ValueError(f"{stage} worker started from the wrong image")
    status = outpost_result(result.stdout, expected, "worker-status")
    if (status["phase"] != "ACTIVE" or type(status["configurationRevision"]) is not int
            or status["configurationRevision"] != revision or status["node"] != meta["node"]):
        raise AssertionError(f"{stage} worker reported a different node, phase or configuration revision")
    command(["docker", "stop", "--time", "10", name], timeout=15)
    stopped = s.inspect(name)["State"]
    assert not stopped["Running"] and not stopped["OOMKilled"] and stopped["ExitCode"] == 0
    return status


def test_cached_start_upgrade_stop_and_rollback(s):
    meta = json.loads((s.fixture / "metadata.json").read_text())
    replica = s.fixture / "data" / Path(meta["replica"]).relative_to("/var/lib/outpost")
    def closure():
        return {p.relative_to(replica).as_posix(): verifier.builder.digest_file(p) for folder in ("catalogs", "objects") for p in (replica / folder).rglob("*") if p.is_file()}
    before = closure()
    assert before
    for stage, old, revision in (("previous", True, 1), ("current", False, 2), ("rollback", True, 2)):
        image = s.old_image if old else s.image
        expected = (s.previous if old else s.current)["revision"]
        result, _ = s.once(image, ["version"])
        outpost_result(result.stdout, expected, "version")
        s.restore_kit(image, expected, meta)
        if stage == "current":
            s.worker("config-apply", ["--input", "/run/outpost/policy-next.json"])
        status = run_cached_worker(s, stage, s.fixture, meta, old, revision)
        assert closure() == before
        write_json(s.work / (stage + "-status.json"), status)
    s.result("cached_start_upgrade_stop_and_rollback", ciphertextObjects=len(before), revision=2)


def volume_snapshot(root):
    # Detect replacements and metadata changes even if the bytes are restored.
    entries = {}
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError("unexpected entry type in installation volume")
        digest = verifier.measure(path)["sha256"] if stat.S_ISREG(info.st_mode) else None
        entries[path.relative_to(root).as_posix()] = (info.st_ino, info.st_mode, info.st_ctime_ns, digest)
    return entries


def read_bootstrap(root, expected):
    # Direct development checks can run against an unpackaged build. A
    # downloaded candidate must provide its own independently pinned bytes.
    if expected is None:
        path = Path(__file__).with_name("bootstrap-worker.py")
        origin = "checkout"
    else:
        path = root.parent / "install/bootstrap-worker.py"
        if root.name != "distribution" or path.parent.resolve(strict=True) != path.parent:
            raise ValueError("expected the verified candidate bootstrap directory")
        origin = "candidate"
    limit = 128 << 10
    with verifier.regular(path, limit) as source:
        script = source.read(limit + 1)
    if not 0 < len(script) <= limit or (expected is not None and hashlib.sha256(script).hexdigest() != expected):
        raise ValueError("worker bootstrap differs from the selected candidate")
    return script, origin


def bootstrap_reply(s, args, reject, cwd=None):
    # Approved preparation includes the bounded local image build and inspection.
    timeout = 240 if "--prepare-candidate" in args and "--approve" in args else 100
    p = subprocess.run([sys.executable, "-I", "-B", "-O", "-", *args], input=s.bootstrap,
                       capture_output=True, timeout=timeout, cwd=cwd)
    if reject:
        if p.returncode != 1 or p.stdout or not p.stderr.startswith(b"Worker bootstrap failed."):
            raise AssertionError("incorrect bootstrap refusal")
        return
    if p.returncode or p.stderr:
        raise AssertionError("bootstrap failed during " + ("application" if "--approve" in args else "preview"))
    return json.loads(p.stdout, object_pairs_hook=verifier.unique)


def wrong_pin(value):
    return ("0" if value[0] != "0" else "1") + value[1:]


def prepare_candidate(s):
    parent = s.work / "prepared-worker"
    parent.mkdir(mode=0o700)
    data, private = parent / "data", parent / "private"
    digest, revision = s.args.candidate_manifest_sha256, s.current["revision"]
    fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        line, = [v for v in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if v.startswith("mnt_id:")]
        identity = [st.st_dev, st.st_ino, int(line.split()[1])]
    finally:
        os.close(fd)
    fsid = f"{os.statvfs(parent).f_fsid:016x}"
    before = volume_snapshot(parent)

    def invoke(*extra, pin=digest, volume=fsid, target=data, reject=False):
        args = ["--prepare-candidate", pin, "--revision", revision, "--data", str(target),
                "--private", str(private), "--data-fsid", volume, *extra]
        reply = bootstrap_reply(s, args, reject, cwd=s.args.root.parent)
        if (reject or not extra) and volume_snapshot(parent) != before:
            raise AssertionError("preparation preview or refusal changed its destination")
        return reply

    preview = invoke()
    plan = preview["planSHA256"]
    expected = dict(format="outpost-worker-prepare-1", revision=revision, architecture=s.arch, identity=f"{s.uid}:{s.gid}",
                    dataFSID=fsid, candidateSHA256=digest, dataParent=identity, privateParent=identity,
                    prepared=False, initialized=False, started=False, image=None, planSHA256=plan)
    if not re.fullmatch("[a-f0-9]{64}", plan) or json.dumps(preview, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise AssertionError("unexpected worker preparation plan")
    invoke(volume=wrong_pin(fsid), reject=True)
    invoke(pin=wrong_pin(digest), reject=True)
    invoke("--approve", wrong_pin(plan), reject=True)
    invoke("--approve", plan, target=parent / "other", reject=True)
    prepared = invoke("--approve", plan)
    image = prepared["image"]
    expected.update(prepared=True, image=image)
    if (not re.fullmatch("sha256:[a-f0-9]{64}", image) or json.dumps(prepared, sort_keys=True) != json.dumps(expected, sort_keys=True)
            or set(parent.iterdir()) != {data, private}):
        raise AssertionError("preparation differed from the reviewed plan")
    for leaf in (data, private):
        info = leaf.lstat()
        if info.st_mode != (stat.S_IFDIR | 0o700) or info.st_uid != s.uid or any(leaf.iterdir()):
            raise AssertionError("expected an empty private worker directory")
    before = volume_snapshot(parent)
    invoke("--approve", plan, reject=True)
    if s.record_image(image, "current", revision) != image:
        raise AssertionError("prepared image identity changed")
    verifier.verify(s.args.root, s.current["manifestSHA256"])
    s.prepared_worker = parent, before, fsid
    return image


def exercise_worker_bootstrap(s):
    # Use a distinct synthetic volume. The registration profile carries only
    # the node's TLS material, a public trust anchor and the selected policy.
    fixture = s.work / "bootstrap-install" / "container-fixture-clean"
    fixture.parent.mkdir(mode=0o700)
    meta = prepare_empty_fixture(s, fixture)
    data, private = fixture / "data", fixture / "private"
    (private / "policy-next.json").rename(fixture / "unselected-policy.json")
    fsid = None
    if s.bootstrap_origin == "candidate":
        files = {"ca.crt", "node.crt", "node.key", "bootstrap-template.json", "policy.json"}
        fixture, prepared, fsid = s.prepared_worker
        if {p.name for p in private.iterdir()} != files or volume_snapshot(fixture) != prepared:
            raise AssertionError("unexpected worker profile inputs")
        for name in files:
            (private / name).rename(fixture / "private" / name)
        data, private = fixture / "data", fixture / "private"
    revision = s.current["revision"]

    def invoke(*extra, reject=False, image=s.image, selected=revision, target=data, volume=fsid):
        # Execute exactly the bytes measured before building the images.
        binding = [] if volume is None else ["--data-fsid", volume]
        output = bootstrap_reply(s, ["--image", image, "--revision", selected, "--node", meta["node"],
                                     "--private", str(private), "--data", str(target), *binding, *extra], reject)
        if reject:
            return
        if (set(output) != {"format", "image", "revision", "identity", "architecture", "node",
                            "configurationRevision", "dataIdentity", "privateIdentity", "planSHA256", "initialized", "started"}
                or output["format"] != "outpost-worker-install-1" or output["image"] != image
                or output["revision"] != revision or output["architecture"] != s.arch or output["identity"] != f"{s.uid}:{s.gid}"
                or output["node"] != meta["node"] or output["initialized"] is not bool(extra) or output["started"] is not False
                or type(output["configurationRevision"]) is not int or output["configurationRevision"] != 1
                or not re.fullmatch("[a-f0-9]{64}", output["planSHA256"])):
            raise AssertionError("invalid bootstrap report")
        return output

    def snapshot():
        return volume_snapshot(data), volume_snapshot(private)

    before = snapshot()
    if fsid is not None:
        # The filesystem selected during preparation must survive handoff.
        invoke(volume=wrong_pin(fsid), reject=True)
        if snapshot() != before:
            raise AssertionError("filesystem mismatch changed a prepared volume")
    invoke(image="latest", reject=True)
    invoke(selected=s.previous["revision"], reject=True)
    preview = invoke()
    approved = preview["planSHA256"]
    invoke("--approve", wrong_pin(approved), reject=True)
    other = fixture / "different-data"
    other.mkdir(mode=0o700)
    held = volume_snapshot(other)
    invoke("--approve", approved, target=other, reject=True)
    if volume_snapshot(other) != held or snapshot() != before:
        raise AssertionError("preview or failed confirmation modified a volume")
    applied = invoke("--approve", approved)
    if applied != dict(preview, initialized=True):
        raise AssertionError("application differed from the reviewed plan")
    with verifier.regular(private / "worker.json", 65536) as f:
        binding = json.load(f, object_pairs_hook=verifier.unique)["volume"]
    marker = verifier.measure(data / ".outpost-volume-1", 1024)
    if (binding["scope"] != meta["node"] or binding["root"] != "/var/lib/outpost"
            or type(binding["rootInode"]) is not int or binding["rootInode"] != data.stat().st_ino
            or type(binding["epoch"]) is not int or binding["epoch"] != 1
            or binding["sentinelDigest"] != marker["sha256"]):
        raise AssertionError("bootstrap installed an unexpected volume")
    after = snapshot()
    invoke("--approve", approved, reject=True)
    if snapshot() != after:
        raise AssertionError("bootstrap replay changed worker state")
    status = run_cached_worker(s, "bootstrap", fixture, meta, old=False, revision=1)
    write_json(s.work / "bootstrap-status.json", status)
    print("WORKER_BOOTSTRAP_PASS refusals=5 previewWrites=0 initialized=true autoStarted=false cachedRevision=1", flush=True)
    return dict(planSHA256=approved, scriptSHA256=hashlib.sha256(s.bootstrap).hexdigest(), origin=s.bootstrap_origin,
                node=meta["node"], refusals=5, previewWrites=0, autoStarted=False, cachedRevision=1)


def test_current_clean_installation(s):
    bootstrap = exercise_worker_bootstrap(s)
    # Do not expose the upgrade fixture, even to the synthetic profile generator.
    fixture = s.work / "clean-install" / "container-fixture-clean"
    fixture.parent.mkdir(mode=0o700)
    meta, binding = prepare_installation(s, fixture)
    mounts = s.worker_mounts(fixture=fixture)
    data = fixture / "data"
    marker = data / ".outpost-volume-1"
    if (binding["scope"] != meta["node"] or type(binding["epoch"]) is not int or binding["epoch"] != 1
            or binding["sentinelDigest"] != verifier.measure(marker, 1024)["sha256"]):
        raise AssertionError("incorrect volume binding after enrollment")

    for operation, extra, flag in (("worker-init", [], "initialized"),
                                   ("config-apply", ["--input", "/run/outpost/policy.json"], "configurationAccepted")):
        result, _ = s.worker(operation, extra, mounts=mounts)
        report = outpost_result(result.stdout, s.current["revision"], operation)
        if report["node"] != meta["node"] or report[flag] is not True:
            raise AssertionError(f"current image did not confirm {operation} for the enrolled node")

    before = volume_snapshot(data)
    if "worker/state/worker.json" not in before or verifier.measure(marker, 1024)["sha256"] != binding["sentinelDigest"]:
        raise AssertionError("missing worker state or changed volume marker")
    refused, _ = s.worker("worker-init", expected=5, mounts=mounts)
    error = json.loads(refused.stderr, object_pairs_hook=verifier.unique)
    if refused.stdout.strip() or error != {"format": CLI_FORMAT, "error": {"code": "VOLUME_UNAVAILABLE", "exitCode": 5}}:
        raise AssertionError("unexpected repeated initialization result")
    if volume_snapshot(data) != before:
        raise AssertionError("refused initialization changed the enrolled volume")

    # config-apply caches the policy. Only a fresh worker process can admit it.
    status = run_cached_worker(s, "clean", fixture, meta, old=False, revision=1)
    write_json(s.work / "clean-status.json", status)
    s.result("current_clean_installation", revision=1, reinitialization="VOLUME_UNAVAILABLE", volumeUnchanged=True,
             bootstrap=bootstrap)


def test_compose_profile_preserves_runtime_constraints(s):
    env = dict(os.environ, OUTPOST_IMAGE=s.image, OUTPOST_UID=str(s.uid), OUTPOST_GID=str(s.gid),
               OUTPOST_DATA=str(s.fixture / "data"), OUTPOST_PRIVATE=str(s.fixture / "private"))
    config = json.loads(command(["docker", "compose", "-f", str(s.args.root / "compose.yaml"), "--profile", "commands", "--profile", "reports", "--profile", "telemetry", "config", "--format", "json"], env=env))
    assert set(config["services"]) == {"worker", "commands", "reports", "telemetry"}
    for service in config["services"].values():
        assert service["image"] == s.image and service["pull_policy"] == "never"
        assert service["user"] == str(s.uid) + ":" + str(s.gid) and service["read_only"]
        assert service["cgroup"] == "private" and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert float(service["cpus"]) == 1 and int(service["mem_limit"]) == MEMORY and int(service["memswap_limit"]) == MEMORY and service["pids_limit"] == 128
        assert not service.get("ports") and not service.get("devices") and not service.get("privileged") and service.get("network_mode") != "host"
        assert "--require-isolation" in service["command"] and service["tmpfs"] == [TMPFS]
        assert {(m["target"], bool(m.get("read_only"))) for m in service["volumes"]} == {("/var/lib/outpost", False), ("/run/outpost", True)}
        assert all(m["type"] == "bind" and not m["bind"].get("create_host_path", False) for m in service["volumes"])
    # Configuration expansion is separate from host admission and never starts a service.
    assert config["services"]["telemetry"]["command"][0] == "worker-telemetry-loop"
    s.result("compose_profile_preserves_runtime_constraints", services=4)


def test_missing_or_readonly_volume_fails_without_fallback(s):
    before = {p.relative_to(s.fixture / "data").as_posix(): verifier.builder.digest_file(p) for p in (s.fixture / "data").rglob("*") if p.is_file()}
    for mounts in ([(s.fixture / "private", "/run/outpost", True)], s.worker_mounts(data_readonly=True)):
        result, _ = s.worker("worker-run", mounts=mounts, expected=5)
        assert json.loads(result.stderr)["error"]["code"] == "VOLUME_UNAVAILABLE"
    after = {p.relative_to(s.fixture / "data").as_posix(): verifier.builder.digest_file(p) for p in (s.fixture / "data").rglob("*") if p.is_file()}
    assert before == after
    s.result("missing_or_readonly_volume_fails_without_fallback")


def verify_old_reader_refusal(result, before, after):
    # The pinned pre-v6 binary reports unknown replica fields as UNAVAILABLE.
    # A generic failure is insufficient without the same-volume controls.
    if (result.returncode != 7 or result.stdout or not before or before != after or
            json.loads(result.stderr, object_pairs_hook=verifier.unique) != {
                "format": CLI_FORMAT, "error": {"code": "UNAVAILABLE", "exitCode": 7}}):
        raise ValueError("unexpected previous reader result or replica mutation")


def test_branch_state_requires_current_reader(s):
    meta = json.loads((s.fixture / "metadata.json").read_text())
    seed = json.loads((s.fixture / "seed-receipt.json").read_text())
    replica = s.fixture / "data" / Path(meta["replica"]).relative_to("/var/lib/outpost")
    revision = s.current["revision"]
    versions, _ = s.once(s.image, ["version"])
    supported = outpost_result(versions.stdout, revision, "version")
    formats = ["outpost-replica-state-" + str(i) for i in range(2, 7)]
    if supported.get("replicaState") != formats[0] or supported.get("replicaStateRead") != formats:
        raise ValueError("missing replica index read contract")
    # Positive control: this old binary must have admitted revision 2 here.
    old = json.loads((s.work / "rollback-status.json").read_text())
    if old["node"] != meta["node"] or old["phase"] != "ACTIVE" or old["configurationRevision"] != 2:
        raise ValueError("missing compatible rollback control")
    stage_replica(s, "fork")
    fork = json.loads((s.fixture / "fork-receipt.json").read_text(), object_pairs_hook=verifier.unique)
    if (fork["format"] != "outpost-container-fork-1" or fork["previousFormat"] != formats[0] or
            fork["currentFormat"] != formats[-1] or fork["generation"] != seed["generation"] or
            fork["rejected"] == seed["generation"] or fork["sequence"] != 1):
        raise ValueError("missing signed catalog conflict")
    before = volume_snapshot(replica)
    refused, name = s.worker("worker-run", old=True, expected=7)
    if s.inspect(name)["Image"] != s.old_image:
        raise ValueError("unexpected previous image")
    verify_old_reader_refusal(refused, before, volume_snapshot(replica))
    current = run_cached_worker(s, "branch", s.fixture, meta, False, 2)
    write_json(s.work / "branch-status.json", current)
    status, _ = s.worker("worker-replica-conflict-status", ["--domain", meta["trust"]["domain"]])
    if outpost_result(status.stdout, revision, "worker-replica-conflict-status") != {
            "format": "outpost-replica-conflict-status-1", "state": "CONFLICT", "sequence": 1}:
        raise ValueError("current reader lost the recorded fork")
    s.result("branch_state_requires_current_reader", before=formats[0], after=formats[-1], readerContract=supported,
             previousExit=7, previousCode="UNAVAILABLE", unchangedReplicaEntries=len(before),
             currentRevision=2, generation=seed["generation"], conflictSequence=1)


def recover_prior_kit(s):
    # Create all predecessor material with the selected previous distribution.
    writer, reader = s.previous["revision"], s.current["revision"]
    if writer == reader or s.old_image == s.image:
        raise ValueError("prior kit requires distinct writer and reader images")
    root = s.work / "prior-kit"
    root.mkdir(mode=0o700)
    private, recovery, output = root / "writer", root / "recovery", root / "output"
    for directory in (private, recovery, output):
        directory.mkdir(mode=0o700)
    user = f"{s.uid}:{s.gid}"
    payload = bytes(range(256)) * 256
    digest = hashlib.sha256(payload).hexdigest()

    def previous(operation, *args, mounts=()):
        result, name = s.once(s.old_image, [operation, "--owner", "/writer/owner.json", *args],
                              entrypoint="/outpost-kit", user=user, mounts=[(private, "/writer", False), *mounts])
        if s.inspect(name)["Image"] != s.old_image:
            raise ValueError("unexpected prior kit writer image")
        return kit_result(result.stdout, writer, operation)

    owner = previous("keygen")
    if (not isinstance(owner, dict) or not isinstance(owner.get("domain"), str)
            or not re.fullmatch("[0-9a-f]{64}", owner["domain"])):
        raise ValueError("invalid prior kit domain")
    sample = root / "sample.input"
    with sample.open("xb") as source:
        os.fchmod(source.fileno(), 0o600)
        source.write(payload)
    backup = previous("backup", "--store", "/writer/store", "--source", "/sample.input", "--name", "sample.txt",
                      mounts=[(sample, "/sample.input", True)])
    sample.unlink()
    if (not isinstance(backup, dict) or type(backup.get("sourceBytes")) is not int or backup["sourceBytes"] != len(payload)
            or not isinstance(backup.get("version"), str) or not re.fullmatch("[0-9a-f]{64}", backup["version"])):
        raise ValueError("invalid prior kit backup version or source size")
    version = backup["version"]
    exported = previous("export", "--store", "/writer/store", "--version", version, "--dest", "/writer/kit")
    if not isinstance(exported, dict):
        raise ValueError("invalid prior kit export report")
    kit = private / "kit"
    with verifier.regular(kit / "kit.json", 128 << 10) as stream:
        envelope = json.load(stream, object_pairs_hook=verifier.unique)
    if (not isinstance(envelope, dict) or envelope.get("format") != KIT_FORMAT
            or envelope.get("version") != version or envelope.get("domain") != owner["domain"]):
        raise ValueError("exported kit differs from the previous backup")
    if previous("recovery-key", "--dest", "/recovery/owner.json", mounts=[(recovery, "/recovery", False)]) is not None:
        raise ValueError("invalid prior kit recovery-key report")
    if set(recovery.iterdir()) != {recovery / "owner.json"}:
        raise ValueError("unexpected prior kit recovery files")
    with verifier.regular(recovery / "owner.json", 4096) as stream:
        key = json.load(stream, object_pairs_hook=verifier.unique)
    if (not isinstance(key, dict) or set(key) != {"format", "domain", "master", "verifyKey"}
            or key["format"] != KIT_FORMAT or key["domain"] != owner["domain"]):
        raise ValueError("expected a recovery-only key for the previous kit")

    # No writer directory, signing key, source or original store in this namespace.
    mounts = [(kit, "/kit", True), (recovery, "/recovery", True), (output, "/output", False)]
    result, name = s.once(s.image, ["restore", "--owner", "/recovery/owner.json", "--store", "/kit",
                                    "--version", version, "--dest", "/output/restored"],
                          entrypoint="/outpost-kit", user=user, mounts=mounts)
    verify_reader_mounts(s.inspect(name), s.image, mounts)
    verify_kit_restore(result.stdout, reader, len(payload))
    with verifier.regular(output / "restored" / "sample.txt", len(payload)) as stream:
        restored = stream.read(len(payload) + 1)
    if restored != payload or hashlib.sha256(restored).hexdigest() != digest:
        raise ValueError("prior kit recovery differs from the original sample")
    return dict(writerRevision=writer, readerRevision=reader, version=version, bytes=len(restored), sha256=digest)


def materialize_reader_replica(s, meta, generation):
    # Copy just the chosen catalog and its closure into a single mount.
    # Mounting objects and catalogs separately fails localfs mount-ID checks.
    source = s.fixture / "data/worker" / Path(meta["replica"]).relative_to("/var/lib/outpost/worker")
    target = s.work / "reader-replica"
    target.mkdir(mode=0o700)
    for folder in ("catalogs", "objects"):
        (target / folder).mkdir(mode=0o700)

    def copy_verified(folder, digest, size=None):
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid immutable replica name")
        path = source / folder / digest
        if path.resolve(strict=True) != path:
            raise ValueError("unexpected replica input path")
        with verifier.regular(path, 8 << 20) as stream:
            raw = stream.read((8 << 20) + 1)
        if (not 0 < len(raw) <= 8 << 20 or hashlib.sha256(raw).hexdigest() != digest
                or (folder == "objects" and (type(size) is not int or len(raw) != size))):
            raise ValueError("replica input differs from its address or length")
        with (target / folder / digest).open("xb") as output:
            os.chmod(output.name, 0o600)
            output.write(raw)
        return raw

    catalog = json.loads(copy_verified("catalogs", generation), object_pairs_hook=verifier.unique)
    if len(catalog["kits"]) != 1 or catalog["kits"][0]["version"] != meta["version"]:
        raise ValueError("unexpected selected replica version")
    kit = catalog["kits"][0]
    for obj in [kit["root"], *kit["objects"]]:
        copy_verified("objects", obj["id"], obj["bytes"])
    return target


def verify_sample(parent, name, size, digest):
    output = parent / name
    if (set(parent.iterdir()) != {output} or output.is_symlink() or set(output.iterdir()) != {output / "sample.txt"}
            or verifier.measure(output / "sample.txt", size) != {"bytes": size, "sha256": digest}):
        raise ValueError("unexpected recovery output or contents")


def verify_standalone_inputs(kit):
    # Exclude state, keys or source material accidentally included in the export.
    for path, (_, mode, _, digest) in volume_snapshot(kit).items():
        if stat.S_ISDIR(mode):
            if path in (".", "objects", "versions", ".txn") or re.fullmatch("objects/[0-9a-f]{2}", path):
                continue
        elif path in ("store.json", "kit.json") or path == f"objects/{digest[:2]}/{digest}":
            continue
        raise ValueError("unexpected entry in standalone recovery kit")


def test_independent_recovery_after_source_removal(s):
    meta = json.loads((s.fixture / "metadata.json").read_text(), object_pairs_hook=verifier.unique)
    receipt = json.loads((s.fixture / "seed-receipt.json").read_text(), object_pairs_hook=verifier.unique)
    sample = b"synthetic isolated container recovery\n" * 512
    generation = receipt["generation"]
    fence = s.results[-1]
    if (any(os.path.lexists(s.fixture / item) for item in ("source-store", "sample.input"))
            or fence["test"] != "branch_state_requires_current_reader" or fence["state"] != "PASS"
            or fence["generation"] != generation or receipt["version"] != meta["version"]
            or type(meta["bytes"]) is not int or meta["bytes"] != len(sample)
            or receipt["sha256"] != meta["digest"] or meta["digest"] != hashlib.sha256(sample).hexdigest()):
        raise ValueError("missing source removal or inconsistent recovery fixture")
    with verifier.regular(s.fixture / "recovery-private" / "trust.json", 65536) as stream:
        trust = json.load(stream, object_pairs_hook=verifier.unique)
    if trust != meta["trust"] or set(trust) != {"domain", "repository", "epoch", "writer", "maintenance"}:
        raise ValueError("unexpected public replica trust")
    verify_recovery_key(s, meta)
    verify_standalone_inputs(s.fixture / "standalone-kit")
    trust_dir = s.work / "reader-trust"
    trust_dir.mkdir(mode=0o700)
    write_json(trust_dir / "trust.json", trust)
    replica = materialize_reader_replica(s, meta, generation)
    output = s.work / "replica-output"
    output.mkdir(mode=0o700)
    mounts = [(replica, "/replica", True), (s.work / "reader-key", "/run/recovery", True),
              (trust_dir, "/run/trust", True), (output, "/restored", False)]
    result, name = s.once(s.image, ["restore-replica", "--require-isolation", "--store", "/replica", "--generation", generation,
                                   "--key", "/run/recovery/owner.json", "--trust", "/run/trust/trust.json", "--output", "/restored/replica"],
                          user=f"{s.uid}:{s.gid}", mounts=mounts)
    verify_reader_mounts(s.inspect(name), s.image, mounts)
    verify_replica_restore(result.stdout, s.current["revision"], generation, meta["bytes"])
    s.restore_kit(s.image, s.current["revision"], meta, persistent=True)
    for method in ("replica", "standalone"):
        verify_sample(s.work / (method + "-output"), method, meta["bytes"], meta["digest"])
    prior = recover_prior_kit(s)
    print(f"READER_ISOLATION_PASS outputs=2 signing=false source=false workerState=false bytes={meta['bytes']}", flush=True)
    s.result("independent_recovery_after_source_removal", generation=generation, sha256=meta["digest"],
             bytes=meta["bytes"], priorKit=prior)


TESTS = [test_image_and_enforced_isolation, test_unsafe_runtime_rejected_before_profile, test_explicit_installation,
         test_cached_start_upgrade_stop_and_rollback, test_compose_profile_preserves_runtime_constraints,
         test_missing_or_readonly_volume_fails_without_fallback, test_current_clean_installation,
         test_branch_state_requires_current_reader, test_independent_recovery_after_source_removal]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "previous-root", "work", "fixture-binary"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--previous-manifest-sha256", required=True)
    parser.add_argument("--candidate-bootstrap-sha256")
    parser.add_argument("--candidate-manifest-sha256")
    args = parser.parse_args()
    suite = Suite(args)
    try:
        for test in TESTS:
            test(suite)
        write_json(suite.work / "receipt.json", {"format": "outpost-container-check-1", "architecture": suite.arch,
                   "current": suite.current, "previous": suite.previous, "image": suite.image, "previousImage": suite.old_image,
                   "checks": suite.results, "pending": ["cold-host-boot-order", "production-infrastructure-admission", "full-product-acceptance"], "fullProductAcceptance": False})
        print("CONTAINER_PASS " + suite.arch, flush=True)
    finally:
        suite.cleanup()


if __name__ == "__main__":
    main()
