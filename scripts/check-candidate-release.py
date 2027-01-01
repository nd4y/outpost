#!/usr/bin/env python3
"""Adversarial checks on a real selected CI candidate; originals stay unchanged."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("outpost_candidate_package", Path(__file__).with_name("package-release.py"))
packager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packager)
verifier = packager.verifier


def select(root):
    _, d = verifier.document(root / "candidate.json")
    return verifier.selection(d["repository"], d["commit"], d["runId"], d["runAttempt"], d["nativeArchitecture"])


def clone(root, work):
    target = Path(tempfile.mkdtemp(prefix="candidate-case-", dir=work)) / "copy"
    # Test outputs can be separate bind mounts on the same physical HDD.
    # Independent copies also keep adversarial edits away from the original.
    shutil.copytree(root, target, copy_function=shutil.copyfile)
    return target


def replace(path, raw):
    temporary = path.with_name(path.name + ".replacement")
    temporary.write_bytes(raw)
    os.replace(temporary, path)


def reject(action):
    try:
        action()
    except (ValueError, OSError, tarfile.TarError):
        return
    raise AssertionError("unproven candidate was accepted")


def test_selected_candidate_and_archive_roundtrip(root, digest, work):
    selected = select(root)
    result = verifier.verify(root, digest, selected)
    assert result["state"] == "VERIFIED_CANDIDATE_BYTES" and result["runtimeAcceptance"] is False
    archive = work / "roundtrip.tar.gz"
    packager.write_archive(root, set(verifier.document(root / "candidate.json")[1]["files"]) | {"candidate.json", "SHA256SUMS"}, archive)
    output = work / "roundtrip"
    assert verifier.extract(archive, output, digest, selected) == result
    for architecture in ("amd64", "arm64"):
        binary = output / "distribution" / ("linux_" + architecture) / "outpost"
        if binary.exists(): assert binary.stat().st_mode & 0o777 == 0o755
    second = work / "roundtrip2.tar.gz"
    packager.write_archive(root, set(verifier.document(root / "candidate.json")[1]["files"]) | {"candidate.json", "SHA256SUMS"}, second)
    assert hashlib.sha256(archive.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest()


def test_independent_commit_run_architecture_and_digest_selection(root, digest, work):
    selected = select(root)
    reject(lambda: verifier.verify(root, "0" * 64, selected))
    for name, wrong in {"commit": "0" * 40, "runId": selected["runId"] + 1, "runAttempt": selected["runAttempt"] + 1,
                        "repository": "example/other", "nativeArchitecture": "arm64" if selected["nativeArchitecture"] == "amd64" else "amd64"}.items():
        changed = dict(selected, **{name: wrong})
        reject(lambda: verifier.verify(root, digest, changed))


def test_changed_unlisted_and_symlinked_candidate_files(root, digest, work):
    selected = select(root)
    for kind in ("changed", "unlisted", "link"):
        target = clone(root, work)
        note = target / "notes/en/release-notes.md"
        if kind == "changed": replace(note, b"changed candidate note")
        elif kind == "unlisted": (target / "unexpected.key").write_bytes(b"synthetic fixture marker, never upload")
        else:
            note.unlink()
            note.symlink_to(root / "notes/en/release-notes.md")
        reject(lambda: verifier.verify(target, digest, selected))


def test_sbom_and_binary_binding_cannot_be_relabelled(root, digest, work):
    target = clone(root, work)
    sbom = target / "sbom/sbom-manifest.json"
    raw, d = verifier.document(sbom)
    selected = select(root)
    assert d["format"] == "outpost-distribution-sbom-2"
    _, candidate = verifier.document(target / "candidate.json")

    def bind(receipt):
        # Refresh the outer checksums, leaving the build's module claims intact.
        for name, item in receipt["files"].items():
            measured = verifier.distribution.measure(sbom.parent / name)
            candidate["files"]["sbom/" + name] = measured
            item["sha256"] = measured["sha256"]
        replace(sbom, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode())
        measured = verifier.distribution.measure(sbom)
        candidate["files"]["sbom/sbom-manifest.json"] = measured
        candidate["sbomManifestSHA256"] = measured["sha256"]
        return rebind(target, candidate)

    first = next(iter(d["files"].values()))
    first["artifactSHA256"] = "0" * 64
    new_digest = bind(d)
    reject(lambda: verifier.verify(target, new_digest, selected))
    assert raw != sbom.read_bytes()

    host = selected["nativeArchitecture"]
    other = "arm64" if host == "amd64" else "amd64"
    arch = other if f"linux_{other}-outpost.cdx.json" in d["files"] else host
    name = f"linux_{arch}-outpost.cdx.json"
    path = sbom.parent / name
    original, bom = verifier.document(path, 4 << 20)
    modules = [c for c in bom["components"] if c["name"] != "std"]
    count = d["files"][name]["moduleCount"]
    assert type(count) is int and count == len(modules) > 0

    def invalid(data=original, **claims):
        receipt = json.loads(raw)
        receipt["files"][name].update(claims)
        replace(path, data)
        changed = bind(receipt)
        reject(lambda: verifier.verify(target, changed, selected))

    def relabel(data, before, after):
        changed = data.replace(("goarch=" + before).encode(), ("goarch=" + after).encode())
        assert changed != data
        return changed

    invalid(relabel(original, arch, host if arch == other else other))
    invalid(moduleCount=count + 1)
    invalid(modulesSHA256=hashlib.sha256(b"different module inventory").hexdigest())
    module = next(c for c in modules if "@" + c["version"] + "?" in c["purl"])
    index = bom["components"].index(module)
    bom["components"].insert(index, module)
    invalid(json.dumps(bom).encode())
    del bom["components"][index:index + 2]
    invalid(json.dumps(bom).encode())
    module["purl"] = module["purl"].replace("@" + module["version"] + "?", "@v999.0.0?")
    module["version"] = "v999.0.0"
    bom["components"].insert(index, module)
    invalid(json.dumps(bom).encode())

    # Historical generators emitted the host architecture even for cross builds.
    legacy = json.loads(raw)
    legacy["format"] = "outpost-distribution-sbom-1"
    for filename, item in legacy["files"].items():
        del item["moduleCount"], item["modulesSHA256"]
        data = (root / "sbom" / filename).read_bytes()
        if item["artifact"].startswith("linux_" + other + "/"):
            data = relabel(data, other, host)
        replace(sbom.parent / filename, data)
    legacy_digest = bind(legacy)
    archive = work / "legacy-sbom.tar.gz"
    packager.write_archive(target, set(candidate["files"]) | {"candidate.json", "SHA256SUMS"}, archive)
    result = verifier.extract(archive, work / "legacy-sbom", legacy_digest, selected)
    assert result["state"] == "VERIFIED_CANDIDATE_BYTES" and result["runtimeAcceptance"] is False


def rebind(root, d):
    raw = (json.dumps(d, indent=2, sort_keys=True) + "\n").encode()
    replace(root / "candidate.json", raw)
    digest = hashlib.sha256(raw).hexdigest()
    sums = {name: value["sha256"] for name, value in d["files"].items()}
    sums["candidate.json"] = digest
    replace(root / "SHA256SUMS", "".join(value + "  " + name + "\n" for name, value in sorted(sums.items())).encode())
    return digest


def test_bootstrap_and_both_guides_belong_to_the_selected_candidate(root, digest, work):
    target = clone(root, work)
    selected = select(root)
    _, manifest = verifier.document(target / "candidate.json")
    checked = verifier.verify(target, digest, selected)
    assert checked["format"] == verifier.FORMAT
    assert set(checked["workerGuideSHA256"]) == verifier.GUIDES
    spec = importlib.util.spec_from_file_location("container_check", Path(__file__).with_name("check-container.py"))
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    read = lambda: runner.read_bootstrap(target / "distribution", checked["bootstrapScriptSHA256"])
    payload, origin = read()
    assert origin == "candidate" and payload == (packager.ROOT / "scripts/bootstrap-worker.py").read_bytes()
    for name in sorted(verifier.GUIDES):
        assert (target / name).read_bytes() == (packager.ROOT / "docs" / name.removeprefix("notes/")).read_bytes()
        assert checked["workerGuideSHA256"][name] == manifest["files"][name]["sha256"]
    for name in sorted(verifier.GUIDES | {verifier.BOOTSTRAP}):
        target_file = target / name
        raw = target_file.read_bytes()
        replace(target_file, raw + b"\n")
        reject(lambda: verifier.verify(target, digest, selected))
        if name == verifier.BOOTSTRAP:
            reject(read)
        target_file.unlink()
        item = manifest["files"].pop(name)
        missing = rebind(target, manifest)
        reject(lambda: verifier.verify(target, missing, selected))
        if name == verifier.BOOTSTRAP:
            reject(read)
            target_file.symlink_to(root / name)
            reject(read)
            target_file.unlink()
        replace(target_file, raw)
        manifest["files"][name] = item
        assert rebind(target, manifest) == digest
    # Keep verification of historical downloads, without granting them an
    # installation result or falling back to an adjacent checkout.
    manifest["format"] = verifier.WORKER_FORMAT
    reject(lambda: verifier.verify(target, rebind(target, manifest), selected))
    for name in verifier.ROLES:
        del manifest["files"][name]
        (target / name).unlink()
    (target / "roles").rmdir()
    earlier = rebind(target, manifest)
    previous = verifier.verify(target, earlier, selected)
    assert previous["format"] == verifier.WORKER_FORMAT and "roleScriptSHA256" not in previous
    assert previous["bootstrapScriptSHA256"] == checked["bootstrapScriptSHA256"]
    assert previous["workerGuideSHA256"] == checked["workerGuideSHA256"]
    manifest["format"] = verifier.FORMAT
    reject(lambda: verifier.verify(target, rebind(target, manifest), selected))
    for name in verifier.GUIDES | {verifier.BOOTSTRAP}:
        del manifest["files"][name]
        (target / name).unlink()
    (target / "install").rmdir()
    manifest["format"] = verifier.LEGACY_FORMAT
    legacy = verifier.verify(target, rebind(target, manifest), selected)
    assert legacy["format"] == verifier.LEGACY_FORMAT and legacy["runtimeAcceptance"] is False
    assert "bootstrapScriptSHA256" not in legacy and "workerGuideSHA256" not in legacy
    reject(read)


def test_role_inventory_is_strict_and_bound_to_the_candidate(root, digest, work):
    selected = select(root)
    target = clone(root, work)
    _, manifest = verifier.document(target / "candidate.json")
    result = verifier.verify(target, digest, selected)
    assert result["format"] == verifier.FORMAT
    assert set(result["roleScriptSHA256"]) == verifier.ROLES
    for name in sorted(verifier.ROLES):
        original = packager.ROOT / "scripts" / name.removeprefix("roles/")
        assert (target / name).read_bytes() == original.read_bytes()
        assert result["roleScriptSHA256"][name] == hashlib.sha256(original.read_bytes()).hexdigest()
        entry = manifest["files"].pop(name)
        missing = rebind(target, manifest)
        reject(lambda: verifier.candidate_document((target / "candidate.json").read_bytes(), missing, selected))
        manifest["files"][name] = entry
    forbidden = "roles/source_console_local.py"
    manifest["files"][forbidden] = manifest["files"]["roles/source_console.py"]
    unlisted = rebind(target, manifest)
    reject(lambda: verifier.candidate_document((target / "candidate.json").read_bytes(), unlisted, selected))
    del manifest["files"][forbidden]
    assert rebind(target, manifest) == digest
    name = "roles/source_dispatch.py"
    path = target / name
    replace(path, path.read_bytes() + b"\n")
    reject(lambda: verifier.verify(target, digest, selected))
    # Even a newly selected outer digest and consistent checksums cannot
    # bind a companion script from a different checkout to this binary.
    original = manifest["files"][name]
    manifest["files"][name] = verifier.distribution.measure(path)
    mixed = rebind(target, manifest)
    reject(lambda: verifier.verify(target, mixed, selected))
    manifest["files"][name] = original
    assert rebind(target, manifest) == digest
    path.unlink()
    path.symlink_to(root / "roles/source_dispatch.py")
    reject(lambda: verifier.verify(target, digest, selected))


def test_role_preparation_preserves_inputs_and_rejects_reuse(root, digest, work):
    selected = select(root)
    spec = importlib.util.spec_from_file_location("role_prep", Path(__file__).with_name("prepare-candidate-roles.py"))
    stage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stage)
    directory = work / "private roles"
    _, manifest = verifier.document(root / "candidate.json")
    commands = ["source-schedule-pass", "source-run", "source-next", "source-status",
                "source-checkpoint", "worker-report-init", "management-run [--report-pull INPUT]",
                "worker-run [--report-pull PROFILE]"]
    help_data = dict(sourceProgress="outpost-source-progress-1", scheduleProgress="outpost-source-progress-1",
                     commands=commands)
    stage.check_commands(help_data)
    reject(lambda: stage.check_commands(dict(help_data, sourceProgress="unavailable")))
    for name in ("worker-run", "management-run"):
        incompatible = [entry.replace("--report-pull", "--report-pull-unknown")
                        if entry.startswith(name + " ") else entry for entry in commands]
        reject(lambda: stage.check_commands(dict(help_data, commands=incompatible)))
    reject(lambda: stage.prepare(root, digest, dict(selected, runId=selected["runId"] + 1), directory))
    reject(lambda: stage.prepare(root, digest, selected, root / "inside"))
    link = work / "alias"
    real = work / "owner"
    real.mkdir(mode=0o700)
    link.symlink_to(real, target_is_directory=True)
    reject(lambda: stage.prepare(root, digest, selected, link / directory.name))
    assert not directory.exists() and not (real / directory.name).exists()
    result = stage.prepare(root, digest, selected, directory)
    assert result["probePassed"] is result["started"] is result["runtimeAcceptance"] is False
    assert result["manifestSHA256"] == digest and result["commit"] == selected["commit"]
    receipt = (directory / "roles.json").read_bytes()
    assert result.pop("receiptSHA256") == hashlib.sha256(receipt).hexdigest() and result == json.loads(receipt)
    for role, files in (("web", verifier.WEB), ("source", verifier.SOURCE | {"outpost"}),
                        ("report-setup", verifier.SETUP)):
        path = directory / role
        assert path.stat().st_mode & 0o777 == 0o500
        assert {p.name for p in path.iterdir()} == files
        for name in files:
            origin = ("distribution/linux_" + selected["nativeArchitecture"] + "/outpost"
                      if name == "outpost" else "roles/" + name)
            record = manifest["files"][origin]
            assert result["files"][role + "/" + name] == record == verifier.distribution.measure(path / name)
            assert (path / name).stat().st_mode & 0o777 == (0o500 if name == "outpost" else 0o400)
    reject(lambda: stage.prepare(root, digest, selected, directory))
    assert (directory / "roles.json").read_bytes() == receipt
    # Substitute a script between verification and staging. No partial tree
    # or receipt may be produced from this inconsistent selection.
    target = clone(root, work)
    verify = stage.verifier.verify
    def changed(*args):
        checked = verify(*args)
        replace(target / "roles/management_socket.py", b"modified")
        return checked
    stage.verifier.verify = changed
    reject(lambda: stage.prepare(target, digest, selected, work / "changed"))
    assert not (work / "changed").exists()


def test_duplicate_json_and_invalid_inventory_are_rejected(root, digest, work):
    raw, d = verifier.document(root / "candidate.json")
    duplicate = b'{"format":"duplicate",' + raw.lstrip()[1:]
    reject(lambda: verifier.candidate_document(duplicate, hashlib.sha256(duplicate).hexdigest(), select(root)))
    for wrong in (None, [], {"../escape": {"bytes": 1, "sha256": "0" * 64}},
                  {"distribution/file": {"bytes": True, "sha256": "0" * 64}},
                  {"distribution/file": {"bytes": 1, "sha256": []}}):
        changed = dict(d, files=wrong)
        value = json.dumps(changed).encode()
        reject(lambda: verifier.candidate_document(value, hashlib.sha256(value).hexdigest(), select(root)))


def test_tar_paths_links_and_duplicate_members_are_rejected(root, digest, work):
    selected = select(root)
    for i, kind in enumerate(("../escape", "/absolute", "symlink", "hardlink", "duplicate")):
        archive = work / ("bad-member-" + str(i) + ".tar.gz")
        with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            member = tarfile.TarInfo(kind if kind.startswith(("/", ".")) else "candidate.json")
            if kind in ("symlink", "hardlink"):
                member.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                member.linkname = "../outside"
                tar.addfile(member)
            else:
                raw = (root / "candidate.json").read_bytes()
                member.size = len(raw)
                tar.addfile(member, io.BytesIO(raw))
                if kind == "duplicate": tar.addfile(member, io.BytesIO(raw))
        output = work / ("rejected-member-" + str(i))
        reject(lambda: verifier.extract(archive, output, digest, selected))
        assert not output.exists()


def test_special_tar_headers_are_refused_before_reading_bodies(root, digest, work):
    for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_SPARSE, tarfile.REGTYPE):
        header = tarfile.TarInfo("oversized-header")
        header.type, header.size = kind, verifier.distribution.MAX_FILE + 1
        archive = work / ("header-" + kind.hex() + ".tar.gz")
        # No extension/payload body is provided. EOF from trying to consume it
        # must fail this test: the fixed header must be refused first.
        with gzip.open(archive, "wb") as output: output.write(header.tobuf(format=tarfile.USTAR_FORMAT))
        try:
            verifier.extract(archive, work / ("header-output-" + kind.hex()), digest, select(root))
        except ValueError as error:
            assert str(error) == "unsupported or oversized candidate tar header", str(error)
        else: raise AssertionError("extension body was not refused at its fixed header")


def test_tar_member_count_and_aggregate_size_are_bounded(root, digest, work):
    archive = work / "many-headers.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for i in range(verifier.MAX_FILES + 3):
            member = tarfile.TarInfo("distribution/file" + str(i)); member.size = 1
            tar.addfile(member, io.BytesIO(b"x"))
    output = work / "many-headers"
    reject(lambda: verifier.extract(archive, output, digest, select(root)))
    assert not output.exists()
    _, d = verifier.document(root / "candidate.json")
    d["files"] = {"distribution/file" + str(i): {"bytes": verifier.distribution.MAX_FILE, "sha256": "0" * 64} for i in range(5)}
    raw = json.dumps(d).encode()
    reject(lambda: verifier.candidate_document(raw, hashlib.sha256(raw).hexdigest(), select(root)))


def test_actual_verifier_cli_uses_independent_selection(root, digest, work):
    selected = select(root)
    env = dict(os.environ, PATH="")
    command = [os.path.abspath(sys.executable), str(Path(__file__).with_name("verify-candidate-release.py")), "--root", str(root), "--sha256", digest,
               "--repository", selected["repository"], "--commit", selected["commit"], "--run-id", str(selected["runId"]),
               "--run-attempt", str(selected["runAttempt"]), "--native-architecture", selected["nativeArchitecture"]]
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=True, timeout=45)
    assert json.loads(result.stdout)["state"] == "VERIFIED_CANDIDATE_BYTES"
    bad = command.copy(); bad[bad.index("--run-id") + 1] = str(selected["runId"] + 1)
    assert subprocess.run(bad, env=env, capture_output=True, timeout=45).returncode != 0


def png_chunk(kind, payload):
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))


def png_header(color, width=1, height=1):
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, color, 0, 0, 0))


def browser_fixture(work):
    spec = importlib.util.spec_from_file_location("outpost_browser_package", Path(__file__).with_name("package-browser-evidence.py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    folder = Path(tempfile.mkdtemp(prefix="browser-allowlist-", dir=work))
    import re
    names = re.findall(r'await test\(\s*"([^"\n]+)",', (module.ROOT / "scripts/browser/check.mjs").read_text())
    focus = [{"locale": lang, "control": control, "row": row, "minimum": ratio}
             for lang, ratio in (("ru", 3.000015625), ("en", 21))
             for control in ("button", "summary") for row in (51, 50)]
    tables = {locale: {"pages": 2, "columns": 7, "rows": 61, "axHeaders": 14, "axCells": 427, "visibleCells": 427,
                       "horizontalMoves": 51, "verticalMoves": 615, "tabExits": 2} for locale in ("en", "ru")}
    reading = {locale: {"row": 51, "width": 320, "height": 800, "fontPx": 32,
                        "lines": lines, "visibleLines": lines, "moves": moves, "downKeys": moves - 2}
               for locale, lines, moves in (("en", 47, 31), ("ru", 55, 39))}
    (folder / "result.json").write_text(json.dumps({"state": "PASS", "cases": names, "privateExtra": "SYNTHETIC_PRIVATE_SENTINEL",
                                                   "tableAccess": tables, "resultRead": reading,
                                                   "browser": "141.0.7390.54", "focusContrast": focus,
                                                   "url": "https://synthetic-private.invalid", "html": "<p>PRIVATE_DOM</p>"}))
    for language, counts, targets in (
        ("en", {"rules": 2, "nodes": 7, "colorContrastNodes": 3},
         {"unlocated": 1, "cells": [[1, 1, 1, 0], [1, 1, 1, 1]],
          "colors": [[0, 0, 0, 255, 255, 255], None]}),
        ("ru", {"rules": 1, "nodes": 4, "colorContrastNodes": 4},
         {"unlocated": 0, "cells": [[1, 1, 1, 0], [1, 1, 2, 0], [2, 51, 3, 1], [65535, 65535, 65535, 65535]],
          "colors": [[117, 117, 117, 255, 255, 255], [255, 255, 255, 0, 0, 0],
                     [10, 11, 255, 255, 255, 255], [124, 114, 144, 255, 255, 255]]}),
    ):
        (folder / f"axe-{language}.json").write_text(json.dumps({
            "violations": [], "incomplete": counts, "tableTargets": targets,
        }))
    # One-pixel packaging inputs only. Include both Chromium color layouts
    # and grayscale with alpha, with one stream split across IDAT chunks.
    for name in module.SCREENSHOTS:
        color = {"desktop-en.png": 2, "text-200.png": 6}.get(name, 4)
        data = zlib.compress(b"\x00" + b"\xff" * {2: 3, 4: 2, 6: 4}[color])
        png = (png_header(color) + png_chunk(b"sRGB", b"\x00") + png_chunk(b"IDAT", data[:3])
               + png_chunk(b"IDAT", data[3:]) + png_chunk(b"IEND", b""))
        (folder / name).write_bytes(png)
    (folder / "owner.key").write_text("SYNTHETIC_PRIVATE_SENTINEL")
    (folder / "ready.json").write_text("SYNTHETIC_PRIVATE_SENTINEL")
    return module, folder


def test_browser_publication_allowlist_excludes_private_fixture_files(root, digest, work):
    module, folder = browser_fixture(work)
    output, archive = work / "visual-allowlist", work / "visual-allowlist.tar.gz"
    receipt = module.package(folder, output, archive, select(root))
    assert receipt["manualAcceptance"] is False
    assert {p.name for p in output.iterdir()} == module.SCREENSHOTS | {"visual-evidence.json"}
    with tarfile.open(archive) as tar:
        assert set(tar.getnames()) == module.SCREENSHOTS | {"visual-evidence.json"}
        for member in tar:
            raw = tar.extractfile(member).read()
            assert all(value not in raw for value in (b"SYNTHETIC_PRIVATE_SENTINEL", b"synthetic-private.invalid", b"PRIVATE_DOM"))
    evidence = json.loads((output / "visual-evidence.json").read_text())
    assert evidence["state"] == "AUTOMATED_PASS_VISUAL_REVIEW_PENDING"
    assert evidence["dimensions"] == {name: {"width": 1, "height": 1} for name in module.SCREENSHOTS}
    for name in module.SCREENSHOTS:
        assert (output / name).read_bytes() == (folder / name).read_bytes()
    assert evidence["manualKeyboardAcceptance"] is False and evidence["productAcceptance"] is False
    original = json.loads((folder / "result.json").read_text())
    assert evidence["browser"] == receipt["browser"] == original["browser"]
    assert evidence["focusContrast"] == receipt["focusContrast"] == original["focusContrast"]
    assert len(evidence["focusContrast"]) == 8
    assert evidence["tableAccess"] == receipt["tableAccess"] == original["tableAccess"]
    assert evidence["resultRead"] == receipt["resultRead"] == original["resultRead"]
    for helper in ("table-access", "maintenance-form", "maintenance-journal", "painted-contrast", "cell-paint"):
        name = f"scripts/browser/{helper}.mjs"
        assert evidence["source"][name] == module.verifier.distribution.measure(module.ROOT / name)["sha256"]
    for fixture in ("http", "ui_browser", "command_retry"):
        name = f"internal/management/{fixture}_linux_test.go"
        assert evidence["source"][name] == module.verifier.distribution.measure(module.ROOT / name)["sha256"]
    assert evidence["axeViolations"] == {"en": 0, "ru": 0}
    assert evidence["axeIncomplete"] == receipt["axeIncomplete"] == {
        "en": {"rules": 2, "nodes": 7, "colorContrastNodes": 3},
        "ru": {"rules": 1, "nodes": 4, "colorContrastNodes": 4},
    }
    # Independent WCAG sRGB reference values. Channels 10 and 11 straddle
    # 0.04045, and the final sample passes by less than one millionth.
    expected = {"en": [21, None], "ru": [4.607518093747377, 21, 8.383987205164035, 4.500000635232022]}
    assert evidence["axeTableTargets"] == receipt["axeTableTargets"]
    assert set(evidence["axeTableTargets"]) == set(expected)
    for lang, reference in expected.items():
        original_targets = json.loads((folder / f"axe-{lang}.json").read_text())["tableTargets"]
        actual = evidence["axeTableTargets"][lang]
        ratios = actual["ratios"]
        assert actual == {**original_targets, "ratios": ratios}
        assert isinstance(ratios, list) and len(ratios) == len(reference)
        for value, wanted in zip(ratios, reference):
            if wanted is None:
                assert value is None
            else:
                assert type(value) in (float, int) and abs(value - wanted) <= 1e-14

    # Even an empty manual-review queue from axe cannot certify the keyboard journey.
    empty = {"rules": 0, "nodes": 0, "colorContrastNodes": 0}
    no_targets = {"unlocated": 0, "cells": [], "colors": []}
    for lang in ("en", "ru"):
        (folder / f"axe-{lang}.json").write_text(json.dumps({
            "violations": [], "incomplete": empty, "tableTargets": no_targets,
        }))
    output = work / "visual-no-incomplete"
    receipt = module.package(folder, output, work / "visual-no-incomplete.tar.gz", select(root))
    evidence = json.loads((output / "visual-evidence.json").read_text())
    assert evidence["axeIncomplete"] == receipt["axeIncomplete"] == {"en": empty, "ru": empty}
    assert evidence["axeTableTargets"] == receipt["axeTableTargets"] == {
        lang: {**no_targets, "ratios": []} for lang in ("en", "ru")
    }
    assert evidence["state"] == "AUTOMATED_PASS_VISUAL_REVIEW_PENDING"
    assert receipt["manualAcceptance"] is False
    assert evidence["manualKeyboardAcceptance"] is False and evidence["productAcceptance"] is False


def test_browser_publication_requires_exact_keyboard_measurements(root, digest, work):
    module, folder = browser_fixture(work)
    path = folder / "result.json"
    initial = json.loads(path.read_text())
    focus = initial["focusContrast"]
    invalid = [{key: value for key, value in initial.items() if key != field}
               for field in ("browser", "focusContrast", "tableAccess", "resultRead")]
    tables = initial["tableAccess"]
    invalid.extend({**initial, "tableAccess": value}
                   for value in (None, [], {"en": tables["en"]}, {**tables, "fr": tables["en"]}))
    for patch in ({"horizontalMoves": 0}, {"verticalMoves": True}, {"pages": 1},
                  {"verticalMoves": 65536}, {"axCells": 427.0}, {"visibleCells": 426},
                  {"axHeaders": 13}, {"tabExits": 1}, {"raw": "SYNTHETIC_PRIVATE_SENTINEL"}):
        invalid.append({**initial, "tableAccess": {**tables, "ru": {**tables["ru"], **patch}}})
    reading = initial["resultRead"]
    invalid.extend({**initial, "resultRead": value} for value in (
        None, [], {"en": reading["en"]}, {"ru": reading["ru"]}, {**reading, "fr": reading["en"]},
    ))
    for locale, sample in reading.items():
        variants = [None, [], {**sample, "raw": "SYNTHETIC_PRIVATE_SENTINEL"}]
        for field in sample:
            variants.append({k: n for k, n in sample.items() if k != field})
            variants.append({**sample, field: float(sample[field])})
        variants.extend({**sample, **patch} for patch in (
            {"row": 50}, {"width": 375}, {"height": 801}, {"fontPx": 16},
            {"lines": 0, "visibleLines": 0}, {"lines": 1025, "visibleLines": 1025},
            {"visibleLines": sample["lines"] - 1}, {"visibleLines": sample["lines"] + 1},
            {"lines": True, "visibleLines": True}, {"downKeys": True}, {"downKeys": "1"},
            {"downKeys": 0}, {"downKeys": sample["moves"] + 1}, {"moves": 241},
        ))
        invalid.extend({**initial, "resultRead": {**reading, locale: value}} for value in variants)
    invalid.extend({**initial, "browser": value}
                   for value in (True, None, "141.0", "１４１.0.7390.54", "141.0.7390.54\n", "141.0.7390.54/?private"))
    invalid.extend({**initial, "focusContrast": value} for value in (
        {}, None, focus[:-1], focus + focus[:1], [focus[1], *focus[1:]], [None, *focus[1:]],
        [{k: v for k, v in focus[0].items() if k != "row"}, *focus[1:]],
    ))
    # A rounded value of 3.000 can conceal a measurement below the threshold.
    for patch in ({"row": 51.0}, {"row": 52}, {"control": "link"}, {"locale": "de"},
                  {"locale": []}, {"minimum": 2.999999}, {"minimum": 21.000001},
                  {"minimum": True}, {"minimum": "3.5"}, {"minimum": 10 ** 400},
                  {"note": "SYNTHETIC_PRIVATE_SENTINEL"}):
        invalid.append({**initial, "focusContrast": [{**focus[0], **patch}, *focus[1:]]})
    for i, bad in enumerate(invalid):
        output, archive = work / f"bad-focus-{i}", work / f"bad-focus-{i}.tar.gz"
        path.write_text(json.dumps(bad))
        reject(lambda: module.package(folder, output, archive, select(root)))
        assert not output.exists() and not archive.exists()

    # Keep both inclusive result-reading limits even with a full contrast review queue.
    limits = {"en": {**reading["en"], "lines": 1, "visibleLines": 1, "moves": 1, "downKeys": 1},
              "ru": {**reading["ru"], "lines": 1024, "visibleLines": 1024, "moves": 240, "downKeys": 240}}
    path.write_text(json.dumps({**initial, "resultRead": limits}))
    full = {"rules": 1, "nodes": 4096, "colorContrastNodes": 4096}
    targets = {"en": {"unlocated": 4096, "cells": [], "colors": []},
               "ru": {"unlocated": 0, "cells": [[1, row, 1, 0] for row in range(1, 4097)], "colors": [None] * 4096}}
    for lang, values in targets.items():
        (folder / f"axe-{lang}.json").write_text(json.dumps({
            "violations": [], "incomplete": full, "tableTargets": values,
        }))
    output = work / "visual-full-queue"
    receipt = module.package(folder, output, work / "visual-full-queue.tar.gz", select(root))
    evidence = json.loads((output / "visual-evidence.json").read_text())
    assert evidence["axeTableTargets"] == receipt["axeTableTargets"] == {
        lang: {**values, "ratios": [None] * len(values["cells"])} for lang, values in targets.items()
    }
    assert evidence["focusContrast"] == receipt["focusContrast"] == focus
    assert evidence["tableAccess"] == receipt["tableAccess"] == tables
    assert evidence["resultRead"] == receipt["resultRead"] == limits
    assert evidence["manualKeyboardAcceptance"] is False and receipt["manualAcceptance"] is False


def test_browser_publication_refuses_failed_stale_and_linked_inputs(root, digest, work):
    for i, kind in enumerate(("failed", "stale", "link")):
        module, folder = browser_fixture(work)
        if kind in ("failed", "stale"):
            result = json.loads((folder / "result.json").read_text())
            if kind == "failed": result["state"] = "FAIL"
            else: result["cases"].pop()
            (folder / "result.json").write_text(json.dumps(result))
        else:
            screen = folder / "desktop-en.png"; screen.unlink(); screen.symlink_to(folder / "owner.key")
        reject(lambda: module.package(folder, work / ("bad-visual-" + str(i)), work / ("bad-visual-" + str(i) + ".tar.gz"), select(root)))

    module, folder = browser_fixture(work)
    screen = folder / "text-200.png"  # Last in the allowlist. No partial output on failure.
    header, end = png_header(6), png_chunk(b"IEND", b"")
    row = b"\x00\xff\xff\xff\xff"
    data = zlib.compress(row)
    chunk = png_chunk(b"IDAT", data)
    broken = data[:-1] + bytes([data[-1] ^ 1])
    invalid_images = [
        header[:24], header + end, header + chunk, header + chunk + end[:-1], header + chunk + end + b"x",
        header + chunk[:-1] + bytes([chunk[-1] ^ 1]) + end,  # Chunk CRC.
        header + png_chunk(b"IDAT", broken) + end,  # Bad zlib checksum with a good chunk CRC.
        header + png_chunk(b"IDAT", data[:-1]) + end,  # All pixels, incomplete zlib trailer.
        header + chunk + chunk + end,  # Second zlib stream.
        header + png_chunk(b"IDAT", zlib.compress(row[:-1])) + end,
        header + png_chunk(b"IDAT", zlib.compress(row * 2)) + end,
        header + png_chunk(b"IDAT", zlib.compress(b"\x05" + row[1:])) + end,
        png_header(6, 8192, 100000) + chunk + end,
    ]
    for i, bad in enumerate(invalid_images):
        screen.write_bytes(bad)
        output, archive = work / f"bad-png-{i}", work / f"bad-png-{i}.tar.gz"
        reject(lambda: module.package(folder, output, archive, select(root)))
        assert not output.exists() and not archive.exists()

    def locations(unlocated, cells):
        return {"unlocated": unlocated, "cells": cells, "colors": [None] * len(cells)}

    counts = {"rules": 1, "nodes": 3, "colorContrastNodes": 3}
    cell, child = [1, 2, 3, 0], [1, 2, 3, 2]
    targets = locations(1, [cell, child])
    valid = {"violations": [], "incomplete": counts, "tableTargets": targets}
    invalid = [
        {**valid, "violations": [{"id": "color-contrast"}]},
        {"violations": [], "tableTargets": targets},
        {"violations": [], "incomplete": counts},
        {"incomplete": counts, "tableTargets": targets},
        {**valid, "url": "https://synthetic-private.invalid"},
        {**valid, "incomplete": {**counts, "html": "<p>PRIVATE_DOM</p>"}},
        {**valid, "incomplete": [{"id": "color-contrast", "nodes": []}]},
        {**valid, "incomplete": {"rules": 0, "nodes": 0}, "tableTargets": locations(0, [])},
        {**valid, "incomplete": {"rules": 0, "nodes": 0, "colorContrastNodes": 0},
         "tableTargets": {"unlocated": 0, "colors": []}},
        {**valid, "incomplete": {"rules": 0, "nodes": 0, "colorContrastNodes": 0},
         "tableTargets": {"unlocated": 0, "cells": []}},
        {**valid, "incomplete": {"rules": 1, "nodes": 4097, "colorContrastNodes": 4097},
         "tableTargets": locations(4096, [cell])},
    ]
    for patch in ({"rules": True}, {"colorContrastNodes": -1}, {"nodes": 3.0},
                  {"rules": 0}, {"rules": 4}, {"colorContrastNodes": 4},
                  {"colorContrastNodes": 2}, {"rules": 2}, {"rules": 3, "colorContrastNodes": 2}):
        broken = {**counts, **patch}
        # Isolate count validation from the independent coordinate checks.
        invalid.append({**valid, "incomplete": broken,
                        "tableTargets": locations(max(0, broken["colorContrastNodes"]), [])})
    for malformed in (
        None, [], {}, {"cells": [cell, child, [2, 2, 3, 0]], "colors": [None] * 3},
        {"unlocated": 3, "colors": []}, {"unlocated": 1, "cells": [cell, child]},
        {**targets, "url": "SYNTHETIC_PRIVATE_SENTINEL"},
        {**targets, "ratios": [None, None]},
        locations(-1, [cell, child, [2, 2, 3, 0], [2, 2, 3, 1]]),
        locations(4, []), {"unlocated": 3, "cells": {}, "colors": []},
        locations(1, [cell, cell]), locations(1, [cell]), locations(1, [cell, child, [2, 2, 3, 0]]),
    ):
        invalid.append({**valid, "tableTargets": malformed})
    for value in (True, 1.0, "1", None):
        invalid.append({**valid, "tableTargets": {**targets, "unlocated": value}})
    bad_cells = [None, "1234", {"html": "SYNTHETIC_PRIVATE_SENTINEL"}, [], cell[:-1], [*cell, 1]]
    for index in range(4):
        for value in (-1, 65536, True, 1.0, "1", None, 0 if index < 3 else False):
            bad_cells.append([*cell[:index], value, *cell[index + 1:]])
    for value in bad_cells:
        invalid.append({**valid, "tableTargets": {**targets, "cells": [value, child]}})
    for colors in (None, {}, [], [None], [None] * 3):
        invalid.append({**valid, "tableTargets": {**targets, "colors": colors}})
    black_white = [0, 0, 0, 255, 255, 255]
    bad_samples = [
        False, "ffffff", {"html": "SYNTHETIC_PRIVATE_SENTINEL"}, [], black_white[:-1], [*black_white, 255],
        [119, 119, 119, 255, 255, 255],
        [154, 108, 90, 255, 255, 255],  # 4.499999851006519, which rounds to 4.5.
    ]
    # Keep the other channels at high contrast to isolate each input type and bound.
    for sample in (black_white, black_white[::-1]):
        for index, channel in enumerate(sample):
            for value in ((-1, False, True, 0.0, "0", None) if channel == 0 else (256,)):
                bad_samples.append([*sample[:index], value, *sample[index + 1:]])
    for sample in bad_samples:
        invalid.append({**valid, "tableTargets": {**targets, "colors": [None, sample]}})
    for lang in ("en", "ru"):
        module, folder = browser_fixture(work)
        path = folder / f"axe-{lang}.json"
        for i, bad in enumerate(invalid):
            path.write_text(json.dumps(bad))
            output, archive = work / f"bad-axe-{lang}-{i}", work / f"bad-axe-{lang}-{i}.tar.gz"
            reject(lambda: module.package(folder, output, archive, select(root)))
            assert not output.exists() and not archive.exists()


TESTS = [test_selected_candidate_and_archive_roundtrip, test_independent_commit_run_architecture_and_digest_selection,
         test_changed_unlisted_and_symlinked_candidate_files, test_sbom_and_binary_binding_cannot_be_relabelled,
         test_bootstrap_and_both_guides_belong_to_the_selected_candidate,
         test_role_inventory_is_strict_and_bound_to_the_candidate, test_role_preparation_preserves_inputs_and_rejects_reuse,
         test_duplicate_json_and_invalid_inventory_are_rejected, test_tar_paths_links_and_duplicate_members_are_rejected,
         test_special_tar_headers_are_refused_before_reading_bodies, test_tar_member_count_and_aggregate_size_are_bounded,
         test_actual_verifier_cli_uses_independent_selection,
         test_browser_publication_allowlist_excludes_private_fixture_files,
         test_browser_publication_refuses_failed_stale_and_linked_inputs,
         test_browser_publication_requires_exact_keyboard_measurements]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    if (not args.work.is_absolute() or args.work.exists() or args.work.is_symlink()
            or args.work.parent.resolve(strict=True) != args.work.parent or args.work.is_relative_to(args.root)):
        raise ValueError("new separate test directory required")
    selected = select(args.root)
    verifier.verify(args.root, args.sha256, selected)
    args.work.mkdir(mode=0o700)
    results = []
    for test in TESTS:
        test(args.root, args.sha256, args.work)
        results.append({"name": test.__name__, "state": "PASS"})
        print("PASS " + test.__name__, flush=True)
    verifier.verify(args.root, args.sha256, selected)
    print(json.dumps({"checks": results, "originalPreserved": True, "runtimeAcceptance": False}, sort_keys=True))


if __name__ == "__main__":
    main()
