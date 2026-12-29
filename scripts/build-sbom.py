#!/usr/bin/env python3
"""Generate CycloneDX BOMs for a verified Outpost distribution on Linux."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("outpost_candidate", Path(__file__).with_name("verify-candidate-release.py"))
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
verifier = candidate.distribution

TOOL_VERSION = "1.12.0"
TOOL_ARCHIVES = {
    "x86_64": (9930001, "004b9f5cc595b797fb5423e2ae4c97bcf0f18c712ed2faee1640b09e5efd6d15"),
    "aarch64": (9179402, "b6dd6424755e61c0f7fcd36074fbb78798a33c52f1bd35dd177ba62eccadf404"),
}


def extract_generator(archive, destination):
    if platform.system() != "Linux" or platform.machine() not in TOOL_ARCHIVES:
        raise ValueError("unsupported native SBOM generator platform")
    size, digest = TOOL_ARCHIVES[platform.machine()]
    with verifier.regular(archive, size) as source:
        raw = source.read(size + 1)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("CycloneDX generator archive digest mismatch")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
        member = source.getmember("cyclonedx-gomod")
        if not member.isfile() or not 0 < member.size <= 32 << 20:
            raise ValueError("invalid CycloneDX generator member")
        with source.extractfile(member) as binary, destination.open("xb") as output:
            shutil.copyfileobj(binary, output)
    destination.chmod(0o700)


def linked_modules(build, name, architecture, go_version):
    main = build.get("Main") if isinstance(build, dict) else None
    if (not isinstance(main, dict) or main.get("Path") != candidate.MODULE or main.get("Replace") is not None
            or build.get("Path") != candidate.MODULE + "/cmd/" + name or build.get("GoVersion") != go_version
            or not isinstance(build.get("Settings"), list) or not isinstance(build.get("Deps"), list)
            or not build["Deps"]):
        raise ValueError("unexpected Go build identity")
    settings = {}
    for entry in build["Settings"]:
        if (not isinstance(entry, dict) or not isinstance(entry.get("Key"), str)
                or not entry["Key"] or entry["Key"] in settings):
            raise ValueError("missing or duplicate Go build setting")
        settings[entry["Key"]] = entry.get("Value")
    if settings.get("GOOS") != "linux" or settings.get("GOARCH") != architecture or settings.get("CGO_ENABLED") != "0":
        raise ValueError("unexpected Go build target")
    deps = {}
    for dep in build["Deps"]:
        if (not isinstance(dep, dict) or dep.get("Replace") is not None
                or not isinstance(dep.get("Path"), str) or not dep["Path"] or dep["Path"] in deps
                or not isinstance(dep.get("Version"), str) or not dep["Version"].startswith("v")):
            raise ValueError("missing, replaced or duplicate Go module")
        deps[dep["Path"]] = dep["Version"]
    return deps


def validate_inventory(bom, build, name, architecture, go_version, revision, generator_arch):
    expected = linked_modules(build, name, architecture, go_version)
    modules = candidate.inventory_modules(bom, name, architecture, go_version, revision, generator_arch)
    if modules != expected:
        raise ValueError("CycloneDX inventory differs from linked Go modules")
    return bom


def generate(root, manifest_hash, generator_archive, output):
    if (not output.is_absolute() or output.parent.resolve(strict=True) != output.parent
            or output.is_relative_to(root) or output.exists() or output.is_symlink()):
        raise ValueError("SBOM output must be a new absolute directory outside the distribution")
    selected = verifier.verify(root, manifest_hash)
    with verifier.regular(root / "manifest.json", 2 << 20) as source:
        raw = source.read((2 << 20) + 1)
    if hashlib.sha256(raw).hexdigest() != manifest_hash:
        raise ValueError("selected manifest changed")
    manifest = json.loads(raw, object_pairs_hook=verifier.unique)
    records = {}
    offline = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", GOENV="off", GOWORK="off")
    with tempfile.TemporaryDirectory(prefix="outpost-sbom-") as scratch:
        work = Path(scratch)
        generator = work / "cyclonedx-gomod"
        extract_generator(generator_archive, generator)
        output.mkdir(mode=0o700)
        for architecture in selected["architectures"]:
            for name in ("outpost", "outpost-kit"):
                artifact = "linux_" + architecture + "/" + name
                binary = work / name
                with verifier.regular(root / artifact, verifier.MAX_FILE) as source, binary.open("wb") as target:
                    shutil.copyfileobj(source, target)
                if verifier.measure(binary) != manifest["files"][artifact]:
                    raise ValueError("selected binary changed before SBOM generation")
                binary.chmod(0o500)
                generated = subprocess.run(
                    [str(generator), "bin", "-json", "-output-version", "1.6", "-noserial", "-notimestamp",
                     "-std", "-version", selected["revision"], str(binary)],
                    env=offline, stdout=subprocess.PIPE, check=True, timeout=45,
                ).stdout
                info = subprocess.run(
                    ["go", "version", "-m", "-json", str(binary)], env=offline,
                    stdout=subprocess.PIPE, check=True, timeout=30,
                ).stdout
                if not 0 < len(info) <= 4 << 20 or verifier.measure(binary) != manifest["files"][artifact]:
                    raise ValueError("invalid Go metadata or changed binary")
                build = json.loads(info, object_pairs_hook=verifier.unique)
                binary.unlink()
                if not 0 < len(generated) <= 4 << 20:
                    raise ValueError("invalid SBOM size")
                bom = json.loads(generated, object_pairs_hook=verifier.unique)
                generator_arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
                validate_inventory(bom, build, name, architecture, manifest["goVersion"], selected["revision"], generator_arch)
                generated = (json.dumps(bom, sort_keys=True, indent=2) + "\n").encode()
                if len(generated) > 4 << 20:
                    raise ValueError("normalized SBOM too large")
                inventory = artifact.replace("/", "-") + ".cdx.json"
                with (output / inventory).open("xb") as f:
                    f.write(generated)
                records[inventory] = {
                    "sha256": hashlib.sha256(generated).hexdigest(),
                    "artifact": artifact,
                    "artifactSHA256": manifest["files"][artifact]["sha256"],
                    **candidate.module_binding(linked_modules(build, name, architecture, manifest["goVersion"])),
                }
    receipt = {"format": candidate.SBOM_V2, "revision": selected["revision"],
               "sourceDigest": selected["sourceDigest"], "manifestSHA256": manifest_hash,
               "generator": "cyclonedx-gomod " + TOOL_VERSION, "files": records}
    with (output / "sbom-manifest.json").open("x", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--generator-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.root, args.manifest_sha256, args.generator_archive, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
