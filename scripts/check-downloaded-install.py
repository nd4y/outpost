#!/usr/bin/env python3
"""Verify a selected ZIP, probe role files explicitly or install the native worker."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("candidate", HERE / "verify-candidate-release.py")
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)

CASES = (
    "image_and_enforced_isolation", "unsafe_runtime_rejected_before_profile", "explicit_installation",
    "cached_start_upgrade_stop_and_rollback", "compose_profile_preserves_runtime_constraints",
    "missing_or_readonly_volume_fails_without_fallback", "current_clean_installation",
    "branch_state_requires_current_reader", "independent_recovery_after_source_removal",
)


def sha256(value):
    return isinstance(value, str) and value != "0" * 64 and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def selection_fields(record):
    return candidate.selection(record["repository"], record["commit"], record["runId"],
                               record["runAttempt"], record["nativeArchitecture"])


def unpack_download(selection, metadata, artifact, output):
    selected = selection_fields(selection)
    arch = selected["nativeArchitecture"]
    artifact_id = selection["artifactId"]
    name = "outpost-candidate-{commit}-{nativeArchitecture}-{runId}-{runAttempt}".format(**selected)
    url = "https://github.com/{repository}/actions/runs/{runId}/artifacts/".format(**selected) + str(artifact_id)
    workflow = metadata.get("workflow_run")
    if (selection.get("format") != "outpost-ci-artifact-selection-1" or selection.get("kind") not in candidate.WORKER_FORMATS
            or type(artifact_id) is not int or not 1 <= artifact_id < 1 << 64 or selection.get("artifactURL") != url
            or not all(sha256(selection.get(k)) for k in ("artifactSHA256", "archiveSHA256", "manifestSHA256"))
            or metadata.get("expired") is not False or metadata.get("name") != name
            or type(metadata.get("id")) is not int or metadata["id"] != artifact_id
            or metadata.get("digest") != "sha256:" + selection["artifactSHA256"]
            or not isinstance(workflow, dict) or type(workflow.get("id")) is not int
            or workflow["id"] != selected["runId"] or workflow.get("head_sha") != selected["commit"]):
        raise ValueError("the Actions artifact does not match the recorded selection")
    if (not artifact.is_absolute() or not output.is_absolute() or output.parent.resolve(strict=True) != output.parent
            or output.exists() or output.is_symlink()):
        raise ValueError("an absolute ZIP and fresh output in a real directory are required")
    with candidate.distribution.regular(artifact, candidate.MAX_TOTAL) as source:
        if (type(metadata.get("size_in_bytes")) is not int or metadata["size_in_bytes"] != os.fstat(source.fileno()).st_size
                or hashlib.file_digest(source, "sha256").hexdigest() != selection["artifactSHA256"]):
            raise ValueError("download size or digest changed")
        source.seek(0)
        try:
            with zipfile.ZipFile(source) as package:
                files = package.infolist()
                if len(files) != 1:
                    raise ValueError("unexpected ZIP members")
                member = files[0]
                if (member.orig_filename != "outpost-candidate-" + arch + ".tar.gz"
                        or stat.S_IFMT(member.external_attr >> 16) not in (0, stat.S_IFREG)
                        or not 0 < member.file_size <= candidate.MAX_TOTAL or member.flag_bits & 1
                        or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                    raise ValueError("unexpected ZIP member name, size or type")
                digest = hashlib.sha256()
                with tempfile.NamedTemporaryFile(dir=output.parent) as temp, package.open(member) as payload:
                    for part in iter(lambda: payload.read(1 << 20), b""):
                        if temp.tell() + len(part) > member.file_size:
                            raise ValueError("archive size changed")
                        digest.update(part)
                        temp.write(part)
                    if temp.tell() != member.file_size or digest.hexdigest() != selection["archiveSHA256"]:
                        raise ValueError("candidate archive differs from upload selection")
                    temp.flush()
                    os.link(temp.name, output)
        except (zipfile.BadZipFile, FileExistsError) as exc:
            raise ValueError("invalid or conflicting download") from exc


# These are the fields reported by the selected current image. Historical
# images and archive-only verification need not expose the current interface.
READ_RANGES = {
    "workerRead": ("worker", 1, 4), "configRead": ("control", 1, 2),
    "ingressRegistryRead": ("ingress-registry", 1, 2), "fileKitRead": ("filekit", 1, 2),
    "managementReportRead": ("management-report", 1, 10),
    "replicaStateRead": ("replica-state", 2, 6),
}
READER_LISTS = {
    key: [f"outpost-{family}-{n}" for n in range(first, last + 1)]
    for key, (family, first, last) in READ_RANGES.items()
}
# The first journal shares the peer protocol identifier. Only the index has its own family.
READER_LISTS["peerJournalRead"] = ["outpost-peer-1", "outpost-peer-journal-2"]
FORMAT_KEYS = {
    "cli", "worker", "managementService", "managementSnapshot", "ownerRecoveryPackage",
    "processIsolation", "recovery", "bootstrap", "config", "sourceSettlement", "sourceReceiptRecovery",
    "sourcePrepared", "preparedExport", "preparedMetadataExport", "generation", "fileKit", "replicaState", *READER_LISTS,
}
BEGIN = "<!-- outpost-reader-contract-1 -->"
END = "<!-- /outpost-reader-contract-1 -->"


def note_formats(raw):
    text = raw.decode("utf-8").replace("\r\n", "\n")
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError("one reader contract per language is required")
    _, _, marked = text.partition(BEGIN)
    value, end, _ = marked.partition(END)
    lines = value.strip("\n").split("\n")
    if (not end or not value.startswith("\n") or not value.endswith("\n")
            or len(lines) < 3 or lines[0] != "```json" or lines[-1] != "```"):
        raise ValueError("malformed reader contract block")
    formats = json.loads("\n".join(lines[1:-1]), object_pairs_hook=candidate.distribution.unique)
    if not isinstance(formats, dict) or set(formats) != FORMAT_KEYS:
        raise ValueError("unexpected reader contract fields")
    for key in FORMAT_KEYS - READER_LISTS.keys():
        if not isinstance(formats[key], str) or not re.fullmatch(r"outpost-[a-z]+(?:-[a-z]+)*-[1-9][0-9]*", formats[key]):
            raise ValueError("invalid format identifier")
    for key, readers in READER_LISTS.items():
        if formats[key] != readers:
            raise ValueError("unexpected reader compatibility list")
    return formats


def selected_reader_notes(root, selection):
    # Re-bind the exact bytes parsed here to the independently selected
    # manifest, even if a file changed since extraction.
    with candidate.distribution.regular(root / "candidate.json", candidate.MAX_DOCUMENT) as source:
        manifest = candidate.candidate_document(source.read(candidate.MAX_DOCUMENT + 1),
                                                selection["manifestSHA256"], selection_fields(selection))
    contracts, digests = {}, {}
    for name in sorted(candidate.NOTES):
        with candidate.distribution.regular(root / name, candidate.MAX_MATERIAL) as source:
            raw = source.read(candidate.MAX_MATERIAL + 1)
        digests[name] = hashlib.sha256(raw).hexdigest()
        if manifest["files"][name] != {"sha256": digests[name], "bytes": len(raw)}:
            raise ValueError("reader documentation differs from the selected candidate")
        contracts[name] = note_formats(raw)
    if contracts["notes/en/release-notes.md"] != contracts["notes/ru/release-notes.md"]:
        raise ValueError("reader contracts disagree between languages")
    return contracts["notes/en/release-notes.md"], digests


def verified_download(args, *, require_native):
    _, selection = candidate.document(args.selection)
    _, metadata = candidate.document(args.metadata)
    selected = selection_fields(selection)
    if not __debug__:
        raise ValueError("candidate verification requires assertions enabled")
    if require_native:
        native = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
        if native != selected["nativeArchitecture"]:
            raise ValueError("a native runner is required for installation")
    if not args.work.is_absolute() or args.work.parent.resolve(strict=True) != args.work.parent:
        raise ValueError("a new absolute work directory is required")
    args.work.mkdir(mode=0o700)
    archive, root = args.work / "download.tar.gz", args.work / "selected"
    unpack_download(selection, metadata, args.artifact, archive)
    checked = candidate.extract(archive, root, selection["manifestSHA256"], selected)
    if (checked["state"] != "VERIFIED_CANDIDATE_BYTES" or checked["runtimeAcceptance"] is not False
            or checked["manifestSHA256"] != selection["manifestSHA256"]):
        raise ValueError("candidate verification did not complete")
    worker_materials(selection, checked)
    return selection, root, checked, selected_reader_notes(root, selection)


def test_downloaded_candidate_verification(args):
    selection, root, checked, (_, notes) = verified_download(args, require_native=False)
    proof = {**checked, "selectedRoot": str(root), "notesSHA256": notes}
    for key in ("artifactId", "artifactSHA256", "archiveSHA256"):
        proof[key] = selection[key]
    print("DOWNLOADED_CANDIDATE_VERIFIED " + json.dumps(proof, sort_keys=True), flush=True)


def test_downloaded_candidate_install(args):
    selection, root, checked, reader_notes = verified_download(args, require_native=True)
    selected = selection_fields(selection)
    native = selected["nativeArchitecture"]
    script_digest = checked["bootstrapScriptSHA256"]
    install = args.work / "native"
    subprocess.run([sys.executable, "-I", "-B", str(HERE / "check-container.py"),
                    "--root", str(root / "distribution"), "--manifest-sha256", checked["distributionManifestSHA256"],
                    "--candidate-bootstrap-sha256", script_digest,
                    "--candidate-manifest-sha256", selection["manifestSHA256"],
                    "--previous-root", str(args.previous_root), "--previous-manifest-sha256", args.previous_manifest_sha256,
                    "--fixture-binary", str(args.fixture_binary), "--work", str(install)], check=True)
    raw, receipt = candidate.document(install / "receipt.json")
    _, clean = candidate.document(install / "clean-status.json")
    _, branch = candidate.document(install / "branch-status.json")
    previous = candidate.distribution.verify(args.previous_root, args.previous_manifest_sha256)
    _, bootstrap = candidate.document(install / "bootstrap-status.json")
    proof = verify_installation(selection, checked, receipt, clean, branch, previous, bootstrap, reader_notes)
    proof["receiptSHA256"] = hashlib.sha256(raw).hexdigest()
    print(f"PREPARED_WORKER_PASS revision={selected['commit']} arch={native}", flush=True)
    print("DOWNLOADED_CANDIDATE_PASS " + json.dumps(proof, sort_keys=True), flush=True)


def worker_materials(selection, checked):
    guides = checked.get("workerGuideSHA256")
    script = checked.get("bootstrapScriptSHA256")
    kind = selection.get("kind")
    if (kind not in candidate.WORKER_FORMATS or checked.get("format") != kind
            or checked.get("manifestSHA256") != selection["manifestSHA256"]
            or not sha256(script) or not isinstance(guides, dict) or set(guides) != candidate.GUIDES
            or not all(sha256(digest) for digest in guides.values())):
        raise ValueError("candidate lacks selected worker installation materials")
    if kind == candidate.FORMAT:
        roles = checked.get("roleScriptSHA256")
        if not isinstance(roles, dict) or set(roles) != candidate.ROLES or not all(sha256(d) for d in roles.values()):
            raise ValueError("candidate lacks selected role materials")
    elif "roleScriptSHA256" in checked:
        raise ValueError("earlier worker inventory cannot attest to role materials")
    return script, guides


def verify_installation(selection, checked, receipt, clean, branch, expected_previous, bootstrap, reader_notes):
    script_digest, guides = worker_materials(selection, checked)
    current, previous = receipt["current"], receipt["previous"]
    if (receipt.get("format") != "outpost-container-check-1" or receipt.get("fullProductAcceptance") is not False
            or receipt["architecture"] != selection["nativeArchitecture"]
            or not all(sha256(item.get(key)) for item in (current, previous) for key in ("manifestSHA256", "sourceDigest"))
            or current["revision"] != selection["commit"] or current["revision"] == previous["revision"]
            or current["manifestSHA256"] != checked["distributionManifestSHA256"]
            or previous != expected_previous or current["sourceDigest"] == previous["sourceDigest"]
            or [(item["test"], item["state"]) for item in receipt["checks"]] != [(name, "PASS") for name in CASES]):
        raise ValueError("installation receipt differs from selected distribution or required cases")
    results = {item["test"]: item for item in receipt["checks"]}
    fresh, fence, restored = (results[name] for name in CASES[-3:])
    formats, digests = reader_notes
    if (fence.get("readerContract") != dict(formats, revision=selection["commit"])
            or set(digests) != candidate.NOTES or not all(sha256(d) for d in digests.values())):
        raise ValueError("the installed reader differs from the selected release notes")
    canonical = json.dumps(formats, sort_keys=True, separators=(",", ":")).encode()
    reader = dict(contractSHA256=hashlib.sha256(canonical).hexdigest(), notesSHA256=digests)
    staged = fresh.get("bootstrap")
    if (not isinstance(staged, dict)
            or set(staged) != {"planSHA256", "scriptSHA256", "origin", "node", "refusals", "previewWrites", "autoStarted", "cachedRevision"}
            or not sha256(staged["planSHA256"]) or not sha256(staged["node"])
            or staged["origin"] != "candidate" or staged["scriptSHA256"] != script_digest
            or staged["node"] in (clean["node"], branch["node"]) or staged["node"] != bootstrap.get("node")
            or bootstrap.get("phase") != "ACTIVE" or staged["autoStarted"] is not False):
        raise ValueError("the independently bootstrapped worker was not verified")
    # Recreate the Go packaging fixture independently of the image and its metadata.
    replica_sample = b"synthetic isolated container recovery\n" * 512
    expected_numbers = (
        (staged["refusals"], 5), (staged["previewWrites"], 0), (staged["cachedRevision"], 1),
        (bootstrap.get("configurationRevision"), 1),
        (fresh.get("revision"), 1), (clean.get("configurationRevision"), 1),
        (fence.get("currentRevision"), 2), (branch.get("configurationRevision"), 2),
        (fence.get("previousExit"), 7), (fence.get("conflictSequence"), 1),
        (restored.get("bytes"), len(replica_sample)),
    )
    if (clean["node"] == branch["node"] or not sha256(clean["node"]) or not sha256(branch["node"])
            or any(type(value) is not int or value != expected for value, expected in expected_numbers)
            or not all(isinstance(image, str) and image.startswith("sha256:") and sha256(image[7:])
                       for image in (receipt.get("image"), receipt.get("previousImage")))
            or receipt["image"] == receipt["previousImage"]
            or clean.get("phase") != "ACTIVE" or fresh["volumeUnchanged"] is not True
            or fresh["reinitialization"] != "VOLUME_UNAVAILABLE" or branch.get("phase") != "ACTIVE"
            or branch["node"] != results["explicit_installation"]["node"]
            or fence["before"] != "outpost-replica-state-2" or fence["after"] != "outpost-replica-state-6"
            or fence["previousCode"] != "UNAVAILABLE"
            or type(fence.get("unchangedReplicaEntries")) is not int or fence["unchangedReplicaEntries"] <= 0
            or not sha256(fence.get("generation")) or restored.get("generation") != fence["generation"]
            or restored.get("sha256") != hashlib.sha256(replica_sample).hexdigest()):
        raise ValueError("the installed images did not prove reinitialization, refusal and recovery")
    # The ordinary replica fixture is made by the current helper. Verify a separate
    # export created by the selected old writer and restored by the downloaded kit CLI.
    prior = restored.get("priorKit")
    sample = bytes(range(256)) * 256
    if (not isinstance(prior, dict) or set(prior) != {"writerRevision", "readerRevision", "version", "bytes", "sha256"}
            or prior["writerRevision"] != previous["revision"] or prior["readerRevision"] != current["revision"]
            or not sha256(prior["version"]) or type(prior["bytes"]) is not int or prior["bytes"] != len(sample)
            or prior["sha256"] != hashlib.sha256(sample).hexdigest()):
        raise ValueError("the previous writer and the downloaded reader did not prove independent kit recovery")
    return dict(**selection_fields(selection), artifactId=selection["artifactId"], artifactSHA256=selection["artifactSHA256"],
                archiveSHA256=selection["archiveSHA256"], manifestSHA256=selection["manifestSHA256"],
                distributionManifestSHA256=current["manifestSHA256"], previousManifestSHA256=previous["manifestSHA256"],
                readerFormats=reader, priorKit=prior, bootstrapScriptSHA256=staged["scriptSHA256"], bootstrapPlanSHA256=staged["planSHA256"],
                bootstrapRefusals=staged["refusals"], bootstrapCachedRevision=staged["cachedRevision"],
                bootstrapOrigin=staged["origin"], workerGuideSHA256=guides,
                previousRevision=previous["revision"], currentImage=receipt["image"], previousImage=receipt["previousImage"],
                checks=len(CASES), restoredSHA256=restored["sha256"], restoredBytes=restored["bytes"],
                oldReaderExit=fence["previousExit"], unchangedReplicaEntries=fence["unchangedReplicaEntries"],
                fullProductAcceptance=False, coldHostBootVerified=False)


def native_roles(root, digest, selected, output):
    # Load the preparer only for an explicitly requested native probe.
    spec = importlib.util.spec_from_file_location("download_roles", HERE / "prepare-candidate-roles.py")
    preparer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(preparer)
    return preparer.prepare(root, digest, selected, output, probe=True)


def check_staged_roles(output, selected, digest, entries, result):
    raw, receipt = candidate.document(output / "roles.json")
    receipt_digest = hashlib.sha256(raw).hexdigest()
    binary = "distribution/linux_" + selected["nativeArchitecture"] + "/outpost"
    files = {"source/outpost": entries[binary]}
    for role, names in (("source", candidate.SOURCE), ("web", candidate.WEB), ("report-setup", candidate.SETUP)):
        for name in names:
            files[role + "/" + name] = entries["roles/" + name]
    expected = {"format": "outpost-prepared-roles-1", **selected, "manifestSHA256": digest,
                "files": files, "probePassed": True, "started": False, "runtimeAcceptance": False}
    if (json.dumps(receipt, sort_keys=True) != json.dumps(expected, sort_keys=True)
            or json.dumps(result, sort_keys=True) != json.dumps(dict(expected, receiptSHA256=receipt_digest), sort_keys=True)):
        raise ValueError("the role receipt differs from the verified download")
    paths = {str(path.relative_to(output)) for path in output.rglob("*")}
    if paths != set(files) | {"roles.json", "source", "web", "report-setup"}:
        raise ValueError("unexpected files in prepared roles")
    for name, record in files.items():
        path = output / name
        if path.resolve(strict=True) != path or candidate.distribution.measure(path) != record:
            raise ValueError("a prepared role differs from the verified download")
    return receipt_digest


def test_downloaded_candidate_roles(args):
    selection, root, checked, _ = verified_download(args, require_native=True)
    if selection["kind"] != candidate.FORMAT:
        raise ValueError("the selected download does not supply role files")
    digest = selection["manifestSHA256"]
    selected = selection_fields(selection)
    raw, _ = candidate.document(root / "candidate.json")
    entries = candidate.candidate_document(raw, digest, selected)["files"]
    output = args.work / "private"
    result = native_roles(root, digest, selected, output)
    receipt = check_staged_roles(output, selected, digest, entries, result)
    proof = dict(**selected, manifestSHA256=digest, artifactId=selection["artifactId"],
                 artifactSHA256=selection["artifactSHA256"], archiveSHA256=selection["archiveSHA256"],
                 roleScriptSHA256=checked["roleScriptSHA256"], files=len(result["files"]),
                 receiptSHA256=receipt, probePassed=True, started=False, runtimeAcceptance=False)
    print("DOWNLOADED_ROLES_PASS " + json.dumps(proof, sort_keys=True), flush=True)


TESTS = [test_downloaded_candidate_verification, test_downloaded_candidate_roles, test_downloaded_candidate_install]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("selection", "metadata", "artifact", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-only", action="store_true",
                      help="check the ZIP and write WORK/selected without running the downloaded software")
    mode.add_argument("--probe-roles", action="store_true",
                      help="verify a native ZIP, prepare roles and run offline module and CLI probes")
    parser.add_argument("--previous-root", type=Path)
    parser.add_argument("--fixture-binary", type=Path)
    parser.add_argument("--previous-manifest-sha256")
    args = parser.parse_args()
    native_inputs = (args.previous_root, args.fixture_binary, args.previous_manifest_sha256)
    separate = args.verify_only or args.probe_roles
    if separate and any(value is not None for value in native_inputs):
        parser.error("download checks do not accept installation arguments")
    if not separate and not all(native_inputs):
        parser.error("installation requires --previous-root, --fixture-binary and --previous-manifest-sha256")
    verify, probe, install = TESTS
    if args.verify_only:
        verify(args)
    elif args.probe_roles:
        probe(args)
    else:
        install(args)


if __name__ == "__main__":
    main()
