#!/usr/bin/env python3
"""Publish only synthetic screenshots and sanitized successful browser results."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import zlib

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("outpost_candidate_package", Path(__file__).with_name("package-release.py"))
packager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packager)
verifier = packager.verifier
SCREENSHOTS = {"desktop-en.png", "desktop-viewport.png", "narrow-ru.png", "narrow-viewport.png", "text-200.png"}
MAX_SCREENSHOT = 16 << 20
MAX_SCANLINES = 512 << 20
ROOT = Path(__file__).resolve().parents[1]


def screenshot_dimensions(raw):
    """Check the non-interlaced 8-bit screenshot, including every scanline."""
    if len(raw) > MAX_SCREENSHOT or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("invalid screenshot")
    offset, decoded = 8, 0
    data = memoryview(raw)
    stream = zlib.decompressobj()
    seen_data = False
    for _ in range(65536):
        if offset + 12 > len(raw):
            break
        length, kind = struct.unpack_from(">I4s", raw, offset)
        start = offset + 8
        end = start + length
        if end + 4 > len(raw) or zlib.crc32(data[offset + 4:end]) != struct.unpack_from(">I", raw, end)[0]:
            raise ValueError("invalid screenshot chunk")
        if offset == 8:
            if kind != b"IHDR" or length != 13:
                raise ValueError("invalid screenshot header")
            width, height, depth, color, compression, filtering, interlace = struct.unpack_from(">IIBBBBB", raw, start)
            # RGB, grayscale with alpha (the packaging fixture), or RGBA.
            channels = {2: 3, 4: 2, 6: 4}.get(color)
            if depth != 8 or not channels or compression or filtering or interlace:
                raise ValueError("unsupported screenshot encoding")
            stride = 1 + width * channels
            expected = height * stride
            if not 1 <= width <= 8192 or not 1 <= height <= 100000 or expected > MAX_SCANLINES:
                raise ValueError("screenshot dimensions exceed bounds")
        elif kind == b"IDAT":
            seen_data = True
            # Consecutive IDAT chunks form one zlib stream. Bound both input
            # and output slices, even if a single chunk holds the entire image.
            for pos in range(start, end, 65536):
                pending = data[pos:min(pos + 65536, end)]
                while pending:
                    try:
                        block = stream.decompress(pending, min(1 << 20, expected - decoded + 1))
                    except zlib.error:
                        raise ValueError("invalid screenshot compression") from None
                    if stream.unused_data or decoded + len(block) > expected:
                        raise ValueError("excess screenshot data")
                    if any(value > 4 for value in block[(-decoded) % stride::stride]):
                        raise ValueError("invalid screenshot filter")
                    decoded += len(block)
                    pending = stream.unconsumed_tail
        elif kind == b"IEND":
            if length or end + 4 != len(raw) or not stream.eof or decoded != expected:
                raise ValueError("incomplete or trailing screenshot data")
            return {"width": width, "height": height}
        elif seen_data or kind not in (b"sRGB", b"gAMA", b"cHRM", b"pHYs", b"iCCP", b"sBIT"):
            raise ValueError("unexpected screenshot chunk")
        offset = end + 4
    raise ValueError("missing screenshot end or excessive chunk count")


def relative_luminance(rgb):
    def linear(channel):
        c = channel / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = map(linear, rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def table_text_contrast(pair):
    if pair is None:
        return None  # The target still requires manual review.
    if (not isinstance(pair, list) or len(pair) != 6
            or any(type(channel) is not int or not 0 <= channel <= 255 for channel in pair)):
        raise ValueError("invalid table text colors")
    foreground, background = relative_luminance(pair[:3]), relative_luminance(pair[3:])
    ratio = (max(foreground, background) + 0.05) / (min(foreground, background) + 0.05)
    if ratio < 4.5:
        raise ValueError("insufficient contrast for normal table text")
    return ratio


def axe_summary(path):
    _, axe = verifier.document(path, 16 << 20)
    if not isinstance(axe, dict) or set(axe) != {"violations", "incomplete", "tableTargets"} or axe["violations"] != []:
        raise ValueError("expected a sanitized browser accessibility result without violations")
    counts = axe["incomplete"]
    fields = ("rules", "nodes", "colorContrastNodes")
    if (not isinstance(counts, dict) or set(counts) != set(fields)
            or any(type(value) is not int or value < 0 for value in counts.values())
            or counts["rules"] > counts["nodes"] or counts["colorContrastNodes"] > counts["nodes"]
            or (counts["rules"] == 0) != (counts["nodes"] == 0)):
        raise ValueError("invalid incomplete accessibility counts")
    # Each incomplete rule has at least one node. Only one can be color-contrast.
    contrast = counts["colorContrastNodes"]
    remaining = counts["nodes"] - contrast
    other_rules = counts["rules"] - int(contrast > 0)
    if other_rules > remaining or (other_rules == 0) != (remaining == 0):
        raise ValueError("inconsistent incomplete rule totals")
    targets = axe["tableTargets"]
    if not isinstance(targets, dict) or set(targets) != {"unlocated", "cells", "colors"}:
        raise ValueError("invalid table target fields")
    unlocated, cells, colors = targets["unlocated"], targets["cells"], targets["colors"]
    if (type(unlocated) is not int or not 0 <= unlocated <= contrast <= 4096
            or not isinstance(cells, list) or len(cells) + unlocated != contrast
            or not isinstance(colors, list) or len(colors) != len(cells)):
        raise ValueError("inconsistent table target counts")
    seen = set()
    for cell in cells:
        # Only the descendant index may be zero, indicating the cell itself.
        if (not isinstance(cell, list) or len(cell) != 4
                or any(type(value) is not int or not 1 <= value <= 65535 for value in cell[:3])
                or type(cell[3]) is not int or not 0 <= cell[3] <= 65535):
            raise ValueError("invalid table target coordinates")
        key = tuple(cell)
        if key in seen:
            raise ValueError("repeated table target")
        seen.add(key)
    ratios = [table_text_contrast(pair) for pair in colors]
    return {name: counts[name] for name in fields}, {
        "unlocated": unlocated, "cells": cells, "colors": colors, "ratios": ratios,
    }


def browser_measurements(result):
    browser = result.get("browser")
    if not isinstance(browser, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", browser):
        raise ValueError("invalid Chromium version")
    remaining = {(locale, control, row) for locale in ("en", "ru")
                 for control in ("button", "summary") for row in (50, 51)}
    samples = result.get("focusContrast")
    if not isinstance(samples, list) or len(samples) != len(remaining):
        raise ValueError("missing focus contrast measurements")
    for sample in samples:
        if not isinstance(sample, dict) or set(sample) != {"locale", "control", "row", "minimum"}:
            raise ValueError("invalid focus contrast fields")
        locale, control, row = sample["locale"], sample["control"], sample["row"]
        if (not isinstance(locale, str) or not isinstance(control, str) or type(row) is not int
                or (locale, control, row) not in remaining):
            raise ValueError("invalid or repeated focus contrast target")
        remaining.remove((locale, control, row))
        minimum = sample["minimum"]
        # The closed interval also excludes NaN and infinities. Never round up a failing ratio.
        if type(minimum) not in (int, float) or not 3 <= minimum <= 21:
            raise ValueError("invalid focus contrast minimum")
    access = result.get("tableAccess")
    if not isinstance(access, dict) or set(access) != {"en", "ru"}:
        raise ValueError("table access requires both locales")
    mandatory = {"pages": 2, "columns": 7, "rows": 61, "axHeaders": 14,
                 "axCells": 427, "visibleCells": 427, "tabExits": 2}
    moves = {"horizontalMoves", "verticalMoves"}
    for row in access.values():
        if (not isinstance(row, dict) or set(row) != mandatory.keys() | moves
                or any(type(n) is not int for n in row.values())
                or any(row[k] != n for k, n in mandatory.items())
                or any(not 2 <= row[k] <= 65535 for k in moves)):
            raise ValueError("incomplete or invalid table access measurements")
    reading = result.get("resultRead")
    if not isinstance(reading, dict) or set(reading) != {"en", "ru"}:
        raise ValueError("expanded result measurements require both locales")
    conditions = {"row": 51, "width": 320, "height": 800, "fontPx": 32}
    fields = conditions.keys() | {"lines", "visibleLines", "moves", "downKeys"}
    for measurement in reading.values():
        if (not isinstance(measurement, dict) or set(measurement) != fields
                or any(type(n) is not int for n in measurement.values())
                or any(measurement[k] != n for k, n in conditions.items())
                or not 1 <= measurement["downKeys"] <= measurement["moves"] <= 240
                or not 1 <= measurement["visibleLines"] == measurement["lines"] <= 1024):
            raise ValueError("incomplete or invalid expanded result measurements")
    return {"browser": browser, "focusContrast": samples, "tableAccess": access, "resultRead": reading}


def package(root, output, archive, selected):
    for target in (output, archive):
        if (not target.is_absolute() or target.exists() or target.is_symlink()
                or target.parent.resolve(strict=True) != target.parent or target.is_relative_to(root)):
            raise ValueError("new separate visual-evidence output required")
    if not root.is_absolute() or root.resolve(strict=True) != root or archive.is_relative_to(output):
        raise ValueError("real browser input and separate archive required")
    _, result = verifier.document(root / "result.json", 128 << 10)
    names = re.findall(r'await test\(\s*"([^"\n]+)",', (ROOT / "scripts/browser/check.mjs").read_text())
    if (not isinstance(result, dict) or result.get("state") != "PASS" or result.get("cases") != names
            or not 1 <= len(names) <= 128 or len(set(names)) != len(names)):
        raise ValueError("browser result does not cover the current declared journeys")
    measurements = browser_measurements(result)
    incomplete, table_targets = {}, {}
    for lang in ("en", "ru"):
        incomplete[lang], table_targets[lang] = axe_summary(root / ("axe-" + lang + ".json"))
    # Validate all five bounded inputs before publishing anything. Keep the
    # checked bytes so a second read cannot substitute another screenshot.
    images, dimensions = {}, {}
    for name in sorted(SCREENSHOTS):
        with verifier.distribution.regular(root / name, MAX_SCREENSHOT) as source:
            images[name] = source.read(MAX_SCREENSHOT + 1)
        dimensions[name] = screenshot_dimensions(images[name])
    output.mkdir(mode=0o700)
    files = {}
    for name, image in images.items():
        with (output / name).open("xb") as target:
            target.write(image)
        files[name] = verifier.distribution.measure(output / name)
    source_files = ["scripts/browser/check.mjs", "scripts/browser/table-access.mjs", "scripts/browser/painted-contrast.mjs",
                    "scripts/browser/cell-paint.mjs", "scripts/browser/command-progress.mjs",
                    "scripts/browser/session-observation.mjs",
                    "scripts/browser/maintenance-form.mjs", "scripts/browser/maintenance-journal.mjs",
                    "internal/management/commands_linux_test.go", "internal/management/domain_policy_linux_test.go",
                    "internal/management/http_linux_test.go", "internal/management/command_retry_linux_test.go",
                    "scripts/browser/package.json", "scripts/browser/package-lock.json",
                    "internal/management/ui_browser_linux_test.go", "scripts/package-browser-evidence.py"]
    source_files += sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "internal/management/ui").iterdir() if p.is_file())
    evidence = {"format": "outpost-browser-visual-evidence-1", **selected, "state": "AUTOMATED_PASS_VISUAL_REVIEW_PENDING",
                "cases": names, **measurements, "axeViolations": {"en": 0, "ru": 0}, "axeIncomplete": incomplete,
                "axeTableTargets": table_targets, "screenshots": files, "dimensions": dimensions,
                "source": {name: verifier.distribution.measure(ROOT / name)["sha256"] for name in source_files},
                "manualKeyboardAcceptance": False, "productAcceptance": False}
    raw = (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode()
    (output / "visual-evidence.json").write_bytes(raw)
    # No fixture directory, certificates, ready.json, logs, browser storage or
    # raw axe DOM/URL fields are traversed or included in this allowlist.
    packager.write_archive(output, SCREENSHOTS | {"visual-evidence.json"}, archive)
    return {"format": evidence["format"], **selected, "manifestSHA256": hashlib.sha256(raw).hexdigest(),
            "archiveSHA256": verifier.distribution.measure(archive)["sha256"], "cases": len(names),
            **measurements, "axeIncomplete": incomplete, "axeTableTargets": table_targets,
            "manualAcceptance": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    args = parser.parse_args()
    selected = verifier.selection(args.repository, args.commit, args.run_id, args.run_attempt, "amd64")
    print(json.dumps(package(args.root, args.output, args.archive, selected), sort_keys=True))


if __name__ == "__main__":
    main()
