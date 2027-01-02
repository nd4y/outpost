#!/usr/bin/env python3
"""Check binary-derived CycloneDX inventories with synthetic Go build metadata."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("build_sbom", Path(__file__).with_name("build-sbom.py"))
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)

MODULE = "github.com/nd4y/outpost"
REVISION = "a" * 40
GO = "go1.27.3"
DEPS = (("github.com/restic/chunker", "v0.5.0"), ("golang.org/x/sys", "v0.37.0"))


def binary(arch="arm64", name="outpost-kit"):
    return {
        "GoVersion": GO, "Path": f"{MODULE}/cmd/{name}", "Main": {"Path": MODULE},
        "Settings": [{"Key": "GOOS", "Value": "linux"}, {"Key": "GOARCH", "Value": arch},
                     {"Key": "CGO_ENABLED", "Value": "0"}],
        "Deps": [{"Path": path, "Version": version} for path, version in DEPS],
    }


def inventory(arch="amd64", name="outpost-kit"):
    def component(path, version, suffix=""):
        return {"type": "application" if suffix else "library", "name": path, "version": version,
                "purl": f"pkg:golang/{path}@{version}?goarch={arch}&goos=linux&type=module{suffix}"}

    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": component(MODULE, REVISION, f"#cmd/{name}")},
        "components": [component(path, version) for path, version in (*DEPS, ("std", GO))],
    }


class SBOMInventoryTests(unittest.TestCase):
    def reject(self, bom, build, generator="amd64"):
        with self.assertRaises(ValueError):
            sbom.validate_inventory(bom, build, "outpost-kit", "arm64", GO, REVISION, generator)

    def test_native_and_cross_generated_inventories(self):
        for name in ("outpost", "outpost-kit"):
            for target, host in (("amd64", "amd64"), ("arm64", "arm64"),
                                 ("amd64", "arm64"), ("arm64", "amd64")):
                with self.subTest(name=name, target=target, host=host):
                    build = binary(target, name)
                    build["Deps"].reverse()
                    result = sbom.validate_inventory(inventory(host, name), build, name, target, GO, REVISION, host)
                    expected = inventory(target, name)
                    self.assertEqual(result["metadata"], expected["metadata"])
                    self.assertCountEqual(result["components"], expected["components"])

    def test_build_identity_and_settings(self):
        for key, value in (("GoVersion", "go1.27.2"), ("Path", f"{MODULE}/cmd/outpost"),
                           ("Main", {"Path": "example.org/other"})):
            with self.subTest(key=key):
                self.reject(inventory(), {**binary(), key: value})
        for i, value in enumerate(("darwin", "amd64", "1")):
            for change in ("wrong", "missing", "duplicate"):
                with self.subTest(setting=i, change=change):
                    build = binary()
                    settings = build["Settings"]
                    if change == "wrong":
                        settings[i]["Value"] = value
                    elif change == "missing":
                        settings.pop(i)
                    else:
                        settings.append(dict(settings[i]))
                    self.reject(inventory(), build)

    def test_no_replaced_empty_or_duplicated_modules(self):
        for location in ("Main", "Deps"):
            with self.subTest(location=location):
                build = binary()
                module = build["Main"] if location == "Main" else build["Deps"][0]
                module["Replace"] = {"Path": "example.org/substitute", "Version": "v0.5.0"}
                self.reject(inventory(), build)
        build = binary()
        build["Deps"].append(dict(build["Deps"][0]))
        self.reject(inventory(), build)
        bom = inventory()
        bom["components"] = bom["components"][-1:]
        self.reject(bom, {**binary(), "Deps": []})

    def test_exact_library_and_standard_library_inventory(self):
        # A self-consistent BOM for another binary must still fail.
        for key, value in (("Version", "v0.5.1"), ("Path", "example.org/other")):
            with self.subTest(dependency=key):
                build = binary()
                build["Deps"][0][key] = value
                self.reject(inventory(), build)
        bom = inventory()
        std = bom["components"][-1]
        std["version"] = "go1.27.2"
        std["purl"] = std["purl"].replace(GO, std["version"])
        self.reject(bom, binary())
        for i in range(3):
            with self.subTest(component=i, change="missing"):
                bom = inventory()
                bom["components"].pop(i)
                self.reject(bom, binary())
            with self.subTest(component=i, change="duplicate"):
                bom = inventory()
                bom["components"].append(dict(bom["components"][i]))
                self.reject(bom, binary())
            for key, value in (("type", "application"), ("group", "foreign"),
                               ("version", "v9.0.0"), ("name", "example.org/other")):
                with self.subTest(component=i, key=key):
                    bom = inventory()
                    bom["components"][i][key] = value
                    self.reject(bom, binary())
        bom = inventory()
        bom["components"].append({"type": "library", "name": "example.org/extra", "version": "v1.0.0",
                                  "purl": "pkg:golang/example.org/extra@v1.0.0?goarch=amd64&goos=linux&type=module"})
        self.reject(bom, binary())

    def test_application_revision_and_cli(self):
        for key, value in (("bomFormat", "other"), ("specVersion", "1.5")):
            with self.subTest(header=key):
                self.reject({**inventory(), key: value}, binary())
        for key, value in (("type", "library"), ("name", "example.org/other"),
                           ("version", "b" * 40), ("group", "foreign")):
            with self.subTest(key=key):
                bom = inventory()
                bom["metadata"]["component"][key] = value
                self.reject(bom, binary())
        self.reject(inventory(name="outpost"), binary())
        self.reject(inventory(name="outpost"), binary(name="outpost"))

    def test_purls_must_agree_before_architecture_correction(self):
        self.reject(inventory("amd64"), binary(), generator="arm64")
        self.reject(inventory("386"), binary())
        for i in range(4):
            for change in ("mixed", "path", "version", "os", "missing"):
                with self.subTest(component=i, change=change):
                    bom = inventory()
                    item = [bom["metadata"]["component"], *bom["components"]][i]
                    if change == "missing":
                        del item["purl"]
                    else:
                        old, new = {"mixed": ("goarch=amd64", "goarch=arm64"),
                                    "path": (item["name"] + "@", "example.org/other@"),
                                    "version": ("@" + item["version"], "@v2.0.0"),
                                    "os": ("goos=linux", "goos=darwin")}[change]
                        item["purl"] = item["purl"].replace(old, new)
                    self.reject(bom, binary())


if __name__ == "__main__":
    unittest.main()
