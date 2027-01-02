#!/usr/bin/env python3
"""Exercise the storage harness with tiny private files and no guest execution."""
import hashlib
import io
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
with mock.patch.object(sys, "path", [str(HERE), *sys.path]):
    guest = runpy.run_path(str(HERE / "check-guest-storage.py"))

SMALL = {"data": (8192, "outpost-data-1"), "identity": (4096, "outpost-identity-1")}


class GuestStorageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.inputs = {name: self.root / name for name in ("qemu", "bios", "data", "kernel")}
        self.sizes = guest["DISKS"].copy()
        for patch in (mock.patch.dict(guest["DISKS"], SMALL, clear=True),
                      mock.patch.dict(guest["_OWNED"], clear=True),
                      mock.patch("subprocess.Popen", side_effect=AssertionError("unexpected process"))):
            patch.start()
            self.addCleanup(patch.stop)

    def disk(self, name):
        disk = guest["new_disk"](self.root, name)
        self.addCleanup(os.close, disk[0])
        return disk

    def command(self, phase, disks):
        return guest["command"](self.inputs, phase, self.root / "initrd", disks)

    def profile(self):
        def pin(name):
            path = self.root / name
            data = name.encode("ascii")
            path.write_bytes(data)
            return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}

        firmware = self.root / "firmware"
        firmware.mkdir()
        return {
            "schema": 1, "mode": "btrfs", "commit": "a" * 40, "outputParent": str(self.root),
            "tools": {name: pin(name) for name in ("busybox", "capture.test", "btrfs", "mkfs.btrfs")},
            "kernel": pin("kernel"), "qemu": pin("qemu"), "bios": pin("bios"),
            "modules": [pin("virtio_blk.ko")], "qemuLibraryDirs": [str(self.root)],
            "libraries": {"lib/x86_64-linux-gnu/libc.so.6": pin("libc.so.6")},
            "firmwareDir": str(firmware),
            "roms": {name: pin("firmware/" + name) for name in
                     ("linuxboot.bin", "linuxboot_dma.bin", "kvmvapic.bin")},
        }

    def test_new_disk_never_reuses_existing_files_or_follows_links(self):
        fd, size, serial = self.disk("data")
        self.assertEqual((size, serial), SMALL["data"])
        self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
        self.assertEqual(os.pread(fd, size, 0), bytes(size))
        os.pwrite(fd, b"preserve", 0)
        with self.assertRaises(FileExistsError):
            self.disk("data")
        original = self.root / "data.raw"
        (self.root / "identity.raw").symlink_to(original)
        with self.assertRaises(FileExistsError):
            self.disk("identity")
        self.assertEqual(original.read_bytes(), b"preserve" + bytes(size - 8))

    def test_unowned_disk_and_recycled_descriptor_are_rejected(self):
        fd, size, serial = self.disk("data")
        external = self.root / "outside.raw"
        external.write_bytes(bytes(size))
        external.chmod(0o600)
        with external.open("r+b") as file:
            with self.assertRaises(ValueError):
                self.command("btrfs", {"data": (file.fileno(), size, serial)})
            # Reuse only the descriptor allocated by this fixture. The new
            # inode has the right size, owner, link count and serial claim.
            os.dup2(file.fileno(), fd)
            with self.assertRaises(ValueError):
                self.command("btrfs", {"data": (fd, size, serial)})

    def test_phase_requires_exact_disk_order_size_links_and_serials(self):
        data, identity = self.disk("data"), self.disk("identity")
        fd, size, serial = data
        both = {"data": data, "identity": identity}
        for phase, disks in (
            ("other", both), ("btrfs", both), ("btrfs", {}), ("unlock-cold", {"data": data}),
            ("unlock-enroll", {"identity": identity, "data": data}),
            ("unlock-cold", {"data": identity, "identity": data}),
            ("btrfs-lifecycle", both), ("btrfs-lifecycle", {"data": identity}),
            ("btrfs-pressure", both), ("btrfs-pressure", {"data": identity}),
            ("btrfs", {"data": (fd, size + 1, serial)}),
            ("btrfs", {"data": (fd, size, "outpost-identity-1")}),
        ):
            with self.subTest(phase=phase, disks=disks), self.assertRaises(ValueError):
                self.command(phase, disks)
        os.link(self.root / "identity.raw", self.root / "second-link")
        with self.assertRaises(ValueError):
            self.command("unlock-enroll", both)
        os.ftruncate(fd, size - 1)
        with self.assertRaises(ValueError):
            self.command("btrfs", {"data": data})

    def test_offline_qemu_argv_uses_only_owned_raw_descriptors(self):
        self.assertEqual(self.sizes, {"data": (2 << 30, "outpost-data-1"),
                                      "identity": (64 << 20, "outpost-identity-1")})
        data, identity = self.disk("data"), self.disk("identity")
        for phase in ("btrfs", "btrfs-lifecycle", "btrfs-pressure", "unlock-enroll", "unlock-cold"):
            mode = "unlock" if phase.startswith("unlock-") else phase
            disks = {"data": data, "identity": identity} if mode == "unlock" else {"data": data}
            args = self.command(phase, disks)

            def values(flag):
                return [args[i + 1] for i, arg in enumerate(args) if arg == flag]

            with self.subTest(phase=phase):
                self.assertEqual(args[0], str(self.inputs["qemu"]))
                self.assertCountEqual([arg for arg in args if arg.startswith("-")], [
                    "-no-user-config", "-nodefaults", "-machine", "-accel", "-cpu", "-smp", "-m",
                    "-display", "-monitor", "-serial", "-nic", "-no-reboot", "-bios", "-L",
                    "-kernel", "-initrd", "-append", "-object", "-device",
                ] + ["-drive", "-device"] * len(disks))
                for flag in ("-nic", "-display", "-monitor"):
                    self.assertEqual(values(flag), ["none"])
                self.assertEqual(values("-serial"), ["stdio"])
                self.assertEqual(values("-machine"), ["pc,dump-guest-core=off"])
                self.assertEqual(values("-accel"), ["tcg,thread=single"])
                self.assertEqual(values("-object"), ["rng-builtin,id=rng0"])
                self.assertEqual(values("-drive"), [
                    f"file=/proc/self/fd/{fd},format=raw,if=none,id={name},cache=directsync,aio=threads"
                    for name, (fd, _, _) in disks.items()])
                self.assertEqual(values("-device"), ["virtio-rng-pci,rng=rng0"] + [
                    f"virtio-blk-pci,drive={name},serial={serial}" for name, (_, _, serial) in disks.items()])
                self.assertEqual([arg for arg in values("-append")[0].split() if arg.startswith("outpost_vm_")],
                                 ["outpost_vm_fixture=1", f"outpost_vm_mode={mode}", f"outpost_vm_stage={phase}"])

    def test_profile_requires_pinned_inputs_and_rejects_external_disks(self):
        cfg = self.profile()
        self.assertEqual(guest["load_inputs"](cfg)["kernel"], self.inputs["kernel"])
        with self.assertRaises(ValueError):
            guest["unique_fields"]([("mode", "unlock"), ("mode", "btrfs")])
        for change in (
            {"schema": True}, {"schema": 1.0}, {"schema": 2}, {"mode": "other"}, {"mode": "unlock"},
            {"commit": "A" * 40}, {"commit": "a" * 39}, {"disks": {"data": "outside.raw"}},
            {"tools": dict(cfg["tools"], extra=cfg["kernel"])}, {"modules": cfg["modules"] * 2},
            {"libraries": {"../init": cfg["kernel"]}}, {"roms": {}},
            {"kernel": dict(cfg["kernel"], sha256="0" * 64)},
        ):
            with self.subTest(field=next(iter(change))), self.assertRaises((ValueError, AssertionError)):
                guest["load_inputs"]({**cfg, **change})
        alias = self.root / "alias"
        alias.symlink_to(self.inputs["kernel"])
        with self.assertRaises(ValueError):
            guest["file_ref"](dict(cfg["kernel"], path=str(alias)))
        (self.root / "firmware" / "extra.bin").write_bytes(b"extra")
        with self.assertRaises(ValueError):
            guest["load_inputs"](cfg)

    def test_btrfs_lifecycle_requires_the_exact_guest_tools(self):
        cfg = self.profile()
        cfg["mode"] = "btrfs-lifecycle"
        with self.assertRaises(ValueError):
            guest["load_inputs"](cfg)
        for name in ("sourceagent.test", "outpost", "guest-user"):
            path = self.root / name
            data = name.encode("ascii")
            path.write_bytes(data)
            cfg["tools"][name] = {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
        for name in cfg["tools"]:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                guest["load_inputs"]({**cfg, "tools": {k: v for k, v in cfg["tools"].items() if k != name}})
        with self.assertRaises(ValueError):
            guest["load_inputs"]({**cfg, "mode": "btrfs"})

        inputs = guest["load_inputs"](cfg)
        image = self.root / "fixture.initrd"
        with mock.patch.dict(guest["vm"], write_newc=mock.Mock()) as harness:
            for phase in ("btrfs", "unlock-cold", "other"):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    guest["write_image"](image, phase, inputs)
            harness["write_newc"].assert_not_called()
            guest["write_image"](image, "btrfs-lifecycle", inputs)
            harness["write_newc"].assert_called_once()
            target, members = harness["write_newc"].call_args.args
            self.assertEqual(target, image)
            script = members["init"][1].decode("ascii")
            self.assertNotIn("@MODULES@", script)
            self.assertEqual(script.count("insmod /modules/virtio_blk.ko"), 1)
            self.assertEqual(members["tools"][0], stat.S_IFDIR | 0o755)
            for name in ("guest-user", "sourceagent.test", "outpost", "capture.test"):
                self.assertEqual(members["tools/" + name], (stat.S_IFREG | 0o755, inputs["tools"][name]))
            self.assertLess(script.index("/tools/guest-user prepared"), script.index("/tools/guest-user release"))
        with self.assertRaises(ValueError):
            guest["btrfs_init"]("unlock-cold")

    def test_btrfs_pressure_isolated_profile_and_numeric_transcript(self):
        phase = "btrfs-pressure"
        self.assertEqual(guest["PHASES"][phase], [phase])
        cfg = self.profile()
        cfg["mode"] = phase
        tools = cfg["tools"]
        with self.assertRaises(ValueError):
            guest["load_inputs"](cfg)
        binary = self.root / "sourceagent.test"
        binary.write_bytes(b"fixture")
        tools["sourceagent.test"] = {"path": str(binary), "sha256": hashlib.sha256(b"fixture").hexdigest()}
        with self.assertRaises(ValueError):
            guest["load_inputs"](cfg)
        del tools["capture.test"]
        for name in tools:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                guest["load_inputs"]({**cfg, "tools": {k: v for k, v in tools.items() if k != name}})
        inputs = guest["load_inputs"](cfg)
        image = self.root / "fixture.initrd"
        with mock.patch.dict(guest["vm"], write_newc=mock.Mock()) as harness:
            for other in ("btrfs", "btrfs-lifecycle", "unlock-enroll"):
                with self.subTest(phase=other), self.assertRaises(ValueError):
                    guest["write_image"](image, other, inputs)
            harness["write_newc"].assert_not_called()
            guest["write_image"](image, phase, inputs)
            harness["write_newc"].assert_called_once()
            members = harness["write_newc"].call_args.args[1]
        self.assertEqual({name for name in members if name.startswith("tools/")},
                         {"tools/sourceagent.test", "tools/btrfs", "tools/mkfs.btrfs"})
        script = members["init"][1].decode("ascii")
        self.assertNotIn("tail ", script)
        self.assertNotIn("@FIVE@", script)
        steps = [
            "outpost_vm_stage=btrfs-pressure", "insmod /modules/virtio_blk.ko", "/sys/class/net/lo",
            "ifconfig lo 127.0.0.1", "mkfs.btrfs -q -K /dev/vda", "bt subvolume create /mnt/data/source",
            "bt quota enable /mnt/data", "bt quota rescan -W /mnt/data", "bt qgroup limit 67108864 /mnt/data/source",
            "GOMAXPROCS=1 GOMEMLIMIT=112MiB TMPDIR=/mnt/data/tmp OUTPOST_TEST_ROOT=/mnt/data",
            "OUTPOST_BTRFS_PRESSURE=1", "echo OUTPOST_GUEST_BTRFS_PRESSURE",
            "/tools/sourceagent.test -test.v -test.timeout=200s -test.run='^TestBtrfsReceiverOutageRetainsMeasuredSnapshot$'",
            ' > /private/check.out 2>&1', 'IFS= read -r message', '[ "$size" -eq "$((4 + ${#run} + ${#message} + ${#passed} + ${#result}))" ]',
            '"${message#*: }" "$passed" "$result"', "/bin/busybox umount /mnt/data", "OUTPOST_GUEST_DONE btrfs-pressure",
        ]
        offset = 0
        for step in steps:
            offset = script.index(step, offset) + len(step)

        # Exercise the actual ERE embedded in /init without starting a shell.
        pattern = next(line.split("grep -Eq '")[1][:-1] for line in script.splitlines()
                       if "grep -Eq '" in line and "OUTPOST_GUEST_BTRFS_USAGE" in line)
        message = ("    btrfs_pressure_linux_test.go:42: OUTPOST_GUEST_BTRFS_USAGE "
                   "before=0,0,67108864,1456543210,1234567 held=2200000,0,69308864,1400000000,2000000 "
                   "changed=2200000,2100000,67208864,1390000000,2000000 released=0,0,67108864,1400000000,2000000")
        self.assertRegex(message, pattern)
        for bad in (message[1:], message + " extra", message.replace("go:42:", "go:0:"),
                    message.replace("before=0,0,", "before=0,"), message.replace("held=", "held=1,"),
                    message.replace("changed=", "held="), message.replace("released=0", "released=-1"),
                    message.replace("released=0", "released=00")):
            with self.subTest(message=bad):
                self.assertNotRegex(bad, pattern)

    def test_size_bounds_apply_before_packaging(self):
        cfg = self.profile()
        inputs = guest["load_inputs"](cfg)
        self.assertEqual(guest["MAX_LOG"], 8 << 20)
        original = Path.stat
        apparent_size = (160 << 20) + 1

        def oversized(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if path != inputs["tools"]["capture.test"]:
                return info
            fields = list(info)
            fields[stat.ST_SIZE] = apparent_size
            return os.stat_result(fields)

        writer = mock.Mock()
        with mock.patch.object(Path, "stat", oversized), mock.patch.dict(guest["vm"], write_newc=writer):
            with self.assertRaises(ValueError):
                guest["file_ref"](cfg["tools"]["capture.test"])
            # Every member fits alone, but the complete initramfs exceeds its limit.
            apparent_size = (128 << 20) - 1
            with self.assertRaises(ValueError):
                guest["write_image"](self.root / "initrd", "btrfs", inputs)
        writer.assert_not_called()

    def test_explicit_opt_in_and_pid_one_guards_precede_setup(self):
        admission = mock.Mock(side_effect=AssertionError("host checks are not allowed in this test"))
        args = ["check-guest-storage.py", "--config", str(self.root / "cfg"), "--config-sha256", "0" * 64]
        with mock.patch.object(sys, "argv", args), mock.patch.object(sys, "stderr", io.StringIO()), \
                mock.patch.dict(guest["vm"], resource_admission=admission), self.assertRaises(SystemExit) as exc:
            guest["main"]()
        self.assertEqual(exc.exception.code, 2)
        admission.assert_not_called()
        for phase in ("btrfs", "btrfs-lifecycle", "btrfs-pressure", "unlock-enroll", "unlock-cold"):
            unlock = phase.startswith("unlock-")
            script = guest["unlock_init"](phase) if unlock else guest["btrfs_init"](phase)
            guard = script[:script.index("/bin/busybox mount -t proc")]
            self.assertRegex(guard, r'"\$\$" [!]?= 1 ')
            self.assertRegex(guard, r'"\$0" [!]?= /init ')
            self.assertIn("/proc/cmdline", guard)
            self.assertIn("/sys/block", guard)
            self.assertEqual(script.count("@MODULES@"), 1)
            before_modules = script.split("@MODULES@")[0]
            self.assertIn("outpost_vm_fixture=1", before_modules)
            self.assertIn("outpost_vm_mode=" + ("unlock" if unlock else phase), before_modules)
            self.assertIn("outpost-data-1", script)
            self.assertIn("4194304", script)
            if phase != "btrfs":
                self.assertIn("outpost_vm_stage=" + phase, before_modules)
            if not unlock:
                self.assertNotIn("/dev/vdb", script)
            else:
                self.assertIn("outpost-identity-1", script)
                self.assertIn("131072", script)


if __name__ == "__main__":
    unittest.main()
