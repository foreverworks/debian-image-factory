"""An installer in two stages (DESIGN 8.1), end to end on the example definition at the example lock's snapshot.

The example's core, and an installer with a `[stages]` table on it (a kernel, openssh-server, curl, and python3, which
only the second stage holds), are built and the installer is built again from the same plan: the two kits must be
the same bytes. `test` then runs every check an installer requires on the first, so QEMU boots stage 1, the mount
script checks and mounts stage 2, and python3 runs (KVM when /dev/kvm opens, TCG otherwise). Two more installers
on the same core have a table that cannot hold, one that requires in stage 1 a module only stage 2 has and one
over its budget, and their builds must fail saying so.

Needs docker, network access to snapshot.debian.org and about 3 GiB of memory per boot. Builds the builder and
boot images (`scripts/builder build`, `scripts/builder vm`).
"""

import json
import os
import shutil
import unittest
from pathlib import Path
from typing import ClassVar

from debian_image_factory import ENGINE, stagetable
from debian_image_factory.build import initrd
from debian_image_factory.checks import kit, packages, tarball
from debian_image_factory.debian import installed_packages
from tests.support import builder_images

from .test_booting_build import BootingBase
from .test_core_build import EXAMPLES, ROOT, factory, sha256_of
from .test_m5_acceptance import scratch_of, tested

EXPECTED_STAGED: dict[tuple[int, int], str] = {
    (2, 1): "7f8bd3534ac0fe13fbbb56d4149d58b12f3735f8968c918f0d8de8a9f0af3a84",
}
"""The revision guard (DESIGN 12): the sha256 of the kit per (engine revision, stages revision), recorded from a run
of this test. A change to the bytes without a raised revision fails here."""

IMAGE = """
[images.{name}]
kind = "installer"
parent = "core"
packages = ["linux-image-amd64", "kexec-tools", "gdisk", "openssh-server", "dbus", "curl", "python3"]
hooks = ["hooks/installer-trim.sh"]

[stages.{name}]
remote = "github:example/images"

[stages.{name}.drop]
packages = ["initramfs-tools(-bin|-core)?", "dracut-install"]
paths = [
    "boot/vmlinuz-*", "boot/initrd.img-*", "boot/System.map-*", "boot/config-*", "vmlinuz*", "initrd.img*",
    "usr/share/locale/**",
]

[stages.{name}.stage1]
packages = [
    "base-files", "base-passwd", "netbase", "dash", "bash", "coreutils", "sed", "mount", "util-linux", "kmod", "udev",
    "dbus", "systemd", "systemd-sysv", "openssh-server", "libpam-modules", "tar", "gzip", "curl", "ca-certificates",
]
cut = ["perl-base", "debconf", "ucf", "dpkg"]
modules = [
    "drivers/net/virtio_net.ko*", "drivers/virtio/**", "drivers/block/loop.ko*", "drivers/block/virtio_blk.ko*",
    "fs/squashfs/**", "fs/overlayfs/**", "fs/fat/**", "fs/nls/nls_cp437.ko*", "fs/nls/nls_ascii.ko*",
]
paths = ["etc/**", "root/**", "var/lib/dpkg/status"]
budget_mib = {budget}

[stages.{name}.stage1.required]
modules = ["virtio_net", "vfat"{module}]
paths = ["usr/sbin/sshd", "etc/ssh/sshd_config"]

[stages.{name}.stage2]
paths = ["usr/lib/x86_64-linux-gnu/gconv/**"]
budget_mib = 300

[stages.{name}.stage2.required]
modules = ["ext4"]
paths = ["usr/bin/python3", "usr/sbin/sgdisk"]

[stages.{name}.stage2.required.if_package]
kexec-tools = ["usr/sbin/kexec"]
not-installed = ["usr/bin/not-installed"]
"""

TABLES = (
    IMAGE.format(name="staged", budget=60, module="")
    + IMAGE.format(name="staged-lacking", budget=60, module=', "ext4"')
    + IMAGE.format(name="staged-over", budget=5, module="")
)


@unittest.skipUnless(os.environ.get("DIF_INTEGRATION") == "1", "set DIF_INTEGRATION=1 to run integration tests")
class StagedInstallerTest(BootingBase):
    files: ClassVar[list[str]]
    builder: ClassVar[str]
    vm_image: ClassVar[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.builder, cls.vm_image = builder_images.image(), builder_images.image("vm")
        cls.scratch = scratch_of("integration-stages-")
        cls.work = Path(cls.scratch.name)
        definition = cls.work / "def"
        shutil.copytree(EXAMPLES, definition)
        with (definition / "factory.toml").open("a") as handle:
            handle.write(TABLES)
        cls.files = ["--lock", str(definition / "lock.json"), "--definition", str(definition / "factory.toml")]
        plan = cls.work / "plan.json"
        factory("plan", *cls.files, "--out", str(plan))
        factory("fetch", str(plan))
        cls.plan = json.loads(plan.read_text())
        cls.build("out1", "core", "staged")
        cls.build("out2", "staged")

    @classmethod
    def build(cls, out: str, *images: str) -> None:
        named = [part for image in images for part in ("--image", image)]
        parents = f"dir://{cls.work / 'out1'}"
        factory(
            "build", str(cls.work / "plan.json"), "--out", str(cls.work / out), "--parents", parents,
            "--builder-image", cls.builder, *named, *cls.files,
        )  # fmt: skip

    def test_two_builds_give_the_same_bytes(self) -> None:
        first, second = self.kit("out1", "staged"), self.kit("out2", "staged")
        self.assertEqual(first.name, second.name)
        self.assertEqual(sha256_of(first), sha256_of(second), "two builds of the kit differ")
        expected = EXPECTED_STAGED.get((ENGINE, stagetable.REVISION))
        if expected is None:
            print(f"\nEXPECTED_STAGED for {(ENGINE, stagetable.REVISION)}: {sha256_of(first)}")
        else:
            self.assertEqual(sha256_of(first), expected, "the kit's bytes changed without a raised revision")

    def test_every_check_passes_and_the_boot_mounts_stage_2_and_runs_its_tool(self) -> None:
        (ROOT / "dist").mkdir(exist_ok=True)
        said = tested(self.work / "out1", "--definition", self.files[3], "--vm-image", self.vm_image)
        required = self.plan["images"]
        assert isinstance(required, dict)
        for check in required["staged"]["checks"]:
            self.assertIn(f"staged: {check} PASSED", said)
        factory("verify", str(self.kit("out1", "staged")), "--require-checks", *self.files)

    def test_the_kit_says_what_it_holds_and_the_records_name_both_stages(self) -> None:
        path = self.kit("out1", "staged")
        read = kit.read_kit(path)
        assert read.stages is not None
        self.assertEqual((read.problems, read.stages.probe), ((), "usr/bin/python3"))
        self.assertIn("initramfs-tools", [name for name, _, _ in read.stages.dropped])
        expected = [path.name, "vmlinuz", "initrd.zst", "stage2.squashfs"]
        for statement in self.statements(path)[:2]:
            subjects = statement["subject"]
            assert isinstance(subjects, list)
            self.assertEqual([one["name"] for one in subjects], expected)
        described = initrd.read_kit(str(path))["stages"]
        print(f"\nthe two stages: {json.dumps(described, sort_keys=True)}")
        scanned = kit.scan_kit(path, frozenset({packages.STATUS_PATH}), None, False, tarball.keep_none)
        held = [[*one] for one in installed_packages(scanned.contents[packages.STATUS_PATH].decode())]
        dropped = [[*one] for one in read.stages.dropped]
        self.assertEqual(sorted(held + dropped), self.planned(self.plan, "staged"))
        self.assertEqual(self.sbom_packages(path), sorted(held))

    def test_tables_that_cannot_hold_fail_their_builds_by_name(self) -> None:
        with self.assertRaises(AssertionError) as caught:
            self.build("out3", "staged-lacking", "staged-over")
        said = str(caught.exception)
        self.assertIn("stages.staged-lacking: stage 1 lacks the required module ext4: it is in stage 2", said)
        self.assertRegex(
            said, r"stages\.staged-over: over budget: stage 1\. Stage 1 .* is [0-9.]+ MiB of 5, stage 2 .* MiB of 300"
        )
        self.assertEqual(list((self.work / "out3").glob("*.tar")), [])


if __name__ == "__main__":
    unittest.main()
