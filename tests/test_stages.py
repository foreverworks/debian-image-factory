"""An installer's two stages (DESIGN 8.1) on a small root, as an ordinary user: which path goes where, the items that
fail a build by name, and the kit itself, written by the very program directory a build hands the builder, read
back by the checks' own readers and compared byte for byte with a second one. The kit's tests need zstd and
mksquashfs, which the builder has, and are skipped where they are missing."""

import hashlib
import io
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from collections.abc import Collection
from pathlib import Path
from typing import ClassVar
from unittest import mock

from debian_image_factory import squashfs, verify, zstd
from debian_image_factory.build import initrd, run, split, stages
from debian_image_factory.checks import kit, vm
from debian_image_factory.stagetable import Stages
from tests.support import stagedroot
from tests.support.stagedroot import EPOCH, KERNEL, MODULES, TABLE

TOOLS = all(shutil.which(name) for name in ("zstd", "mksquashfs"))


class Base(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="stages-test-")
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)

    def root(self) -> Path:
        root = Path(tempfile.mkdtemp(dir=self.dir))
        stagedroot.make_root(root)
        return root


def read(root: Path) -> tuple[list[split.Node], dict[str, bytes]]:
    nodes = [stages.node_of(str(root), one) for one in initrd.walk(str(root), {})]
    return nodes, stages.blobs_of(str(root), nodes)


class SplitTest(Base):
    def split(self, table: Stages | None = None, root: Path | None = None) -> split.Split:
        nodes, blobs = read(root or self.root())
        return split.plan(nodes, blobs, table or stagedroot.table())

    def refused(self, text: str, root: Path | None = None) -> str:
        """What the plan or its check says of the table `text`."""
        nodes, blobs = read(root or self.root())
        table = stagedroot.table(text)
        with self.assertRaises(split.SplitError) as caught:
            split.check(split.plan(nodes, blobs, table), nodes, blobs, table)
        return str(caught.exception)

    def assert_in(self, paths: Collection[str], stage: Collection[str]) -> None:
        self.assertEqual(sorted(path for path in paths if path not in stage), [])

    def test_the_fixture_passes_its_own_checks(self) -> None:
        nodes, blobs = read(self.root())
        table = stagedroot.table()
        split.check(split.plan(nodes, blobs, table), nodes, blobs, table)

    def test_every_path_is_in_a_stage_or_left_out_and_no_file_is_in_both(self) -> None:
        nodes, blobs = read(self.root())
        found = split.plan(nodes, blobs, stagedroot.table())
        files = {node.path for node in nodes if not stat.S_ISDIR(node.mode)}
        self.assertEqual({node.path for node in nodes}, found.stage1 | found.stage2 | found.left_out)
        self.assertEqual(files & found.stage1 & found.stage2, set())
        self.assertEqual(found.left_out & (found.stage1 | found.stage2), set())

    def test_the_closure_follows_depends_pre_depends_and_providers_and_stops_at_a_cut(self) -> None:
        closure = self.split().closure
        self.assertEqual(closure["coreutils"], "")
        self.assertEqual(closure["libc6"], "coreutils")  # Pre-Depends, with a version
        self.assertEqual(closure["mount"], "util-linux")
        self.assertEqual(closure["libother1"], "util-linux")  # the provider of an alternative's virtual package
        self.assertEqual(closure["ca-certificates"], "curl")
        for absent in ("perl-base", "perl", "python3", "gcc-14"):
            self.assertNotIn(absent, closure)

    def test_stage_1_holds_its_packages_files_whatever_path_their_lists_use(self) -> None:
        found = self.split()
        self.assert_in(("usr/bin/cat", "usr/bin/dash", "usr/bin/sh", "usr/sbin/modprobe", "usr/bin/kmod"), found.stage1)
        self.assert_in(("usr/bin/perl", "usr/bin/python3", "usr/bin/python3.13"), found.stage2)
        self.assertIn("usr/lib/libc.diverted", found.stage1, "a diverted file is its package's under the new name")

    def test_stage_2_paths_take_files_of_a_stage_1_package(self) -> None:
        self.assertIn("usr/lib/x86_64-linux-gnu/gconv/UTF-16.so", self.split().stage2)

    def test_a_module_brings_every_module_it_needs_and_the_indexes_are_stage_1s(self) -> None:
        found = self.split()
        ours = ("drivers/net/fast-nic", "lib/helper", "drivers/base", "fs/squashfs/squashfs", "fs/overlayfs/overlay")
        self.assert_in([f"{MODULES}/kernel/{name}.ko.xz" for name in ours], found.stage1)
        self.assert_in([f"{MODULES}/modules.{name}" for name in ("dep", "alias", "builtin")], found.stage1)
        self.assertIn(f"{MODULES}/kernel/fs/bigfs.ko.xz", found.stage2)

    def test_a_firmware_link_takes_its_target_along(self) -> None:
        found = self.split()
        self.assert_in(("usr/lib/firmware/nic/nic.bin", "usr/lib/firmware/vendor/nic-2.bin"), found.stage1)
        self.assertIn("usr/lib/firmware/gpu.bin", found.stage2)

    def test_a_hard_link_group_is_whole_in_one_stage(self) -> None:
        found = self.split()
        self.assert_in(("usr/bin/cat", "usr/local/share/cat-again"), found.stage1)
        self.assert_in(("usr/local/share/built", "usr/local/share/built-again"), found.stage2)

    def test_top_level_entries_and_what_is_mounted_over_stay_in_stage_1(self) -> None:
        found = self.split()
        self.assert_in((".", "bin", "dev", "init", "opt", "proc", "run", "run/lock", "sys", "tmp", "var"), found.stage1)
        self.assertEqual(found.top, ("usr", "var"))
        self.assertNotIn("run/lock", found.stage2)
        self.assertIn("var/empty", found.stage2)

    def test_a_device_node_is_stage_1s_wherever_it_is(self) -> None:
        nodes, blobs = read(self.root())
        nodes += [split.Node("usr/lib/odd", stat.S_IFCHR | 0o600), split.Node("dev/console", stat.S_IFCHR | 0o600)]
        self.assert_in(("usr/lib/odd", "dev/console"), split.plan(nodes, blobs, stagedroot.table()).stage1)

    def test_a_dropped_package_goes_with_its_files_alternatives_and_records(self) -> None:
        found = self.split()
        self.assertEqual([one.name for one in found.dropped], ["gcc-14", "perl"])
        gone = (
            "usr/bin/gcc-14", "usr/lib/gcc", "usr/lib/gcc/14", "usr/lib/gcc/14/cc1", "etc/alternatives/cc",
            "usr/bin/cc", "var/lib/dpkg/alternatives/cc", "var/lib/dpkg/info/gcc-14.list",
            "var/lib/dpkg/info/gcc-14.md5sums", "var/lib/dpkg/status-old", "usr/bin/perl5.40.1",
        )  # fmt: skip
        self.assert_in(gone, found.left_out)
        self.assertIn("usr/bin/perl", found.stage2, "perl-base, which the pattern does not match, stays")
        status = found.rewritten["var/lib/dpkg/status"].decode()
        self.assertNotIn("gcc-14", status)
        self.assertIn("Package: python3\n", status)
        self.assertIn(" with a folded line\n", status)
        self.assertEqual(
            found.rewritten["var/lib/dpkg/triggers/File"], b"/usr/share/ca ca-certificates/noawait\n", "gcc's is gone"
        )

    def test_a_file_a_kept_package_also_lists_stays(self) -> None:
        root = self.root()
        shared = root / "var/lib/dpkg/info/python3.list"
        shared.write_text(shared.read_text() + "/usr/bin/gcc-14\n")
        found = self.split(root=root)
        self.assertIn("usr/bin/gcc-14", found.stage2)
        self.assertIn("usr/bin/cc", found.stage1 | found.stage2, "so its alternative stays too")

    def test_dropped_paths_are_globs_and_a_directory_above_stays(self) -> None:
        found = self.split()
        self.assert_in((f"boot/vmlinuz-{KERNEL}", "usr/share/doc/base-files/copyright"), found.left_out)
        self.assertIn("boot", found.stage1)
        self.assertEqual(split.glob_regex("a/**/b*?.ko"), r"a/.*/b[^/]*[^/]\.ko")
        self.assertFalse(split.matcher(["usr/*"])("usr/share/doc"))
        self.assertTrue(split.matcher(["usr/**"])("usr/share/doc"))
        self.assertFalse(split.matcher([])("usr"))

    def test_every_package_pattern_is_matched_alone(self) -> None:
        """Joined as `(?:a)|(?:b)`, these would be a flag in the middle and a group name twice."""
        text = TABLE.replace("""['gcc(-[0-9]+)?', "perl"]""", """['(?i)GCC.*', '(?P<n>perl)', '(?P<n>perl-base)']""")
        self.assertNotEqual(text, TABLE)
        found = self.split(stagedroot.table(text))
        self.assertEqual([one.name for one in found.dropped], ["gcc-14", "perl", "perl-base"])
        self.assertEqual([one.name for one in self.split().dropped], ["gcc-14", "perl"])

    def test_a_run_of_stars_is_one_and_a_glob_with_many_stars_is_matched_in_good_time(self) -> None:
        self.assertEqual(split.glob_regex("a/****/b"), "a/.*/b")
        self.assertEqual(split.glob_regex("a/**?/b"), "a/.*[^/]/b")
        began = time.monotonic()
        hard = ["**a**a**a**a/b", "a*a*a*a*a*a*b", "**a*a**a*a**a*a**c"]
        self.assertFalse(split.matcher(hard)("a" * 4000 + "x"))
        self.assertTrue(split.matcher(hard)("aaaa/b"))
        self.assertLess(time.monotonic() - began, 5)

    def test_the_two_ways_of_matching_a_glob_agree(self) -> None:
        pieces = ["a", "b", "/", "*", "**", "?", "ab", "a*", "/**/", "."]
        paths = ["", "a", "ab", "a/b", "a/b/ab", "ab/ab", "aab/b", "/", "a//b", "b.a", "abab/a", "a\nb"]
        generator = random.Random(7)
        for _ in range(400):
            glob = "".join(generator.choices(pieces, k=generator.randint(1, 6)))
            by_regex = re.compile(split.glob_regex(glob), re.DOTALL)
            by_places = split.glob_matcher(glob)
            for path in paths:
                self.assertEqual(by_places(path), by_regex.fullmatch(path) is not None, (glob, path))

    def test_without_a_drop_nothing_is_rewritten(self) -> None:
        text = re.sub(r"packages = \['gcc.*\n", "", TABLE)
        found = self.split(stagedroot.table(text))
        self.assertEqual((found.dropped, found.rewritten), ((), {}))
        self.assertIn("usr/bin/gcc-14", found.stage2)

    def test_the_order_of_the_tables_lists_changes_nothing(self) -> None:
        text = TABLE.replace('"base-files", "coreutils", "dash"', '"dash", "coreutils", "base-files"')
        self.assertNotEqual(text, TABLE)
        self.assertEqual(stagedroot.table(text), stagedroot.table())

    # ---- what fails a build -----------------------------------------------------------------------

    def test_a_missing_module_is_named_with_the_stage_it_is_in(self) -> None:
        text = TABLE.replace('"fast-nic", "squashfs"', '"fast-nic", "bigfs", "nowhere"')
        said = self.refused(text)
        self.assertIn("stage 1 lacks the required module bigfs: it is in stage 2", said)
        self.assertIn("stage 1 lacks the required module nowhere: no kernel of the image has it", said)
        self.assertNotIn("fast_nic", said)
        dropped = self.refused(text.replace('"boot/vmlinuz-*"', '"usr/lib/modules/*/kernel/fs/bigfs*"'))
        self.assertIn("stage 1 lacks the required module bigfs: it is dropped", dropped)
        self.assertIn("stage 2 lacks the required module bigfs: it is dropped", dropped)

    def test_a_module_built_into_the_kernel_is_there(self) -> None:
        text = TABLE.replace('"fast-nic", "squashfs"', '"loop"')
        nodes, blobs = read(self.root())
        table = stagedroot.table(text)
        split.check(split.plan(nodes, blobs, table), nodes, blobs, table)

    def test_a_missing_path_is_named_with_where_it_is(self) -> None:
        text = TABLE.replace('"usr/bin/systemctl", ', '"usr/bin/python3", "usr/bin/gcc-14", "usr/bin/absent", ')
        said = self.refused(text).splitlines()
        self.assertEqual(
            said,
            [
                "stage 1 lacks the required path usr/bin/absent: the image does not have it",
                "stage 1 lacks the required path usr/bin/gcc-14: it is dropped",
                "stage 1 lacks the required path usr/bin/python3: it is in stage 2",
            ],
        )

    def test_a_required_link_needs_its_target_in_the_same_stage(self) -> None:
        text = TABLE.replace('paths = ["etc/**", ', 'paths = ["usr/bin/python3", "etc/**", ')
        text = text.replace('"usr/bin/systemctl", ', '"usr/bin/python3", ')
        self.assertIn(
            "stage 1's required path usr/bin/python3 is a link to usr/bin/python3.13, which it lacks: it is in stage 2",
            self.refused(text),
        )

    def test_a_path_is_required_for_a_package_only_when_the_image_has_it(self) -> None:
        text = TABLE.replace("absent-package = ", "libc6 = ")
        self.assertEqual(
            self.refused(text), "stage 2 lacks the required path usr/bin/absent: the image does not have it"
        )

    def test_stage_1_must_hold_what_mounts_stage_2(self) -> None:
        text = TABLE.replace('"udev", ', "").replace(', "fs/overlayfs/**"', "").replace(', "curl"]', "]")
        said = self.refused(text)
        self.assertIn("stage 1 lacks the mount script's path usr/bin/udevadm: it is in stage 2", said)
        self.assertIn("stage 1 lacks the mount script's module overlay: it is in stage 2", said)
        self.assertIn("stage 1 lacks the mount script's path usr/bin/curl: it is in stage 2", said)
        alone = self.refused(text.replace('remote = "github:example/images"', ""))
        self.assertNotIn("curl", alone, "only a remote needs curl")

    def test_a_dependency_that_is_dropped_is_named_with_what_needs_it(self) -> None:
        text = TABLE.replace('"boot/vmlinuz-*"', '"usr/lib/modules/*/kernel/lib/**"')
        self.assertIn(
            "module kernel/drivers/net/fast-nic.ko.xz needs kernel/lib/helper.ko.xz, which is dropped",
            self.refused(text),
        )

    def test_a_root_package_that_is_not_there_is_named(self) -> None:
        text = TABLE.replace('"curl"]', '"curl", "absent", "gcc-14"]')
        self.assertIn("does not have, or drops: absent, gcc-14", self.refused(text))

    def test_over_budget_gives_both_sizes(self) -> None:
        table = stagedroot.table()
        split.check_budgets(table, 4 << 20, 4 << 20)
        with self.assertRaises(split.SplitError) as caught:
            split.check_budgets(table, (4 << 20) + 1, 3 << 20)
        self.assertEqual(
            str(caught.exception),
            "over budget: stage 1. Stage 1 (vmlinuz and initrd.zst) is 4.0 MiB of 4, "
            "stage 2 (stage2.squashfs) is 3.0 MiB of 4",
        )
        with self.assertRaisesRegex(split.SplitError, "over budget: stage 1 and stage 2"):
            split.check_budgets(table, 9 << 20, 9 << 20)


@unittest.skipUnless(TOOLS, "zstd and mksquashfs are needed to write the stages")
class KitTest(unittest.TestCase):
    """The program a build hands the builder, run the way build.sh runs it."""

    scratch: ClassVar[tempfile.TemporaryDirectory[str]]
    dir: ClassVar[Path]
    kit: ClassVar[Path]
    said: ClassVar[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scratch = tempfile.TemporaryDirectory(prefix="stages-kit-test-")
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.dir = Path(cls.scratch.name)
        cls.kit = cls.dir / "first" / "kit.tar"
        done = cls.pack("first")
        assert done.returncode == 0, done.stderr
        cls.said = done.stdout

    @classmethod
    def pack(cls, name: str, text: str = TABLE) -> subprocess.CompletedProcess[str]:
        """One kit in `<name>/kit.tar`, from a root and a program directory of its own."""
        work = cls.dir / name
        root = work / "root"
        root.mkdir(parents=True)
        stagedroot.make_root(root)
        run.stage_program(work, stagedroot.table(text))
        return subprocess.run(
            [
                sys.executable, "-I", "-B", str(work / "stages"), "--root", str(root), "--epoch", str(EPOCH),
                "--image", "installer", "--table", str(work / "stages.json"), "--out", str(work / "kit.tar"),
                "--status-out", str(work / "status"),
            ],
            capture_output=True, text=True, check=False, cwd="/", env={**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)},
        )  # fmt: skip

    def member(self, name: str, scratch: Path) -> Path:
        with tarfile.open(self.kit, mode="r:") as archive:
            return kit.extracted(archive, name, scratch)

    def stage1(self) -> dict[str, initrd.Member]:
        with tempfile.TemporaryDirectory() as tmp, zstd.reading(self.member("initrd.zst", Path(tmp))) as stream:
            plain = io.BytesIO(stream.read())
        return {one.name: one for one in initrd.read_members(plain, contents=True)}

    def stage2(self) -> dict[str, tuple[squashfs.Entry, bytes]]:
        with tempfile.TemporaryDirectory() as tmp, self.member("stage2.squashfs", Path(tmp)).open("rb") as handle:
            image = squashfs.open_image(handle)
            self.assertEqual((image.superblock.compression, image.superblock.mkfs_time), (squashfs.ZSTD, EPOCH))
            return {
                one.path: (one, b"".join(squashfs.read_data(image, one)) if one.kind == "file" else b"")
                for one in squashfs.walk(image)
            }

    def test_the_kit_holds_its_four_files_in_order_as_root_at_the_epoch(self) -> None:
        with tarfile.open(self.kit, mode="r:") as archive:
            members = archive.getmembers()
        self.assertEqual([one.name for one in members], ["kit.json", "vmlinuz", "initrd.zst", "stage2.squashfs"])
        for one in members:
            self.assertEqual((one.mode, one.uid, one.gid, one.uname, one.mtime), (0o644, 0, 0, "", EPOCH))
        self.assertIn(f"kit in two stages for kernel {KERNEL}", self.said)

    def test_the_same_root_and_table_give_the_same_bytes(self) -> None:
        self.assertEqual(self.pack("second").returncode, 0)
        self.assertEqual(self.kit.read_bytes(), (self.dir / "second" / "kit.tar").read_bytes())
        self.assertEqual((self.dir / "first" / "status").read_bytes(), (self.dir / "second" / "status").read_bytes())

    def test_kit_json_describes_the_split(self) -> None:
        described = initrd.read_kit(str(self.kit))
        self.assertEqual((described["schema"], described["image"], described["kernel"]), (2, "installer", KERNEL))
        found = described["stages"]
        assert isinstance(found, dict)
        self.assertEqual(found["remote"], "github:example/images")
        self.assertEqual(found["dropped"], [["gcc-14", "1.0", "amd64"], ["perl", "1.0", "amd64"]])
        one, two = found["stage1"], found["stage2"]
        self.assertEqual((one["budget_mib"], two["budget_mib"]), (4, 4))
        self.assertEqual((two["top"], two["probe"]), (["usr", "var"], "usr/bin/python3"))
        with tarfile.open(self.kit, mode="r:") as archive:
            sizes = {member.name: member.size for member in archive}
        self.assertEqual(one["packed"], sizes["vmlinuz"] + sizes["initrd.zst"])
        self.assertEqual(two["packed"], sizes["stage2.squashfs"])
        self.assertGreater(two["unpacked"], 1300)

    def test_the_two_stages_hold_the_split_with_owners_links_and_clamped_times(self) -> None:
        first, second = self.stage1(), self.stage2()
        self.assertEqual(first["init"].link, "/sbin/init")
        self.assertEqual(first["usr/bin/cat"].ino, first["usr/local/share/cat-again"].ino)
        self.assertEqual({one.mtime for one in first.values()}, {EPOCH})
        self.assertNotIn("usr/bin/python3", first)
        self.assertNotIn(f"boot/vmlinuz-{KERNEL}", first)
        entry, data = second["/usr/bin/python3.13"]
        self.assertEqual((entry.mode, entry.uid, entry.mtime), (0o755, os.getuid(), EPOCH))
        self.assertEqual(data, b"#!/bin/sh\necho /usr/bin/python3.13\n")
        self.assertEqual(second["/usr/bin/python3"][0].target, "python3.13")
        built, again = second["/usr/local/share/built"][0], second["/usr/local/share/built-again"][0]
        self.assertEqual((built.inode, built.nlink), (again.inode, 2))
        self.assertNotIn("/usr/bin/cat", second)
        root = second["/"][0]
        self.assertEqual((root.mode, root.uid, root.gid, root.mtime), (0o755, 0, 0, EPOCH))
        self.assertEqual({path.split("/")[1] for path in second if path != "/"}, {"usr", "var"})

    def test_stage_1_carries_the_digest_of_stage_2_and_what_mounts_it(self) -> None:
        first = self.stage1()
        files = initrd.read_kit(str(self.kit))["files"]
        assert isinstance(files, dict)
        env = first["etc/factory/stage2.env"].data
        assert env is not None
        self.assertEqual(
            env.decode().splitlines(),
            [
                f"STAGE2_SHA256={files['stage2.squashfs']['sha256']}",
                'STAGE2_TOP="usr var"',
                'STAGE2_SOURCES="esp remote push"',
                'STAGE2_REMOTE="github:example/images"',
            ],
        )
        self.assertEqual(stages.stage2_env("ab", ["usr"], None).decode().splitlines()[2], 'STAGE2_SOURCES="esp push"')
        self.assertEqual(stat.S_IMODE(first["usr/lib/factory/stage2.sh"].mode), 0o755)
        unit = first["etc/systemd/system/multi-user.target.wants/factory-stage2.service"]
        self.assertEqual(unit.link, "../factory-stage2.service")
        self.assertIn(b"ExecStart=/bin/sh /usr/lib/factory/stage2.sh", first[stages.UNIT_PATH].data or b"")

    def test_dpkg_says_what_is_left_in_the_kit_and_beside_it(self) -> None:
        status = self.stage1()["var/lib/dpkg/status"].data or b""
        self.assertEqual(status, (self.dir / "first" / "status").read_bytes())
        self.assertNotIn(b"gcc-14", status)

    def test_the_checks_read_both_stages_as_one_root(self) -> None:
        read = kit.read_kit(self.kit)
        self.assertEqual((read.kernel, read.problems), (KERNEL, ()))
        assert read.stages is not None
        self.assertEqual(read.stages.probe, "usr/bin/python3")
        self.assertEqual([one[0] for one in read.stages.dropped], ["gcc-14", "perl"])
        self.assertEqual(list(read.files), ["vmlinuz", "initrd.zst", "stage2.squashfs"])
        wanted = frozenset(("/etc/machine-id", "/usr/lib/firmware/gpu.bin"))
        scanned = kit.scan_kit(self.kit, wanted, "gpu firmware", True)
        paths = [member.path for member in scanned.members]
        self.assertEqual(len(paths), len(set(paths)), "a directory of both stages is there once")
        self.assertLessEqual({"/usr/bin/cat", "/usr/bin/python3", "/var/empty", "/init"}, set(paths))
        self.assertEqual(scanned.contents["/etc/machine-id"], b"uninitialized\n")
        self.assertIn(b"gpu", scanned.contents["/usr/lib/firmware/gpu.bin"])
        self.assertEqual([hit.path for hit in scanned.needle_hits], ["/usr/lib/firmware/gpu.bin"])
        self.assertEqual(list(self.kit.parent.glob(".kit-*")), [], "the scan leaves no scratch behind")

    def swapped(self) -> Path:
        """This kit with the stage 2 of another build and a kit.json that lists it: every digest in the kit is true,
        and only stage 1 knows that it was built for another stage 2."""
        original = stagedroot.make_root

        def other(root: Path) -> None:
            original(root)
            (root / "usr/local/share/noise").write_bytes(b"another build")

        with mock.patch.object(stagedroot, "make_root", other):
            self.assertEqual(self.pack("other").returncode, 0)
        parts: dict[str, bytes] = {}
        for path in (self.kit, self.dir / "other" / "kit.tar"):
            with tarfile.open(path, mode="r:") as archive:
                for member in archive:
                    handle = archive.extractfile(member)
                    assert handle is not None
                    parts[f"{path.parent.name}/{member.name}"] = handle.read()
        manifest = json.loads(parts["first/kit.json"])
        stage2 = parts["other/stage2.squashfs"]
        manifest["files"]["stage2.squashfs"] = {"sha256": hashlib.sha256(stage2).hexdigest(), "size": len(stage2)}
        parts["first/kit.json"] = kit.canonical(manifest)
        parts["first/stage2.squashfs"] = stage2
        path = self.dir / "swapped" / "kit.tar"
        path.parent.mkdir()
        with tarfile.open(path, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name in kit.STAGED_MEMBERS:
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(parts[f"first/{name}"]), 0o644, EPOCH
                archive.addfile(info, io.BytesIO(parts[f"first/{name}"]))
        return path

    def test_a_stage_2_that_stage_1_was_not_built_for_is_refused_by_test_and_by_verify(self) -> None:
        self.assertEqual(kit.read_kit(self.kit).problems, ())
        path = self.swapped()
        read = kit.read_kit(path)
        first, second = kit.read_kit(self.kit).files["stage2.squashfs"][0], read.files["stage2.squashfs"][0]
        self.assertNotEqual(first, second)
        problem = f"initrd.zst takes the stage2.squashfs with sha256 {first}, and the kit holds {second}"
        self.assertEqual(read.problems, (problem,), "kit.json and the files agree: stage 1 is what tells")
        assert read.stages is not None
        shown = vm.Report(KERNEL, "", "", "running", stage2=read.stages.sha256, tool="ok")
        booted = vm.installer_boot(read.kernel, read.problems, vm.Boot(shown, None, ""), "kit.tar", read.stages)
        self.assertEqual((booted.outcome, booted.failed), ("FAILED", (f"kit-json-matches-files: {problem}",)))
        self.assertEqual(verify.stage_problems(path, "", [], "kit.tar"), [f"kit.tar: {problem}"])

    def test_a_stage_1_without_a_stage_2_digest_or_that_cannot_be_read_is_refused(self) -> None:
        with mock.patch.object(kit, "ENV_PATH", "/etc/factory/nowhere.env"):
            self.assertIn("does not name its stage 2", kit.read_kit(self.kit).problems[0])
        with mock.patch.object(zstd, "COMMAND", ("zstd-that-is-not-there",)):
            missing = kit.read_kit(self.kit).problems
        self.assertEqual(len(missing), 1)
        self.assertIn("initrd.zst cannot be read to find the digest of its stage 2: the zstd command", missing[0])

    def test_the_subjects_are_the_kit_the_kernel_and_both_stages(self) -> None:
        kernel, also = run.kit_subjects(self.kit)
        self.assertEqual(kernel, KERNEL)
        self.assertEqual([name for name, _ in also], ["vmlinuz", "initrd.zst", "stage2.squashfs"])
        read = kit.read_kit(self.kit)
        good = [("installer.tar", "aa" * 32), *also]
        self.assertEqual(kit.subjects_problems(good, "installer.tar", "aa" * 32, read), [])
        self.assertIn(
            "then initrd.zst, then stage2.squashfs",
            kit.subjects_problems(good[:-1], "installer.tar", "aa" * 32, read)[0],
        )

    def test_a_required_module_that_is_missing_fails_the_build_by_name(self) -> None:
        done = self.pack("missing", TABLE.replace('"fast-nic", "squashfs"', '"bigfs"'))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stderr, "stages.installer: stage 1 lacks the required module bigfs: it is in stage 2\n")
        self.assertFalse((self.dir / "missing" / "kit.tar").exists())

    def test_a_stage_over_its_budget_fails_the_build_with_both_sizes(self) -> None:
        original = stagedroot.make_root

        def larger(root: Path) -> None:
            original(root)
            (root / "usr/local/share/noise").write_bytes(os.urandom(2 << 20))

        with mock.patch.object(stagedroot, "make_root", larger):
            done = self.pack("over", TABLE.replace("budget_mib = 4\n\n[stage2.req", "budget_mib = 1\n\n[stage2.req"))
        self.assertEqual(done.returncode, 1)
        self.assertRegex(
            done.stderr, r"over budget: stage 2\. Stage 1 .* is 0\.0 MiB of 4, stage 2 .* is 2\.0 MiB of 1"
        )
        self.assertEqual(sorted(path.name for path in (self.dir / "over").glob("kit*")), [])

    def test_a_root_that_has_the_factorys_files_already_is_refused(self) -> None:
        with self.assertRaisesRegex(split.SplitError, "/etc/factory/stage2.env is already in the root"):
            root = self.dir / "taken"
            (root / "etc/factory").mkdir(parents=True)
            (root / "etc/factory/stage2.env").write_text("")
            stages.put(str(root), stages.ENV_PATH, b"", 0o644, EPOCH)

    def test_a_command_that_fails_is_named(self) -> None:
        with self.assertRaisesRegex(split.SplitError, "sh failed"), stages.piped_into(["sh", "-c", "exit 3"], None):
            pass

    def test_the_program_directory_is_the_packages_own_modules(self) -> None:
        program = self.dir / "first" / "stages"
        self.assertEqual(json.loads((self.dir / "first" / "stages.json").read_text())["stage1"]["cut"], ["perl-base"])
        found = {str(path.relative_to(program)) for path in program.rglob("*") if path.is_file()}
        self.assertEqual(found, {"__main__.py", *(f"{stages.PACKAGE}/{name}" for name in stages.PROGRAM_FILES)})


if __name__ == "__main__":
    unittest.main()
