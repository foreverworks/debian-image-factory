"""An Incus image's squashfs rootfs as a tarball (checks/rootfs_tar.py), held to the fixtures' own listings."""

import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from debian_image_factory.checks import rootfs_tar
from debian_image_factory.squashfs import SquashfsError
from tests.support import incusimage

TYPES = {
    "file": tarfile.REGTYPE,
    "dir": tarfile.DIRTYPE,
    "symlink": tarfile.SYMTYPE,
    "char": tarfile.CHRTYPE,
    "block": tarfile.BLKTYPE,
    "fifo": tarfile.FIFOTYPE,
}


class ChunksTest(unittest.TestCase):
    def test_reads_across_chunk_boundaries_and_ends_with_empty_bytes(self) -> None:
        chunks = rootfs_tar.Chunks(iter([b"abc", b"", b"defg", b"h"]))
        got = [chunks.read(2), chunks.read(4), chunks.read(10), chunks.read(1)]
        self.assertEqual(got, [b"ab", b"cdef", b"gh", b""])

    def test_reads_everything_without_a_size(self) -> None:
        self.assertEqual(rootfs_tar.Chunks(iter([b"ab", b"cd"])).read(), b"abcd")


class WriteTarballTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="rootfs-tar-")
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)

    def written(self, fixture: str) -> tuple[list[dict[str, object]], Path]:
        rootfs = self.dir / f"{fixture}.sqsh"
        rootfs.write_bytes(incusimage.fixture(fixture))
        tarball = self.dir / f"{fixture}.tar"
        rootfs_tar.write_tarball(rootfs, tarball)
        listing = json.loads((incusimage.FIXTURES / f"{fixture}.json").read_text())
        return listing, tarball

    def test_every_entry_is_there_with_its_type_mode_owner_time_and_bytes(self) -> None:
        listing, tarball = self.written("tree-gzip")
        with tarfile.open(tarball) as archive:
            found = {info.name: info for info in archive}
            expected = [one for one in listing if one["path"] != "/" and one["kind"] in TYPES]
            self.assertEqual(sorted(found), sorted(str(one["path"]).lstrip("/") for one in expected))
            hard = 0
            for one in expected:
                info = found[str(one["path"]).lstrip("/")]
                self.assertEqual((info.uid, info.gid, info.mtime), (one["uid"], one["gid"], one["mtime"]), one["path"])
                self.assertEqual(info.mode, one["mode"], one["path"])
                if info.islnk():  # a second name of a file: its bytes are the first name's
                    hard += 1
                    continue
                self.assertEqual(info.type, TYPES[str(one["kind"])], one["path"])
                if one["kind"] == "file":
                    source = archive.extractfile(info)
                    assert source is not None
                    self.assertEqual(hashlib.sha256(source.read()).hexdigest(), one["sha256"], one["path"])
                elif one["kind"] == "symlink":
                    self.assertEqual(info.linkname, one["target"])
                elif one["kind"] in ("char", "block"):
                    self.assertEqual((info.devmajor, info.devminor), (one["major"], one["minor"]))
            self.assertGreater(hard, 0, "the fixture has hard links")

    def test_the_root_and_a_socket_are_left_out(self) -> None:
        listing, tarball = self.written("scan")
        self.assertIn("socket", {one["kind"] for one in listing})
        with tarfile.open(tarball) as archive:
            names = archive.getnames()
        self.assertNotIn("", names)
        self.assertNotIn(".", names)
        self.assertEqual(len(names), len([one for one in listing if one["path"] != "/" and one["kind"] != "socket"]))

    def test_a_hard_link_names_the_first_path_that_was_written(self) -> None:
        _, tarball = self.written("tree-gzip")
        with tarfile.open(tarball) as archive:
            members = archive.getmembers()
        written: set[str] = set()
        links = 0
        for info in members:
            if info.islnk():
                links += 1
                self.assertIn(info.linkname, written)
                self.assertEqual(info.size, 0)
            written.add(info.name)
        self.assertGreater(links, 0)

    def test_a_file_that_is_not_a_squashfs_image_raises(self) -> None:
        bad = self.dir / "bad.sqsh"
        bad.write_bytes(b"not a squashfs image" * 10)
        with self.assertRaises(SquashfsError):
            rootfs_tar.write_tarball(bad, self.dir / "bad.tar")


if __name__ == "__main__":
    unittest.main()
