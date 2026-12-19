"""An Incus image's root filesystem (`*.rootfs.squashfs`) as a tarball, for `docker import`.

An OS root is a tarball already, and `locked-inputs` runs a module's probe in it by importing it as a
container image (container.imported). An Incus image's rootfs is a squashfs image that Docker cannot read, so
this writes the tarball of the same tree: every entry with its type, mode, owner and time, a regular file's
bytes read in chunks, never the whole file at once. Docker does not need the root entry, extended attributes
or sockets for a probe, so those are left out. A file with other names (a squashfs hard link) is a hard link
in the tarball, to the first name the walk met.
"""

import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Final

from .. import squashfs

TYPES: Final[dict[squashfs.Kind, bytes]] = {
    "file": tarfile.REGTYPE,
    "dir": tarfile.DIRTYPE,
    "symlink": tarfile.SYMTYPE,
    "char": tarfile.CHRTYPE,
    "block": tarfile.BLKTYPE,
    "fifo": tarfile.FIFOTYPE,
}
"""The tar type of each squashfs kind the tarball holds (a socket is left out)."""


class Chunks:
    """A readable over an iterator of byte chunks, which is all `tarfile` asks of a file's content."""

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self.chunks = chunks
        self.held = b""

    def read(self, size: int = -1) -> bytes:
        while size < 0 or len(self.held) < size:
            more = next(self.chunks, None)
            if more is None:
                break
            self.held += more
        if size < 0:
            size = len(self.held)
        out, self.held = self.held[:size], self.held[size:]
        return out


def member(entry: squashfs.Entry, first_link: dict[int, str]) -> tarfile.TarInfo | None:
    """The tar header of one squashfs entry; None for the root and for what the tarball leaves out."""
    if entry.path == "/" or entry.kind not in TYPES:
        return None
    info = tarfile.TarInfo(entry.path.lstrip("/"))
    info.mode, info.uid, info.gid, info.mtime = entry.mode, entry.uid, entry.gid, entry.mtime
    info.type = TYPES[entry.kind]
    if entry.kind == "symlink":
        info.linkname = entry.target
    elif entry.kind in ("char", "block"):
        info.devmajor, info.devminor = entry.major, entry.minor
    elif entry.kind == "file":
        info.size = entry.size
        if entry.nlink > 1:
            earlier = first_link.setdefault(entry.inode, info.name)
            if earlier != info.name:
                info.type, info.size, info.linkname = tarfile.LNKTYPE, 0, earlier
    return info


def write_tarball(rootfs: Path, tarball: Path) -> None:
    """Write the tree of the squashfs image `rootfs` to `tarball`. Raises squashfs.SquashfsError or OSError
    when the image cannot be read, or the tarball cannot be written."""
    first_link: dict[int, str] = {}
    with rootfs.open("rb") as handle, tarfile.open(tarball, "w") as archive:
        image = squashfs.open_image(handle)
        for entry in squashfs.walk(image):
            info = member(entry, first_link)
            if info is None:
                continue
            regular = info.type == tarfile.REGTYPE
            archive.addfile(info, Chunks(squashfs.read_data(image, entry)) if regular else None)
