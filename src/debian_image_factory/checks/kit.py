"""An installer kit (DESIGN 8.1): the tarball holding `kit.json`, `vmlinuz` and `initrd.img`, in that order, or, for
one in two stages, `kit.json`, `vmlinuz`, `initrd.zst` and `stage2.squashfs`.

`kit_problems` is pure: how the members and kit.json disagree. `read_kit` is the edge that reads the
tarball once for that; `scan_kit` reads the initrd (a gzip newc cpio of the whole root) through
`newc.entries` for the file checks, and searches kit.json and the kernel for the build snapshot too. For a kit in two
stages `read_kit` also reads the digest of stage 2 that stage 1 carries and `kit_problems` holds it to the stage 2
the kit has. The two stages of a kit are one root to every check, the one that runs once stage 2 is overlaid on
stage 1: where both hold a path, stage 1's is the one that shows.
"""

import gzip
import hashlib
import json
import re
import shutil
import tarfile
import tempfile
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from input_lock import Package

from .. import zstd
from . import newc, scanning, squashfs_scan, tarball
from .scanning import Needle
from .tarball import Hit, Keep, Scan, keep_none

KIT_JSON: Final = "kit.json"
VMLINUZ: Final = "vmlinuz"
INITRD: Final = "initrd.img"
MEMBERS: Final = (KIT_JSON, VMLINUZ, INITRD)
FILES: Final = (VMLINUZ, INITRD)
STAGE1: Final = "initrd.zst"
STAGE2: Final = "stage2.squashfs"
STAGED_MEMBERS: Final = (KIT_JSON, VMLINUZ, STAGE1, STAGE2)
STAGED_FILES: Final = STAGED_MEMBERS[1:]
KNOWN_FILES: Final = (*FILES, STAGE1, STAGE2)
CHUNK: Final = 1024 * 1024
MAX_KIT_JSON: Final = 256 * 1024
PROBE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./+-]*")
"""A probe's path: the boot check puts it in a shell line."""
ENV_PATH: Final = "/etc/factory/stage2.env"
"""Where stage 1 names the one stage 2 it takes (`build.stages.ENV_PATH`, as the checks' readers write paths)."""
BAKED: Final = re.compile(r"^STAGE2_SHA256=([0-9a-f]{64})$", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class Facts:
    """What a kit tarball holds: its members' names and whether each is a regular file, in order; kit.json's
    bytes; and the sha256 and size of every other file as it is."""

    members: tuple[tuple[str, bool], ...]
    manifest: bytes | None
    files: Mapping[str, tuple[str, int]]
    baked: str | None = None
    """For a kit in two stages: the digest of stage 2 that stage 1 carries (`STAGE2_SHA256` in its
    `etc/factory/stage2.env`), None when it carries none."""
    unreadable: str | None = None
    """Why stage 1 could not be read for that, when it could not."""


@dataclass(frozen=True, slots=True)
class Stages:
    """What kit.json says of a kit in two stages, as far as the checks read it."""

    sha256: str
    """Stage 2's digest, which stage 1 carries and the mount script checks."""
    probe: str | None
    """A program only stage 2 has, relative to the root; None when the definition requires none of it."""
    dropped: tuple[Package, ...]
    """The packages neither stage holds, though the plan installed them."""


@dataclass(frozen=True, slots=True)
class Kit:
    kernel: str | None
    """The kernel kit.json names, None when it names none."""
    problems: tuple[str, ...]
    files: Mapping[str, tuple[str, int]]
    """(sha256, size) of the bytes the kit holds, for every file but kit.json, in the kit's order."""
    stages: Stages | None = None


def canonical(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def kit_problems(facts: Facts) -> Kit:
    """How the kit is not what DESIGN 8.1 says: exactly the regular files of its schema in order, kit.json
    canonical, a kernel, each file's sha256 and size as listed and, for a kit in two stages, what it says of them and
    that stage 1 names the stage 2 the kit holds."""
    problems: list[str] = []
    names = tuple(name for name, _ in facts.members)
    staged = STAGE1 in names or STAGE2 in names
    members, files, schema = (STAGED_MEMBERS, STAGED_FILES, 2) if staged else (MEMBERS, FILES, 1)
    if names != members:
        problems.append(f"the kit holds {', '.join(names) or 'nothing'}, not {', '.join(members)} in that order")
    problems += [f"{name} is not a regular file" for name, regular in facts.members if not regular]
    if facts.manifest is None:
        return Kit(None, (*problems, f"there is no {KIT_JSON}"), facts.files)
    try:
        document = json.loads(facts.manifest)
    except ValueError as error:
        return Kit(None, (*problems, f"{KIT_JSON} is not JSON: {error}"), facts.files)
    if not isinstance(document, dict):
        return Kit(None, (*problems, f"{KIT_JSON} is not an object"), facts.files)
    if canonical(document) != facts.manifest:
        problems.append(f"{KIT_JSON} is not canonical JSON (sorted keys, no whitespace, one newline)")
    if document.get("schema") != schema:
        problems.append(f"{KIT_JSON} has schema {document.get('schema')!r}, not {schema}")
    kernel = document.get("kernel")
    if not isinstance(kernel, str) or not kernel:
        problems.append(f"{KIT_JSON} names no kernel")
        kernel = None
    listed = document.get("files")
    listed = listed if isinstance(listed, dict) else {}
    for name in files:
        entry, actual = listed.get(name), facts.files.get(name)
        if not isinstance(entry, dict):
            problems.append(f"{KIT_JSON} does not list {name}")
        elif actual is None:
            problems.append(f"{KIT_JSON} lists {name}, which the kit does not hold")
        else:
            if entry.get("sha256") != actual[0]:
                problems.append(f"{KIT_JSON} says {name} has sha256 {entry.get('sha256')}, it has {actual[0]}")
            if entry.get("size") != actual[1]:
                problems.append(f"{KIT_JSON} says {name} is {entry.get('size')} bytes, it is {actual[1]}")
    extra = sorted(set(listed) - set(files))
    if extra:
        problems.append(f"{KIT_JSON} lists files the kit format has not: {', '.join(extra)}")
    stages = None
    if staged:
        second = facts.files.get(STAGE2, ("", 0))[0]
        stages = stages_of(document.get("stages"), second)
        if stages is None:
            problems.append(f"{KIT_JSON} does not describe the kit's two stages")
        problems += pair_problems(facts, second)
    return Kit(kernel, tuple(problems), facts.files, stages)


def pair_problems(facts: Facts, second: str) -> list[str]:
    """Whether stage 1 takes the stage 2 the kit holds: it carries the digest the mount script checks, and a
    stage 2 of another build, with a kit.json that says so, is a different kit that this one is not."""
    if not second:
        return []  # the kit lacks the file, which is said already
    if facts.unreadable is not None:
        return [f"{STAGE1} cannot be read to find the digest of its stage 2: {facts.unreadable}"]
    if facts.baked is None:
        return [f"{STAGE1} does not name its stage 2: {ENV_PATH} is missing or has no STAGE2_SHA256"]
    if facts.baked != second:
        return [f"{STAGE1} takes the {STAGE2} with sha256 {facts.baked}, and the kit holds {second}"]
    return []


def stages_of(described: object, sha256: str) -> Stages | None:
    """kit.json's `stages` object, None when it is not one."""
    if not isinstance(described, dict):
        return None
    second, dropped = described.get("stage2"), described.get("dropped")
    if not isinstance(second, dict) or not isinstance(dropped, list):
        return None
    probe = second.get("probe")
    if probe is not None and not (isinstance(probe, str) and PROBE.fullmatch(probe)):
        return None
    packages: list[Package] = []
    for row in dropped:
        if not isinstance(row, list) or len(row) != 3 or not all(isinstance(part, str) for part in row):
            return None
        packages.append((row[0], row[1], row[2]))
    return Stages(sha256, probe, tuple(packages))


def read_kit(path: Path) -> Kit:
    """One pass over the kit tarball: its members, kit.json, the files' digests. Raises tarfile.TarError or
    OSError when it is not a readable tarball."""
    members: list[tuple[str, bool]] = []
    manifest: bytes | None = None
    files: dict[str, tuple[str, int]] = {}
    with tarfile.open(path, mode="r:") as archive:
        for info in archive:
            members.append((info.name, info.isreg()))
            handle = archive.extractfile(info) if info.isreg() else None
            if handle is None:
                continue
            with handle:
                if info.name == KIT_JSON:
                    manifest = handle.read(MAX_KIT_JSON)
                elif info.name in KNOWN_FILES:
                    digest = hashlib.sha256()
                    size = 0
                    while chunk := handle.read(CHUNK):
                        digest.update(chunk)
                        size += len(chunk)
                    files[info.name] = (digest.hexdigest(), size)
        baked, unreadable = baked_digest(archive, files) if STAGE1 in files and STAGE2 in files else (None, None)
    return kit_problems(Facts(tuple(members), manifest, files, baked, unreadable))


def baked_digest(archive: tarfile.TarFile, files: Mapping[str, tuple[str, int]]) -> tuple[str | None, str | None]:
    """(the digest of stage 2 that stage 1 names, None; or None and why stage 1 could not be read), from the
    `etc/factory/stage2.env` in the kit's `initrd.zst`. Without a `zstd` command it is the second."""
    try:
        with tempfile.TemporaryDirectory(prefix=".kit-") as scratch:
            path = extracted(archive, STAGE1, Path(scratch))
            with zstd.reading(path) as stream:
                found: str | None = None
                for _, member, data in newc.entries(stream.read):
                    if member.path == ENV_PATH and member.kind == "file" and found is None:
                        text = BAKED.search(b"".join(data).decode("utf-8", "replace"))
                        found = text.group(1) if text else None
        return found, None
    except (OSError, newc.NewcError, EOFError, tarfile.TarError) as error:
        return None, str(error) or type(error).__name__


def scan_kit(path: Path, wanted: frozenset[str], needle: Needle, keys: bool, keep: Keep = keep_none) -> Scan:
    """The initrd's root, as `tarball.scan_entries` sees it, plus where the needle is in kit.json or the
    kernel (named `kit.json` and `vmlinuz`, outside the root). Raises tarfile.TarError, newc.NewcError,
    EOFError or OSError (gzip.BadGzipFile among them) when the kit or its initrd cannot be read."""
    try:
        return scanned_kit(path, wanted, needle, keys, keep)
    except KeyError as error:  # tarfile's answer for a member the kit lacks
        raise tarfile.TarError(f"the kit has no {error.args[0] if error.args else 'such member'}") from None
    except zlib.error as error:  # a corrupt deflate stream in the initrd
        raise EOFError(f"the initrd is not a readable gzip stream: {error}") from None


def scanned_kit(path: Path, wanted: frozenset[str], needle: Needle, keys: bool, keep: Keep) -> Scan:
    extra: list[Hit] = []
    needles = tuple(one.encode() for one in scanning.needles_of(needle))
    with tarfile.open(path, mode="r:") as archive:
        staged = STAGE2 in archive.getnames()
        for name in (KIT_JSON, VMLINUZ):
            handle = archive.extractfile(name) if needles else None
            if handle is not None:
                with handle:
                    if scanning.scan(tarball.chunks_of(handle), needles, False).needle:
                        extra.append(Hit("content", name))
        if staged:
            scanned = scanned_stages(archive, path, wanted, needle, keys, keep)
            hits = [*extra, *scanned.needle_hits][: tarball.HITS_LIMIT]
            return Scan(scanned.members, scanned.contents, scanned.key_files, tuple(hits))
        source = archive.extractfile(INITRD)
        if source is None:
            raise tarfile.TarError(f"the kit has no regular file {INITRD}")
        with source, gzip.GzipFile(fileobj=source, mode="rb") as stream:
            scanned = tarball.scan_entries(newc.entries(stream.read), wanted, needle, keys, keep)
    hits = [*extra, *scanned.needle_hits][: tarball.HITS_LIMIT]
    return Scan(scanned.members, scanned.contents, scanned.key_files, tuple(hits))


def extracted(archive: tarfile.TarFile, name: str, folder: Path) -> Path:
    """A member of the kit as a file of its own."""
    source = archive.extractfile(name)
    if source is None:
        raise tarfile.TarError(f"the kit has no regular file {name}")
    with source, (folder / name).open("wb") as target:
        shutil.copyfileobj(source, target, CHUNK)
    return folder / name


def scanned_stages(
    archive: tarfile.TarFile, kit: Path, wanted: frozenset[str], needle: Needle, keys: bool, keep: Keep
) -> Scan:
    """Both stages as one root. Every byte of each is searched, a file of stage 2 that stage 1 hides included."""
    with tempfile.TemporaryDirectory(prefix=".kit-", dir=kit.parent) as scratch:
        with zstd.reading(extracted(archive, STAGE1, Path(scratch))) as stream:
            first = tarball.scan_entries(newc.entries(stream.read), wanted, needle, keys, keep)
        second = squashfs_scan.scan_squashfs(extracted(archive, STAGE2, Path(scratch)), wanted, needle, keys)
    held = {member.path for member in first.members}
    return Scan(
        (*first.members, *(member for member in second.members if member.path not in held)),
        {**{path: data for path, data in second.contents.items() if path not in held}, **first.contents},
        tuple(sorted({*first.key_files, *second.key_files})),
        (*first.needle_hits, *second.needle_hits),
    )


def subjects_problems(subjects: Sequence[tuple[str, str]], kit_name: str, kit_digest: str, kit: Kit) -> list[str]:
    """How the records' subjects differ from the kit tarball first, then each of its files but kit.json in the
    kit's order, by the sha256 of the bytes the kit holds (DESIGN 8.1)."""
    names = FILES if kit.stages is None else STAGED_FILES
    expected = [(kit_name, kit_digest), *((name, kit.files[name][0]) for name in names if name in kit.files)]
    found = [digest for _, digest in subjects]
    if found == [digest for _, digest in expected]:
        return []
    shown = ", ".join(f"{name} {digest[:12]}" for name, digest in subjects) or "none"
    return [f"the subjects are {shown}; expected the kit, then {', then '.join(names)} by sha256"]
