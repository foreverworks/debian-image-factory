"""An installer's kit in two stages (DESIGN 8.1): what the builder runs instead of `initrd.py kit` for an image
with a `[stages]` table. Standard library, zstd and mksquashfs only.

`python3 -I <program directory>` runs `main`. The program directory holds this file, `split.py`, `initrd.py` and
`../stagetable.py` under the package's own names (`program_files`), so the builder runs the very modules the
package imports. It reads the finished root, then:

1. plans the split (`split.plan`) and checks it (`split.check`);
2. rewrites dpkg's database in the root, when packages are dropped, so that it says what is left;
3. writes stage 2 as `stage2.squashfs`: a tar of its entries, sorted, streamed into mksquashfs;
4. puts in the root what stage 1 needs to find, check and mount that very file: its sha256 and where it can come
   from (`etc/factory/stage2.env`), the mount script and the unit that runs it at boot;
5. writes stage 1 as `initrd.zst`, the same newc archive an installer's `initrd.img` is, of stage 1's paths only;
6. checks the budgets and writes the kit: `kit.json`, `vmlinuz`, `initrd.zst`, `stage2.squashfs`.

Every time stamp is clamped to SOURCE_DATE_EPOCH, every list is sorted, and the compressors run with fixed options
(zstd's output does not depend on the machine's CPUs with one worker, mksquashfs's never does), so the same root
and table give the same bytes. Extended attributes are dropped, as newc has none.
"""

import argparse
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from collections.abc import Collection, Iterator, Mapping, Sequence
from pathlib import Path
from typing import BinaryIO, Final

from .. import stagetable
from ..stagetable import Stages
from . import initrd, split

INITRD: Final = "initrd.zst"
SQUASHFS: Final = "stage2.squashfs"
SCRIPT: Final = "stage2.sh"
UNIT: Final = "factory-stage2.service"
ENV_PATH: Final = "etc/factory/stage2.env"
SCRIPT_PATH: Final = f"usr/lib/factory/{SCRIPT}"
UNIT_PATH: Final = f"etc/systemd/system/{UNIT}"
WANTS_PATH: Final = f"etc/systemd/system/multi-user.target.wants/{UNIT}"
PACKAGE: Final = "debian_image_factory"
PROGRAM_FILES: Final = (
    "__init__.py",
    "stagetable.py",
    "build/__init__.py",
    "build/initrd.py",
    "build/split.py",
    "build/stages.py",
    f"build/stage2/{SCRIPT}",
    f"build/stage2/{UNIT}",
)
"""The package files the builder runs, at the same paths in the program directory."""
MAIN: Final = f"import sys\n\nfrom {PACKAGE}.build.stages import main\n\nsys.exit(main(sys.argv[1:]))\n"
"""The program directory's `__main__.py`."""

ZSTD: Final = ("zstd", "-q", "-19", "-T1", "-c")
"""One worker: the archive is small, and the level and the zstd version then decide the bytes alone."""
SQUASHFS_OPTIONS: Final = (
    "-tar", "-comp", "zstd", "-Xcompression-level", "19", "-b", "1M", "-noappend", "-no-xattrs", "-quiet",
    "-no-progress", "-root-mode", "755", "-root-uid", "0", "-root-gid", "0",
)  # fmt: skip


def stage2_env(sha256: str, top: Sequence[str], remote: str | None) -> bytes:
    """What the mount script reads: the one stage 2 this stage 1 takes, and where to look for it, in order."""
    sources = "esp remote push" if remote is not None else "esp push"
    lines = [f"STAGE2_SHA256={sha256}", f'STAGE2_TOP="{" ".join(top)}"', f'STAGE2_SOURCES="{sources}"']
    if remote is not None:
        lines.append(f'STAGE2_REMOTE="{remote}"')
    return "".join(f"{line}\n" for line in lines).encode()


# ---- the root -----------------------------------------------------------------------------------


def node_of(root: str, source: initrd.Source) -> split.Node:
    if source.info is None:
        if source.absent is None:  # the factory's /init
            return split.Node(source.path, stat.S_IFLNK | 0o777, len(initrd.INIT_TARGET), initrd.INIT_TARGET)
        kind = stat.S_IFCHR if source.absent.kind == "char" else stat.S_IFBLK
        return split.Node(source.path, kind | source.absent.mode)
    info = source.info
    link = os.readlink(os.path.join(root, source.path)) if stat.S_ISLNK(info.st_mode) else ""
    shared = stat.S_ISREG(info.st_mode) and info.st_nlink > 1
    size = 0 if stat.S_ISDIR(info.st_mode) else info.st_size
    return split.Node(source.path, info.st_mode, size, link, (info.st_dev, info.st_ino) if shared else None)


def blobs_of(root: str, nodes: Sequence[split.Node]) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for node in nodes:
        if split.wants(node.path) and stat.S_ISREG(node.mode):
            found[node.path] = Path(root, node.path).read_bytes()
    return found


def put(root: str, path: str, data: bytes, mode: int, epoch: int) -> None:
    """A new file of the factory's own in the root, with the directories it needs. One that is there is an error."""
    full = Path(root, path)
    if os.path.lexists(full):
        raise split.SplitError(f"/{path} is already in the root: it is where the factory puts its own")
    missing = [one for one in full.parents if not one.exists()]
    for folder in reversed(missing):
        folder.mkdir(mode=0o755)
    full.write_bytes(data)
    full.chmod(mode)
    os.utime(full, (epoch, epoch))


def rewrite(root: str, path: str, data: bytes, epoch: int) -> None:
    """Other content for a file of the root, its owner and mode kept."""
    full = Path(root, path)
    full.write_bytes(data)
    os.utime(full, (epoch, epoch))


def add_mount(root: str, sha256: str, top: Sequence[str], remote: str | None, epoch: int) -> None:
    """Everything stage 1 mounts stage 2 with."""
    programs = Path(__file__).resolve().parent / "stage2"
    put(root, ENV_PATH, stage2_env(sha256, top, remote), 0o644, epoch)
    put(root, SCRIPT_PATH, (programs / SCRIPT).read_bytes(), 0o755, epoch)
    put(root, UNIT_PATH, (programs / UNIT).read_bytes(), 0o644, epoch)
    wants = Path(root, WANTS_PATH)
    wants.parent.mkdir(parents=True, exist_ok=True)
    wants.symlink_to(f"../{UNIT}")
    os.utime(wants, (epoch, epoch), follow_symlinks=False)


ADDED: Final = (ENV_PATH, SCRIPT_PATH, UNIT_PATH, WANTS_PATH)


# ---- writing the stages -------------------------------------------------------------------------


@contextlib.contextmanager
def piped_into(command: Sequence[str], output: str | None) -> Iterator[BinaryIO]:
    """The standard input of `command`, whose output goes to the file `output` (None: the command writes its own).
    Leaving the block ends the input and waits; a command that fails is an error naming it."""
    with contextlib.ExitStack() as stack:
        target = stack.enter_context(open(output, "wb")) if output is not None else subprocess.DEVNULL
        environment = {name: value for name, value in os.environ.items() if name != "SOURCE_DATE_EPOCH"}
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=target, env=environment)
        assert process.stdin is not None
        broken = False
        try:
            yield process.stdin  # type: ignore[misc]  # Popen's stdin is a binary stream
        except BrokenPipeError:
            broken = True
        finally:
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
            status = process.wait()
        if status or broken:
            raise split.SplitError(f"{command[0]} failed (exit {status})")


def tar_member(root: str, source: initrd.Source, names: dict[tuple[int, int], str], epoch: int) -> tarfile.TarInfo:
    """A path of stage 2 as a tar member: numeric owner, clamped time, a hard link to the first name of its
    inode. `names` holds the first names met so far."""
    info = source.info
    assert info is not None  # only /init and device nodes have none, and stage 1 holds them
    member = tarfile.TarInfo(source.path)
    member.mode, member.uid, member.gid = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid
    member.mtime = min(info.st_mtime_ns // 1_000_000_000, epoch)
    if stat.S_ISDIR(info.st_mode):
        member.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(info.st_mode):
        member.type, member.linkname = tarfile.SYMTYPE, os.readlink(os.path.join(root, source.path))
    elif stat.S_ISREG(info.st_mode):
        first = names.setdefault((info.st_dev, info.st_ino), source.path)
        if first != source.path:
            member.type, member.linkname = tarfile.LNKTYPE, first
        else:
            member.size = info.st_size
    else:
        raise split.SplitError(f"/{source.path} is not a file, a directory or a link, and stage 2 would hold it")
    return member


def write_squashfs(root: str, sources: Sequence[initrd.Source], epoch: int, out: str) -> None:
    """Stage 2: the `sources` as a squashfs, in their order."""
    command = ["mksquashfs", "-", out, *SQUASHFS_OPTIONS, "-mkfs-time", str(epoch), "-root-time", str(epoch)]
    names: dict[tuple[int, int], str] = {}
    with (
        piped_into(command, None) as stream,
        tarfile.open(
            fileobj=stream, mode="w|", format=tarfile.GNU_FORMAT, encoding="utf-8", errors="surrogateescape"
        ) as archive,
    ):
        for source in sources:
            member = tar_member(root, source, names, epoch)
            if member.isreg():
                with open(os.path.join(root, source.path), "rb") as handle:
                    archive.addfile(member, handle)
            else:
                archive.addfile(member)


def write_initrd(root: str, sources: Sequence[initrd.Source], epoch: int, out: str) -> None:
    """Stage 1: the `sources` as a newc archive, zstd-compressed."""
    with piped_into(ZSTD, out) as stream:
        initrd.write_cpio(root, sources, epoch, stream)


def described(
    table: Stages, planned: split.Split, nodes: Sequence[split.Node], packed1: int, packed2: int
) -> dict[str, object]:
    """The `stages` object of kit.json."""
    return {
        "dropped": [[one.name, one.version, one.architecture] for one in planned.dropped],
        "remote": table.remote,
        "stage1": {
            "budget_mib": table.stage1.budget_mib,
            "packed": packed1,
            "unpacked": split.unpacked(planned.stage1, nodes),
        },
        "stage2": {
            "budget_mib": table.stage2.budget_mib,
            "packed": packed2,
            "probe": split.probe_tool(planned, nodes, table),
            "top": list(planned.top),
            "unpacked": split.unpacked(planned.stage2, nodes),
        },
    }


def selected(sources: Sequence[initrd.Source], stage: Collection[str]) -> list[initrd.Source]:
    return [one for one in sources if one.path in stage]


def staged_kit(
    root: str, state: str | None, epoch: int, image: str, table: Stages, out: str, status_out: str | None
) -> dict[str, object]:
    """Write the two-stage kit `out` from the root (which is changed on the way); returns its kit.json."""
    kernel, vmlinuz = initrd.kernel_of(root)
    absent = initrd.read_absent(state) if state is not None else {}
    sources = initrd.walk(root, absent)
    nodes = [node_of(root, one) for one in sources]
    blobs = blobs_of(root, nodes)
    planned = split.plan(nodes, blobs, table)
    split.check(planned, nodes, blobs, table)
    for path, data in sorted(planned.rewritten.items()):
        rewrite(root, path, data, epoch)
    scratch1, scratch2 = f"{out}.{INITRD}", f"{out}.{SQUASHFS}"
    try:
        write_squashfs(root, selected(initrd.walk(root, absent), planned.stage2 - {"."}), epoch, scratch2)
        facts2 = initrd.file_facts(scratch2)
        add_mount(root, str(facts2["sha256"]), planned.top, table.remote, epoch)
        stage1 = planned.stage1 | set(ADDED) | split.parents_of(ADDED)
        sources = selected(initrd.walk(root, absent), stage1)
        write_initrd(root, sources, epoch, scratch1)
        facts0, facts1 = initrd.file_facts(vmlinuz), initrd.file_facts(scratch1)
        packed1, packed2 = os.path.getsize(vmlinuz) + os.path.getsize(scratch1), os.path.getsize(scratch2)
        split.check_budgets(table, packed1, packed2)
        kit: dict[str, object] = {
            "schema": initrd.STAGED_SCHEMA,
            "image": image,
            "kernel": kernel,
            "files": {"vmlinuz": facts0, INITRD: facts1, SQUASHFS: facts2},
            "stages": described(table, planned, nodes, packed1, packed2),
        }
        files = {"vmlinuz": vmlinuz, INITRD: scratch1, SQUASHFS: scratch2}
        write_kit(out, initrd.canonical_json(kit), files, epoch)
    finally:
        for scratch in (scratch1, scratch2):
            Path(scratch).unlink(missing_ok=True)
    if status_out is not None:
        shutil.copyfile(os.path.join(root, initrd.DPKG_STATUS), status_out)
    return kit


def write_kit(out: str, manifest: bytes, files: Mapping[str, str], epoch: int) -> None:
    with tarfile.open(out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        archive.addfile(initrd.kit_member("kit.json", len(manifest), epoch), io.BytesIO(manifest))
        for name in initrd.STAGED_MEMBERS[1:]:
            with open(files[name], "rb") as handle:
                archive.addfile(initrd.kit_member(name, os.path.getsize(files[name]), epoch), handle)


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="stages")
    parser.add_argument("--root", required=True)
    parser.add_argument("--state")
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--table", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--status-out")
    given = parser.parse_args(list(argv))
    try:
        table = stagetable.parse(json.loads(Path(given.table).read_text(encoding="utf-8")), f"stages.{given.image}")
        kit = staged_kit(given.root, given.state, given.epoch, given.image, table, given.out, given.status_out)
    except (split.SplitError, stagetable.StageTableError, initrd.InitrdError, OSError, ValueError) as error:
        for line in str(error).splitlines():
            print(f"stages.{given.image}: {line}", file=sys.stderr)
        return 1
    print(f"kit in two stages for kernel {kit['kernel']}: {json.dumps(kit['stages'], sort_keys=True)}")
    return 0
