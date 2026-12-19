"""A small installer root to split in two stages (DESIGN 8.1), as an ordinary user: merged /usr, a kernel with a few
module files and their indexes, firmware, dpkg's database with file lists, a diversion, an alternative, hard links
and what the mount script runs. And the `[stages]` table that splits it, as TOML and as data.

Every program is a shell script that says its name, so nothing here needs a Debian package."""

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from debian_image_factory import stagetable
from debian_image_factory.stagetable import Stages

EPOCH: Final = 1754697600
LATER: Final = EPOCH + 86400
KERNEL: Final = "6.12.99+deb13-amd64"
MODULES: Final = f"usr/lib/modules/{KERNEL}"


@dataclass(frozen=True)
class Deb:
    """One installed package: what it needs and the files its list names (as packages write them, so some under
    the paths merged /usr moved)."""

    name: str
    files: tuple[str, ...]
    depends: str = ""
    pre_depends: str = ""
    provides: str = ""
    architecture: str = "amd64"
    links: Mapping[str, str] = field(default_factory=dict)


DEBS: Final = (
    Deb("base-files", ("/etc/debian_version", "/usr/share/doc/base-files/copyright")),
    Deb(
        "coreutils",
        tuple(f"/usr/bin/{name}" for name in ("cat", "cp", "cut", "mkdir", "mv", "rm", "sha256sum", "sleep")),
        pre_depends="libc6 (>= 2.38)",
    ),
    Deb("libc6", ("/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/gconv/UTF-16.so")),
    Deb("dash", ("/bin/dash",), links={"/bin/sh": "dash"}),
    Deb("mount", ("/bin/mount", "/bin/umount")),
    Deb("util-linux", ("/usr/bin/flock", "/usr/bin/lsblk"), depends="mount, libsmart1 | libsmart-virtual"),
    Deb("libother1", ("/usr/lib/libother.so.1",), provides="libsmart-virtual (= 1)"),
    Deb("kmod", ("/usr/bin/kmod",), links={"/sbin/modprobe": "../bin/kmod"}),
    Deb("udev", ("/usr/bin/udevadm",)),
    Deb(
        "systemd",
        ("/usr/bin/systemctl", "/usr/lib/systemd/systemd"),
        links={"/usr/sbin/init": "../lib/systemd/systemd"},
    ),
    Deb("curl", ("/usr/bin/curl",), depends="libc6, ca-certificates, perl-base:any"),
    Deb("ca-certificates", ("/usr/sbin/update-ca-certificates",), architecture="all"),
    Deb("perl-base", ("/usr/bin/perl",)),
    Deb("perl", ("/usr/bin/perl5.40.1",), depends="perl-base"),
    Deb("python3", ("/usr/bin/python3.13",), links={"/usr/bin/python3": "python3.13"}),
    Deb("gcc-14", ("/usr/bin/gcc-14", "/usr/lib/gcc/14/cc1", "/usr/share/doc/gcc-14/copyright")),
)  # fmt: skip

TABLE: Final = r"""
remote = "github:example/images"

[drop]
packages = ['gcc(-[0-9]+)?', "perl"]
paths = ["usr/share/doc/**", "boot/vmlinuz-*"]

[stage1]
packages = ["base-files", "coreutils", "dash", "util-linux", "kmod", "udev", "systemd", "curl"]
cut = ["perl-base"]
modules = ["drivers/net/**", "fs/squashfs/**", "fs/overlayfs/**"]
firmware = ["nic/**"]
paths = ["etc/**", "var/lib/dpkg/status"]
budget_mib = 4

[stage1.required]
modules = ["fast-nic", "squashfs"]
paths = ["usr/bin/systemctl", "etc/ssl/certs/ca-certificates.crt"]

[stage2]
paths = ["usr/lib/x86_64-linux-gnu/gconv/**"]
budget_mib = 4

[stage2.required]
modules = ["bigfs"]
paths = ["usr/bin/python3", "usr/lib/firmware/gpu.bin"]

[stage2.required.if_package]
python3 = ["usr/bin/python3.13"]
absent-package = ["usr/bin/absent"]
"""

MODULES_DEP: Final = """\
kernel/drivers/net/fast-nic.ko.xz: kernel/lib/helper.ko.xz kernel/drivers/base.ko.xz
kernel/drivers/base.ko.xz:
kernel/lib/helper.ko.xz: kernel/drivers/base.ko.xz
kernel/fs/squashfs/squashfs.ko.xz:
kernel/fs/overlayfs/overlay.ko.xz:
kernel/fs/bigfs.ko.xz: kernel/lib/helper.ko.xz
"""


def table(text: str = TABLE) -> Stages:
    return stagetable.parse(tomllib.loads(text), "stages.installer")


def merged(path: str) -> str:
    clean = path.lstrip("/")
    return f"usr/{clean}" if clean.split("/", 1)[0] in ("bin", "sbin", "lib") else clean


def write(root: Path, path: str, data: str, mode: int = 0o644) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(data)
    target.chmod(mode)


def stanza(deb: Deb) -> str:
    fields = [("Package", deb.name), ("Status", "install ok installed"), ("Architecture", deb.architecture)]
    fields.append(("Version", "1.0"))
    fields += [("Provides", deb.provides), ("Depends", deb.depends), ("Pre-Depends", deb.pre_depends)]
    lines = [f"{name}: {value}" for name, value in fields if value]
    return "\n".join([*lines, "Description: a fixture", " with a folded line", ""])


def listing(deb: Deb) -> str:
    """dpkg's file list: every directory, then the files."""
    names = [*deb.files, *deb.links]
    folders = {str(parent) for name in names for parent in Path(name).parents if str(parent) != "/"}
    return "".join(f"{line}\n" for line in ["/.", *sorted(folders), *names])


def make_root(root: Path) -> None:
    """The root, every time stamp after SOURCE_DATE_EPOCH."""
    for folder in (
        "boot",
        "dev",
        "etc",
        "opt",
        "proc",
        "run/lock",
        "sys",
        "tmp",
        "usr/bin",
        "usr/lib",
        "usr/sbin",
        "var",
    ):
        (root / folder).mkdir(parents=True, exist_ok=True)
    for name in ("bin", "lib", "sbin"):
        (root / name).symlink_to(f"usr/{name}")
    for deb in DEBS:
        for path in deb.files:
            write(root, merged(path), f"#!/bin/sh\necho {path}\n", 0o755 if "bin/" in path else 0o644)
        for path, target in deb.links.items():
            (root / merged(path)).symlink_to(target)
        suffix = ":amd64" if deb.name == "libc6" else ""
        write(root, f"var/lib/dpkg/info/{deb.name}{suffix}.list", listing(deb))
        write(root, f"var/lib/dpkg/info/{deb.name}{suffix}.md5sums", f"0 {deb.name}\n")
    write(root, "var/lib/dpkg/status", "\n".join(stanza(deb) for deb in DEBS))
    write(root, "var/lib/dpkg/status-old", "Package: gcc-14\n")
    write(root, "var/lib/dpkg/triggers/File", "/usr/lib/gcc gcc-14/noawait\n/usr/share/ca ca-certificates/noawait\n")
    write(root, "var/lib/dpkg/diversions", "/lib/x86_64-linux-gnu/libc.so.6\n/usr/lib/libc.diverted\nother\n")
    (root / "usr/lib/x86_64-linux-gnu/libc.so.6").rename(root / "usr/lib/libc.diverted")
    # an alternative of the compiler that goes, with its record and a link to it
    (root / "etc/alternatives").mkdir()
    (root / "etc/alternatives/cc").symlink_to("/usr/bin/gcc-14")
    (root / "usr/bin/cc").symlink_to("/etc/alternatives/cc")
    write(root, "var/lib/dpkg/alternatives/cc", "auto\n")
    # the kernel, its modules and firmware
    write(root, f"boot/vmlinuz-{KERNEL}", "a kernel\n")
    write(root, f"{MODULES}/modules.dep", MODULES_DEP)
    write(root, f"{MODULES}/modules.alias", "alias\n")
    write(root, f"{MODULES}/modules.builtin", "kernel/drivers/block/loop.ko\n")
    for line in MODULES_DEP.splitlines():
        write(root, f"{MODULES}/{line.partition(':')[0]}", f"module {line}\n")
    write(root, "usr/lib/firmware/vendor/nic-2.bin", "nic firmware\n")
    (root / "usr/lib/firmware/nic").mkdir()
    (root / "usr/lib/firmware/nic/nic.bin").symlink_to("../vendor/nic-2.bin")
    write(root, "usr/lib/firmware/gpu.bin", "gpu firmware\n" * 100)
    # files no package lists
    write(root, "etc/ssl/certs/ca-certificates.crt", "certificates\n")
    write(root, "etc/machine-id", "uninitialized\n")
    write(root, "usr/local/share/built", "a hook's output\n")
    # hard links: across the stages, and inside stage 2
    os.link(root / "usr/bin/cat", root / "usr/local/share/cat-again")
    os.link(root / "usr/local/share/built", root / "usr/local/share/built-again")
    (root / "var/empty").mkdir()
    for one in [root, *root.rglob("*")]:
        os.utime(one, (LATER, LATER), follow_symlinks=False)
