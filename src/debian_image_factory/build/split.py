"""Which path of an installer's root goes to which stage (DESIGN 8.1): pure, standard library only (the builder
runs it, through `stages.py`).

In: every path of the finished root (`Node`), the few files the plan reads (dpkg's database and the kernel's
module indexes), and the `[stages]` table. Out: what is left out, stage 1's paths, stage 2's, and the dpkg files
rewritten so that they say what is left.

**What is dropped.** The packages `drop.packages` matches go by dpkg's own file lists: a file goes when every
package that lists it is dropped (one a kept package also lists stays, and so does one no package lists), a
directory when nothing is left in it and only dropped packages list it, an alternative when its target went,
with every link to it. Their stanzas leave dpkg's status, their info files and trigger interests go. Paths
`drop.paths` matches go too.

**What stage 1 holds.** Everything a package of the closure lists (but for `stage2.paths`), what
`stage1.paths` and `stage1.firmware` match (a firmware link takes its target along), the modules of the
declared trees with every module they need, the kernel's module indexes, every top-level entry of the root,
everything under the directories the kernel and systemd mount over (`RUNTIME`), device nodes, and a hard link
group one name of which it holds. **Stage 2 holds the rest.** A directory is in each stage that holds something
below it.

So stage 2 only adds files below top-level directories stage 1 has, which is what lets it be overlaid on them,
and a stage 1 module never waits for one in stage 2.
"""

import posixpath
import re
import stat
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from ..stagetable import Required, Stages

MIB: Final = 1 << 20
DPKG: Final = "var/lib/dpkg"
STATUS: Final = f"{DPKG}/status"
INFO: Final = f"{DPKG}/info/"
DIVERSIONS: Final = f"{DPKG}/diversions"
TRIGGERS: Final = f"{DPKG}/triggers/File"
ALTERNATIVE_RECORDS: Final = f"{DPKG}/alternatives/"
ALTERNATIVES: Final = "etc/alternatives/"
MODULES: Final = "usr/lib/modules/"
FIRMWARE: Final = "usr/lib/firmware/"
MODULE_INDEX: Final = re.compile(r"usr/lib/modules/[^/]+/modules\.(dep|builtin)")
MODULE_INDEXES: Final = re.compile(r"usr/lib/modules/[^/]+/modules\.[^/]+")
"""Every file modprobe reads: stage 1 holds them all, so it loads stage 2's modules once they are there."""
MERGED: Final = frozenset(("bin", "sbin", "lib", "lib32", "lib64", "libx32"))
"""The directories merged /usr moved: a package may still list its files under them."""
RUNTIME: Final = ("dev", "proc", "run", "sys", "tmp")
"""Mounted over at boot. Stage 2 never adds to them: an overlay there would hide what the running system holds."""

SCRIPT_MODULES: Final = ("loop", "overlay", "squashfs")
SCRIPT_PATHS: Final = (
    "usr/bin/cat", "usr/bin/cp", "usr/bin/cut", "usr/bin/flock", "usr/bin/lsblk", "usr/bin/mkdir", "usr/bin/mount",
    "usr/bin/mv", "usr/bin/rm", "usr/bin/sh", "usr/bin/sha256sum", "usr/bin/sleep", "usr/bin/systemctl",
    "usr/bin/udevadm", "usr/bin/umount", "usr/sbin/modprobe",
)  # fmt: skip
REMOTE_PATHS: Final = ("etc/ssl/certs/ca-certificates.crt", "usr/bin/curl")
"""What the mount script runs: stage 1 must hold it, whatever `required` says (and the second set when a remote
is declared), or the boot could never mount stage 2."""

type Links = Mapping[str, str]


class SplitError(Exception):
    """The root cannot be split as the table says; the message names every item and where it is."""


@dataclass(frozen=True, slots=True)
class Node:
    """One path of the root, relative to it (the root itself is `.`)."""

    path: str
    mode: int
    """File type and permission bits."""
    size: int = 0
    link: str = ""
    """A symbolic link's target."""
    inode: tuple[int, int] | None = None
    """(device, inode) of a regular file with several names, None for one with one name."""


@dataclass(frozen=True, slots=True)
class Package:
    name: str
    version: str
    architecture: str
    needs: tuple[tuple[str, ...], ...]
    """Depends and Pre-Depends: each clause, its alternatives in order."""
    provides: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Trim:
    """What the dropped packages take with them."""

    packages: tuple[Package, ...]
    paths: frozenset[str]
    rewritten: Mapping[str, bytes]
    """dpkg's files, saying what is left."""


@dataclass(frozen=True, slots=True)
class Split:
    dropped: tuple[Package, ...]
    installed: Mapping[str, Package]
    """What is installed after the drop, by name."""
    closure: Mapping[str, str]
    """Stage 1's packages, each with the one that pulled it in (a root: an empty string)."""
    left_out: frozenset[str]
    stage1: frozenset[str]
    stage2: frozenset[str]
    rewritten: Mapping[str, bytes]
    top: tuple[str, ...]
    """The top-level directories stage 2 adds files to."""


# ---- paths and globs ----------------------------------------------------------------------------


def merged(path: str) -> str:
    """A path as the root has it: relative, normalised, and /bin, /sbin, /lib* under /usr."""
    clean = posixpath.normpath("/" + path).lstrip("/")
    return f"usr/{clean}" if clean.split("/", 1)[0] in MERGED else clean


def link_target(path: str, target: str) -> str:
    """Where the symbolic link `path` points, as a path of the root."""
    return merged(target if target.startswith("/") else posixpath.join(posixpath.dirname(path), target))


def glob_regex(pattern: str) -> str:
    """`**` any characters, `*` any but `/`, `?` one but `/`. A run of two or more stars is one `**`: it matches
    what `**` followed by `*` would, and the regular expression cannot then backtrack through the run."""
    parts = re.split(r"(\*{2,}|\*|\?)", pattern)
    wild = {"*": "[^/]*", "?": "[^/]"}
    return "".join(".*" if part.startswith("**") else wild.get(part) or re.escape(part) for part in parts)


STAR_RUNS: Final = 2
"""A glob with more runs of stars than this is matched without a regular expression: the regular expression tries
every way to split a path between its stars, which is a power of the path's length (and no glob a person writes
needs more than a few)."""
TOKEN: Final = re.compile(r"\*{2,}|\*|\?|[^*?]", re.DOTALL)


def glob_matcher(pattern: str) -> Callable[[str], bool]:
    """Whether a whole path matches one glob, in time that grows with the length of the path times that of the
    glob: it follows every place the glob can be in at once, as a regular expression engine without backtracking."""
    tokens = TOKEN.findall(pattern)
    last = len(tokens)

    def skipped(places: set[int]) -> set[int]:
        """The places a glob is in once the stars that may match nothing are passed."""
        out = set(places)
        for place in sorted(places):
            while place < last and tokens[place][0] == "*":
                place += 1
                out.add(place)
        return out

    def matches(path: str) -> bool:
        places = skipped({0})
        for char in path:
            ahead: set[int] = set()
            for place in places:
                if place == last:
                    continue
                token = tokens[place]
                if token[0] == "*":
                    if len(token) > 1 or char != "/":
                        ahead.add(place)  # it takes the character and stays
                elif token == char or (token == "?" and char != "/"):
                    ahead.add(place + 1)
            places = skipped(ahead)
            if not places:
                return False
        return last in places

    return matches


def matcher(globs: Collection[str]) -> Callable[[str], bool]:
    """Whether a whole path matches any of the globs."""
    simple = [one for one in globs if len(re.findall(r"\*+", one)) <= STAR_RUNS]
    hard = [glob_matcher(one) for one in globs if one not in simple]
    found = re.compile("|".join(f"(?:{glob_regex(one)})" for one in simple) or "(?!)", re.DOTALL)
    return lambda path: found.fullmatch(path) is not None or any(one(path) for one in hard)


def wants(path: str) -> bool:
    """The files whose content the plan reads."""
    return (
        path in (STATUS, DIVERSIONS, TRIGGERS)
        or (path.startswith(INFO) and path.endswith(".list"))
        or MODULE_INDEX.fullmatch(path) is not None
    )


def is_dir(node: Node) -> bool:
    return stat.S_ISDIR(node.mode)


# ---- dpkg's database ----------------------------------------------------------------------------


def fields_of(stanza: str) -> dict[str, str]:
    """The single-line and folded fields of a stanza."""
    fields: dict[str, str] = {}
    last = ""
    for line in stanza.splitlines():
        if line[:1] in (" ", "\t"):
            if last:
                fields[last] += " " + line.strip()
            continue
        last, colon, value = line.partition(":")
        if colon:
            fields[last] = value.strip()
    return fields


def relation(text: str) -> tuple[tuple[str, ...], ...]:
    """The clauses of a Depends-like field as package names: no versions, no architecture qualifiers."""
    clauses = []
    for clause in text.split(","):
        names = (re.sub(r"\([^)]*\)", "", one).strip().partition(":")[0] for one in clause.split("|"))
        kept = tuple(name for name in names if name)
        if kept:
            clauses.append(kept)
    return tuple(clauses)


def stanzas_of(status: str) -> list[tuple[str, dict[str, str]]]:
    return [(stanza.strip("\n"), fields_of(stanza)) for stanza in re.split(r"\n{2,}", status) if stanza.strip()]


def packages_of(status: str) -> dict[str, Package]:
    """The installed packages of dpkg's status, by name."""
    found: dict[str, Package] = {}
    for _, fields in stanzas_of(status):
        if "Package" in fields and fields.get("Status", "").split()[-1:] == ["installed"]:
            needs = relation(fields.get("Pre-Depends", "")) + relation(fields.get("Depends", ""))
            provides = tuple(name for clause in relation(fields.get("Provides", "")) for name in clause)
            name = fields["Package"]
            found[name] = Package(name, fields.get("Version", ""), fields.get("Architecture", ""), needs, provides)
    return found


def closure_of(packages: Mapping[str, Package], roots: Iterable[str], cut: Collection[str]) -> dict[str, str]:
    """The roots and everything they need, each with what pulled it in (a root: an empty string). A clause is met
    by a package already taken, else by its first installed alternative (a virtual package by its first provider
    in name order); a package in `cut` is never entered. A clause nothing here meets is skipped: a dropped
    package's, or one whose package the image never had."""
    providers: dict[str, list[str]] = {}
    for package in sorted(packages.values(), key=lambda one: one.name):
        for virtual in package.provides:
            providers.setdefault(virtual, []).append(package.name)
    taken = dict.fromkeys(sorted(roots), "")
    pending = list(taken)
    while pending:
        name = pending.pop(0)
        for clause in packages[name].needs:
            options = [one for alt in clause for one in ([alt] if alt in packages else providers.get(alt, []))]
            if not options or any(one in taken for one in options):
                continue
            chosen = options[0]
            if chosen not in cut:
                taken[chosen] = name
                pending.append(chosen)
    return dict(sorted(taken.items()))


def info_package(path: str) -> str:
    """The package of an info file, `var/lib/dpkg/info/<name>[:<arch>].<extension>`."""
    return path.removeprefix(INFO).rpartition(".")[0].partition(":")[0]


def owners_of(blobs: Mapping[str, bytes]) -> dict[str, set[str]]:
    """Path to the packages whose file lists name it, a diverted path under its diverted name for every package
    but the one that diverts it (a local diversion, whose package reads `:`, moves everyone's)."""
    lines = blobs.get(DIVERSIONS, b"").decode("utf-8", "surrogateescape").splitlines()
    diverted = {merged(lines[at]): (merged(lines[at + 1]), lines[at + 2]) for at in range(0, len(lines) - 2, 3)}
    owners: dict[str, set[str]] = {}
    for path, data in blobs.items():
        if not (path.startswith(INFO) and path.endswith(".list")):
            continue
        package = info_package(path)
        for line in data.decode("utf-8", "surrogateescape").splitlines():
            listed = merged(line)
            moved = diverted.get(listed)
            if moved is not None and moved[1] != package:
                listed = moved[0]
            owners.setdefault(listed, set()).add(package)
    return owners


def without_stanzas(status: bytes, gone: Collection[str]) -> bytes:
    kept = [text for text, fields in stanzas_of(status.decode("utf-8")) if fields.get("Package") not in gone]
    return "".join(f"{text}\n\n" for text in kept).encode()


def without_triggers(triggers: bytes, gone: Collection[str]) -> bytes:
    """`triggers/File`, one `<path> <package>[:<arch>][/noawait]` a line, without the dropped packages' lines."""
    lines = triggers.decode("utf-8", "surrogateescape").splitlines(keepends=True)
    kept = [line for line in lines if re.split(r"[:/]", line.split()[-1])[0] not in gone] if lines else []
    return "".join(kept).encode("utf-8", "surrogateescape")


def trim_of(nodes: Sequence[Node], blobs: Mapping[str, bytes], patterns: Sequence[str]) -> Trim:
    """What dropping the packages `patterns` match removes and rewrites (the module's docstring has the rules)."""
    installed = packages_of(blobs[STATUS].decode("utf-8"))
    # Each pattern alone: joined, an inline flag or a group name of one would reach the others.
    compiled = [re.compile(one) for one in patterns]
    gone = {name for name in installed if any(one.fullmatch(name) for one in compiled)}
    if not gone:
        return Trim((), frozenset(), {})
    owners = owners_of(blobs)

    def only_dropped(path: str) -> bool:
        listed = owners.get(path)
        return bool(listed) and listed is not None and listed <= gone

    paths = {node.path for node in nodes}
    drop = {node.path for node in nodes if not is_dir(node) and only_dropped(node.path)}
    links = {node.path: link_target(node.path, node.link) for node in nodes if stat.S_ISLNK(node.mode)}
    dead = {
        path
        for path, target in links.items()
        if path.startswith(ALTERNATIVES) and (target in drop or (target not in paths and only_dropped(target)))
    }
    drop |= dead | {path for path, target in links.items() if target in dead}
    drop |= {f"{ALTERNATIVE_RECORDS}{posixpath.basename(path)}" for path in dead} & paths
    drop |= {path for path in paths if path.startswith(INFO) and info_package(path) in gone}
    drop |= {f"{DPKG}/status-old"} & paths  # a copy that still names them

    children: dict[str, int] = {}
    for path in paths - drop - {"."}:
        children[posixpath.dirname(path)] = children.get(posixpath.dirname(path), 0) + 1
    folders = sorted((node.path for node in nodes if is_dir(node) and node.path != "."), key=lambda p: -p.count("/"))
    for path in folders:
        if not children.get(path) and only_dropped(path):
            drop.add(path)
            children[posixpath.dirname(path)] = children.get(posixpath.dirname(path), 0) - 1

    rewritten = {STATUS: without_stanzas(blobs[STATUS], gone)}
    if TRIGGERS in blobs and (triggers := without_triggers(blobs[TRIGGERS], gone)) != blobs[TRIGGERS]:
        rewritten[TRIGGERS] = triggers
    return Trim(tuple(installed[name] for name in sorted(gone)), frozenset(drop), rewritten)


# ---- kernel modules -----------------------------------------------------------------------------


def module_name(path: str) -> str:
    """The kernel's name of a module file: its base name without .ko and what follows, `-` as `_`."""
    return posixpath.basename(path).split(".ko")[0].replace("-", "_")


def module_indexes(blobs: Mapping[str, bytes]) -> dict[str, dict[str, tuple[str, ...]]]:
    """Per kernel directory (`usr/lib/modules/<kernel>/`), modules.dep as {module: the modules it needs}."""
    found: dict[str, dict[str, tuple[str, ...]]] = {}
    for path in sorted(blobs):
        if MODULE_INDEX.fullmatch(path) and path.endswith(".dep"):
            lines = (line.partition(":") for line in blobs[path].decode("utf-8").splitlines())
            found[path.removesuffix("modules.dep")] = {name: tuple(rest.split()) for name, _, rest in lines if name}
    return found


def builtin_modules(blobs: Mapping[str, bytes]) -> set[str]:
    return {
        module_name(line)
        for path, data in blobs.items()
        if MODULE_INDEX.fullmatch(path) and path.endswith(".builtin")
        for line in data.decode("utf-8").splitlines()
    }


def stage1_modules(
    indexes: Mapping[str, Mapping[str, tuple[str, ...]]], present: Collection[str], trees: Sequence[str]
) -> set[str]:
    """The module files under `trees` and every module they need. One that is needed and not there is an error."""
    inside = matcher(trees)
    chosen: set[str] = set()
    for base, needs in indexes.items():
        pending = [
            (name, "")
            for name in needs
            if name.startswith("kernel/") and inside(name.removeprefix("kernel/")) and base + name in present
        ]
        while pending:
            name, needed_by = pending.pop()
            if base + name in chosen:
                continue
            if base + name not in present:
                raise SplitError(f"stage 1's module {needed_by} needs {name}, which is dropped or not in the image")
            chosen.add(base + name)
            pending += [(one, name) for one in needs.get(name, ())]
    return chosen


# ---- the plan -----------------------------------------------------------------------------------


def parents_of(paths: Iterable[str]) -> set[str]:
    found: set[str] = set()
    for path in paths:
        parent = posixpath.dirname(path)
        while parent and parent not in found:
            found.add(parent)
            parent = posixpath.dirname(parent)
    return found


def stage1_files(
    nodes: Sequence[Node], blobs: Mapping[str, bytes], table: Stages, closure: Collection[str], kept: Collection[str]
) -> set[str]:
    """The paths of stage 1 that are not directories, of the `kept` ones."""
    one = table.stage1
    owners = owners_of(blobs)
    modules = stage1_modules(module_indexes(blobs), kept, one.modules)
    by_path = matcher(one.paths)
    by_firmware = matcher([FIRMWARE + glob for glob in one.firmware])
    moved = matcher(table.stage2.paths)

    def chosen(node: Node) -> bool:
        path = node.path
        if "/" not in path or path.split("/", 1)[0] in RUNTIME:
            return True
        if not (stat.S_ISREG(node.mode) or stat.S_ISLNK(node.mode)):
            return True
        if path in modules or MODULE_INDEXES.fullmatch(path) or by_path(path) or by_firmware(path):
            return True
        return not moved(path) and not owners.get(path, set()).isdisjoint(closure)

    files = {node.path: node for node in nodes if not is_dir(node) and node.path in kept}
    first = {path for path, node in files.items() if chosen(node)}
    pending = [path for path in first if path.startswith(FIRMWARE)]
    while pending:  # a firmware link is of no use without its target
        node = files[pending.pop()]
        target = link_target(node.path, node.link) if stat.S_ISLNK(node.mode) else ""
        if target in files and target not in first:
            first.add(target)
            pending.append(target)
    groups: dict[tuple[int, int], list[str]] = {}
    for node in files.values():
        if node.inode is not None:
            groups.setdefault(node.inode, []).append(node.path)
    for names in groups.values():
        if not first.isdisjoint(names):
            first.update(names)
    return first


def plan(nodes: Sequence[Node], blobs: Mapping[str, bytes], table: Stages) -> Split:
    """The split of the root `nodes` by `table`; `blobs` holds the content of every file `wants` names."""
    if STATUS not in blobs:
        raise SplitError(f"the root has no {STATUS}")
    trim = trim_of(nodes, blobs, table.drop_packages)
    gone = matcher(table.drop_paths)
    dropped = set(trim.paths) | {node.path for node in nodes if node.path != "." and gone(node.path)}
    if STATUS in dropped:
        raise SplitError(f"drop.paths takes {STATUS}, which says what the image holds")
    installed = {
        name: one for name, one in packages_of(blobs[STATUS].decode("utf-8")).items() if one not in trim.packages
    }
    absent = [name for name in table.stage1.packages if name not in installed]
    if absent:
        raise SplitError(f"stage1.packages names packages the image does not have, or drops: {', '.join(absent)}")
    closure = closure_of(installed, table.stage1.packages, table.stage1.cut)
    files = {node.path for node in nodes if not is_dir(node) and node.path not in dropped}
    first = stage1_files(nodes, blobs, table, closure, files)
    second = files - first

    above1, above2 = parents_of(first), parents_of(second)
    owners = owners_of(blobs)
    in_paths = matcher(table.stage1.paths)
    stage1, stage2 = {".", *first}, set(second)
    folders = {node.path for node in nodes if is_dir(node) and node.path != "."}
    kept_folders = {path for path in folders if path not in dropped or path in above1 or path in above2}
    for path in kept_folders:
        fixed = "/" not in path or path.split("/", 1)[0] in RUNTIME
        owned = path not in above2 and not owners.get(path, set()).isdisjoint(closure)
        in_first = path in above1 or fixed or in_paths(path) or owned
        if in_first:
            stage1.add(path)
        if path in above2 or not in_first:
            stage2.add(path)
    stage2 |= parents_of(stage2)
    stage1 |= parents_of(stage1 - {"."})
    top = tuple(sorted({path.split("/", 1)[0] for path in stage2}))
    left_out = frozenset({node.path for node in nodes} - stage1 - stage2)
    return Split(trim.packages, installed, closure, left_out, frozenset(stage1), frozenset(stage2), trim.rewritten, top)


# ---- the checks ---------------------------------------------------------------------------------


def broken_link(stage: Collection[str], path: str, links: Links) -> str:
    """The first target in the chain of links from `path` that `stage` does not hold, an empty string for none."""
    for _ in range(16):
        if path not in links:
            return ""
        path = link_target(path, links[path])
        if path not in stage:
            return path
    return path


def place_of(path: str, split: Split) -> str:
    """Where a path is, for a message."""
    if path in split.stage1:
        return "it is in stage 1"
    if path in split.stage2:
        return "it is in stage 2"
    return "it is dropped" if path in split.left_out else "the image does not have it"


def path_problems(
    number: int, stage: Collection[str], paths: Iterable[str], why: str, split: Split, links: Links
) -> list[str]:
    found = []
    for path in map(merged, paths):
        if path not in stage:
            found.append(f"stage {number} lacks the {why} path {path}: {place_of(path, split)}")
            continue
        target = broken_link(stage, path, links)
        if target:
            found.append(
                f"stage {number}'s {why} path {path} is a link to {target}, which it lacks: {place_of(target, split)}"
            )
    return found


def module_problems(
    number: int, stage: Collection[str], names: Iterable[str], why: str, split: Split, blobs: Mapping[str, bytes]
) -> list[str]:
    """Each module of `names` must be a file of the stage, or built into the kernel."""
    files: dict[str, list[str]] = {}
    for base, needs in module_indexes(blobs).items():
        for name in needs:
            files.setdefault(module_name(name), []).append(base + name)
    builtin = builtin_modules(blobs)
    found = []
    for name in (one.replace("-", "_") for one in names):
        here = files.get(name, [])
        if name in builtin or any(path in stage for path in here):
            continue
        where = place_of(here[0], split) if here else "no kernel of the image has it"
        found.append(f"stage {number} lacks the {why} module {name}: {where}")
    return found


def check(split: Split, nodes: Sequence[Node], blobs: Mapping[str, bytes], table: Stages) -> None:
    """Every required item is in its stage, and stage 1 can run the mount script. Raises SplitError naming each
    item that is not, and where it is instead."""
    links = {node.path: node.link for node in nodes if stat.S_ISLNK(node.mode)}
    found: list[str] = []

    def required(number: int, stage: Collection[str], wanted: Required) -> None:
        conditional = [path for name, paths in wanted.if_package if name in split.installed for path in paths]
        found.extend(module_problems(number, stage, wanted.modules, "required", split, blobs))
        found.extend(path_problems(number, stage, [*wanted.paths, *conditional], "required", split, links))

    required(1, split.stage1, table.stage1.required)
    required(2, split.stage2, table.stage2.required)
    why = "mount script's"
    needed = [*SCRIPT_PATHS, *(REMOTE_PATHS if table.remote is not None else ())]
    found.extend(module_problems(1, split.stage1, SCRIPT_MODULES, why, split, blobs))
    found.extend(path_problems(1, split.stage1, needed, why, split, links))
    if found:
        raise SplitError("\n".join(dict.fromkeys(found)))


def check_budgets(table: Stages, packed1: int, packed2: int) -> None:
    """Each stage within its budget: stage 1 is the kernel and its initrd, what a kexec loads; stage 2 the
    squashfs. The message gives both sizes whichever is over."""
    one, two = table.stage1.budget_mib, table.stage2.budget_mib
    over = [name for name, size, budget in (("1", packed1, one), ("2", packed2, two)) if size > budget * MIB]
    if over:
        raise SplitError(
            f"over budget: stage {' and stage '.join(over)}. Stage 1 (vmlinuz and initrd.zst) is "
            f"{packed1 / MIB:.1f} MiB of {one}, stage 2 (stage2.squashfs) is {packed2 / MIB:.1f} MiB of {two}"
        )


def unpacked(stage: Collection[str], nodes: Sequence[Node]) -> int:
    """The bytes of a stage's files and links, a hard link group counted once."""
    total = 0
    seen: set[tuple[int, int]] = set()
    for node in nodes:
        if node.path not in stage or is_dir(node):
            continue
        if node.inode is not None:
            if node.inode in seen:
                continue
            seen.add(node.inode)
        total += node.size
    return total


def probe_tool(split: Split, nodes: Sequence[Node], table: Stages) -> str | None:
    """A program only stage 2 has, for the boot check to run: the first path of `stage2.required.paths`, in name
    order, that is an executable file in a bin or sbin directory. None when the table requires none."""
    by_path = {node.path: node for node in nodes}
    for path in map(merged, table.stage2.required.paths):
        node = by_path.get(path)
        for _ in range(16):
            if node is None or not stat.S_ISLNK(node.mode):
                break
            node = by_path.get(link_target(node.path, node.link))
        if node is None or path not in split.stage2 or not stat.S_ISREG(node.mode):
            continue
        if node.mode & 0o111 and posixpath.basename(posixpath.dirname(path)) in ("bin", "sbin"):
            return path
    return None
