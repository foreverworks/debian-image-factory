"""The `[stages.<image>]` table of a definition (DESIGN 8.1): an installer split into a small boot stage and a
squashfs second stage. Parsed, checked, and written back in one canonical form. Pure, standard library only:
the builder runs this file too (`build/stages.py` reads the table there), so it imports nothing of the package.

    remote    where stage 1 can fetch stage 2, `<driver>:<argument>`; the one driver is `github:<owner>/<repo>`
    drop      what neither stage carries: `packages` (regular expressions, matched against the whole package
              name; their files go by dpkg's own file lists) and `paths` (globs)
    stage1    `packages` (the roots whose Depends and Pre-Depends closure it carries), `cut` (packages that
              closure never enters), `modules` (globs under usr/lib/modules/<kernel>/kernel, with every module
              they need), `firmware` (globs under usr/lib/firmware), `paths` (globs), `required`, `budget_mib`
    stage2    everything else. `paths` (globs that stay in stage 2 though a package of the closure lists
              them), `required`, `budget_mib`

`required` holds `modules` (by name), `paths`, and `if_package` (paths required only when the image has the
package). Required items are checks: they never put anything in a stage.

Paths are relative to the image's root. In a glob `**` is any characters, `*` any but `/`, `?` one but `/`.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

REVISION: Final = 1
"""Raised by a change that alters what a split writes (the mount script included) for the same root and table. It
is in the recipe of images with a `[stages]` table only, so raising it rebuilds those and nothing else."""

REMOTE: Final = re.compile(r"github:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/(?!\.{1,2}\Z)[A-Za-z0-9._-]+")
"""`.` and `..` are no repository: a URL with either leaves the repository's own path."""

STAGE1_LISTS: Final = ("packages", "cut", "modules", "firmware", "paths")
TOP_KEYS: Final = frozenset(("remote", "drop", "stage1", "stage2"))

type Items = tuple[str, ...]


class StageTableError(ValueError):
    """The table is not one a split can follow: the message names every problem, one per line."""


@dataclass(frozen=True, slots=True)
class Required:
    modules: Items = ()
    paths: Items = ()
    if_package: tuple[tuple[str, Items], ...] = ()
    """(package, the paths required when the image has it)."""


@dataclass(frozen=True, slots=True)
class Stage1:
    packages: Items
    cut: Items
    modules: Items
    firmware: Items
    paths: Items
    required: Required
    budget_mib: int


@dataclass(frozen=True, slots=True)
class Stage2:
    paths: Items
    required: Required
    budget_mib: int


@dataclass(frozen=True, slots=True)
class Stages:
    remote: str | None
    drop_packages: Items
    drop_paths: Items
    stage1: Stage1
    stage2: Stage2


def github_repository(remote: str | None) -> tuple[str, str] | None:
    """(owner, repository) of a `github:` remote, None for anything else."""
    if remote is None or not remote.startswith("github:"):
        return None
    owner, _, repository = remote.removeprefix("github:").partition("/")
    return owner, repository


def stage2_tag(sha256: str) -> str:
    """The release tag a `github:` remote holds a stage 2 under, named by its digest."""
    return f"stage2-{sha256[:16]}"


def table_at(
    data: Mapping[str, object], key: str, where: str, allowed: Sequence[str], found: list[str]
) -> Mapping[str, object]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        found.append(f"{where}.{key} must be a table")
        return {}
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        found.append(f"{where}.{key}: unknown keys {unknown} (known: {sorted(allowed)})")
    return value


def items_at(data: Mapping[str, object], key: str, where: str, found: list[str]) -> Items:
    """A list of distinct non-empty strings, sorted: every list of the table is a set."""
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        found.append(f"{where}.{key} must be a list of non-empty strings")
        return ()
    items = [str(item) for item in value]
    twice = sorted({item for item in items if items.count(item) > 1})
    if twice:
        found.append(f"{where}.{key} lists an item twice: {twice}")
    return tuple(sorted(set(items)))


def paths_at(data: Mapping[str, object], key: str, where: str, found: list[str], *, glob: bool) -> Items:
    items = items_at(data, key, where, found)
    for item in items:
        parts = item.split("/")
        if item.startswith("/") or any(part in ("", ".", "..") for part in parts):
            found.append(f"{where}.{key}: {item!r} is not a path relative to the image's root")
        elif not glob and re.search(r"[*?]", item):
            found.append(f"{where}.{key}: {item!r} is a glob, and a required path is one path")
    return items


def budget_at(data: Mapping[str, object], where: str, found: list[str]) -> int:
    value = data.get("budget_mib")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        found.append(f"{where}.budget_mib is required: a whole number of MiB, 1 or more")
        return 1
    return value


def required_at(data: Mapping[str, object], where: str, found: list[str]) -> Required:
    table = table_at(data, "required", where, ("modules", "paths", "if_package"), found)
    here = f"{where}.required"
    given = table.get("if_package", {})
    if not isinstance(given, dict):
        found.append(f"{here}.if_package must be a table of package names, each with its paths")
        given = {}
    conditional = tuple(
        (str(package), paths_at(given, str(package), f"{here}.if_package", found, glob=False))
        for package in sorted(given)
    )
    return Required(
        items_at(table, "modules", here, found), paths_at(table, "paths", here, found, glob=False), conditional
    )


def read(data: object, where: str, found: list[str]) -> Stages:
    """The table as data, every problem appended to `found` with `where` in front of it."""
    if not isinstance(data, dict):
        found.append(f"{where} must be a table")
        data = {}
    top: Mapping[str, object] = {str(key): value for key, value in data.items()}
    unknown = sorted(set(top) - TOP_KEYS)
    if unknown:
        found.append(f"{where}: unknown keys {unknown} (known: {sorted(TOP_KEYS)})")
    remote = top.get("remote")
    if remote is not None and not (isinstance(remote, str) and REMOTE.fullmatch(remote)):
        found.append(f"{where}.remote must be github:<owner>/<repository>, not {remote!r}")
        remote = None
    for key in ("stage1", "stage2"):
        if key not in top:
            found.append(f"{where}.{key} is required")
    drop = table_at(top, "drop", where, ("packages", "paths"), found)
    patterns = items_at(drop, "packages", f"{where}.drop", found)
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as error:
            found.append(f"{where}.drop.packages: {pattern!r} is not a regular expression: {error}")
    one = table_at(top, "stage1", where, (*STAGE1_LISTS, "required", "budget_mib"), found)
    two = table_at(top, "stage2", where, ("paths", "required", "budget_mib"), found)
    here = f"{where}.stage1"
    stage1 = Stage1(
        packages=items_at(one, "packages", here, found),
        cut=items_at(one, "cut", here, found),
        modules=paths_at(one, "modules", here, found, glob=True),
        firmware=paths_at(one, "firmware", here, found, glob=True),
        paths=paths_at(one, "paths", here, found, glob=True),
        required=required_at(one, here, found),
        budget_mib=budget_at(one, here, found),
    )
    if not stage1.packages:
        found.append(f"{here}.packages names no package: stage 1 is the closure of at least one")
    both = sorted(set(stage1.packages) & set(stage1.cut))
    if both:
        found.append(f"{here}: {both} are in both packages and cut")
    here = f"{where}.stage2"
    stage2 = Stage2(
        paths=paths_at(two, "paths", here, found, glob=True),
        required=required_at(two, here, found),
        budget_mib=budget_at(two, here, found),
    )
    return Stages(
        remote if isinstance(remote, str) else None,
        patterns,
        paths_at(drop, "paths", f"{where}.drop", found, glob=True),
        stage1,
        stage2,
    )


def parse(data: object, where: str = "stages") -> Stages:
    """The table `data` (as tomllib or json read it). Raises StageTableError naming every problem."""
    found: list[str] = []
    stages = read(data, where, found)
    if found:
        raise StageTableError("\n".join(found))
    return stages


def required_json(required: Required) -> dict[str, object]:
    return {
        "modules": list(required.modules),
        "paths": list(required.paths),
        "if_package": {package: list(paths) for package, paths in required.if_package},
    }


def canonical(stages: Stages) -> dict[str, object]:
    """The table in its one form, every list sorted and every key present: what enters the recipe and what the
    builder reads, so two tables with one identity are split alike. `parse` reads it back unchanged."""
    one, two = stages.stage1, stages.stage2
    table: dict[str, object] = {
        "drop": {"packages": list(stages.drop_packages), "paths": list(stages.drop_paths)},
        "stage1": {
            "packages": list(one.packages),
            "cut": list(one.cut),
            "modules": list(one.modules),
            "firmware": list(one.firmware),
            "paths": list(one.paths),
            "required": required_json(one.required),
            "budget_mib": one.budget_mib,
        },
        "stage2": {
            "paths": list(two.paths),
            "required": required_json(two.required),
            "budget_mib": two.budget_mib,
        },
    }
    if stages.remote is not None:
        table["remote"] = stages.remote
    return table
