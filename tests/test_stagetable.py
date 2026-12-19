"""The `[stages.<image>]` table (DESIGN 8.1): every shape checked with the problem named, one canonical form, and what a
definition and an identity make of it."""

import dataclasses
import hashlib
import json
import re
import unittest
from pathlib import Path

from debian_image_factory import commands, definition, stagetable
from debian_image_factory.build import stages
from debian_image_factory.definition import Definition, DefinitionError
from debian_image_factory.identity import ImageInputs
from tests.support.definitions import (
    CORE,
    HEADER,
    as_lock,
    child,
    compute,
    example_lock_data,
    identities,
    parse_definition,
)
from tests.support.stagedroot import TABLE, table

PROGRAMS = {
    1: {
        stages.SCRIPT: "9150c0c63310ba58287a07ec13ebd701aedb931f152b426e7843aaffaf916797",
        stages.UNIT: "cd8478344403d0054df740be523accf340796b36795c5e0b61515e4c750f68b2",
    }
}
"""What stage 1 mounts stage 2 with, per revision of the split."""

LOCK = as_lock({**example_lock_data(), "inputs": {}})
IMAGES = CORE + child("rescue", "installer", "core") + child("os", "os", "core")


def with_stages(text: str = TABLE, image: str = "rescue") -> str:
    """The table as a definition writes it, under `[stages.<image>]`."""
    nested = re.sub(r"^\[", f"[stages.{image}.", text, flags=re.MULTILINE)
    return f"{IMAGES}[stages.{image}]\n{nested}"


def problems(text: str) -> list[str]:
    try:
        parse_definition(text)
    except DefinitionError as error:
        return str(error).splitlines()
    return []


class TableTest(unittest.TestCase):
    def refused(self, old: str, new: str) -> str:
        text = TABLE.replace(old, new)
        self.assertNotEqual(text, TABLE)
        with self.assertRaises(stagetable.StageTableError) as caught:
            table(text)
        return str(caught.exception)

    def test_a_table_reads_as_data(self) -> None:
        found = table()
        self.assertEqual(found.remote, "github:example/images")
        self.assertEqual(found.stage1.cut, ("perl-base",))
        self.assertEqual((found.stage1.budget_mib, found.stage2.budget_mib), (4, 4))
        self.assertEqual(
            found.stage2.required.if_package,
            (("absent-package", ("usr/bin/absent",)), ("python3", ("usr/bin/python3.13",))),
        )

    def test_the_canonical_form_reads_back_unchanged_whatever_the_order(self) -> None:
        found = table()
        self.assertEqual(stagetable.parse(stagetable.canonical(found)), found)
        alone = dataclasses.replace(found, remote=None)
        self.assertNotIn("remote", stagetable.canonical(alone))
        self.assertEqual(stagetable.parse(stagetable.canonical(alone)), alone)
        smallest = {"stage1": {"packages": ["dash"], "budget_mib": 1}, "stage2": {"budget_mib": 1}}
        self.assertEqual(stagetable.parse(smallest).stage1.packages, ("dash",))

    def test_unknown_keys_and_wrong_shapes_are_named(self) -> None:
        self.assertIn("stages.installer.stage1: unknown keys ['bogus']", self.refused("cut =", "bogus ="))
        self.assertIn("stages.installer: unknown keys ['extra']", self.refused("remote =", "extra ="))
        self.assertIn(
            "drop.paths must be a list of non-empty strings", self.refused('paths = ["usr/share', 'paths = ["", "')
        )
        self.assertIn("stage1.cut lists an item twice: ['a']", self.refused('cut = ["perl-base"]', 'cut = ["a", "a"]'))
        with self.assertRaisesRegex(stagetable.StageTableError, "stages must be a table"):
            stagetable.parse([])
        with self.assertRaisesRegex(
            stagetable.StageTableError, r"stages\.stage1 is required\nstages\.stage2 is required"
        ):
            stagetable.parse({})

    def test_paths_are_relative_and_a_required_one_is_no_glob(self) -> None:
        self.assertIn("'/etc/**' is not a path relative", self.refused('"etc/**"', '"/etc/**"'))
        self.assertIn("'../x' is not a path relative", self.refused('"etc/**"', '"../x"'))
        self.assertIn("'usr/bin/*' is a glob", self.refused('"usr/bin/systemctl"', '"usr/bin/*"'))

    def test_patterns_budgets_and_roots_are_checked(self) -> None:
        self.assertIn("'gcc(' is not a regular expression", self.refused("'gcc(-[0-9]+)?'", "'gcc('"))
        for bad in ("0", "true", "1.5", '"4"'):
            with self.subTest(bad=bad):
                self.assertIn(
                    "stage1.budget_mib is required",
                    self.refused("budget_mib = 4\n\n[stage1", f"budget_mib = {bad}\n\n[stage1"),
                )
        self.assertIn("names no package", self.refused('packages = ["base-files"', 'cut2 = ["base-files"'))
        self.assertIn("['dash'] are in both packages and cut", self.refused('cut = ["perl-base"]', 'cut = ["dash"]'))

    def test_the_one_remote_driver_is_github(self) -> None:
        for bad in (
            "s3:bucket",
            "github:example",
            "github:example/images/more",
            "github:a b/c",
            'github:x/y\\"; reboot',
            "github:example/.",
            "github:example/..",
        ):
            with self.subTest(bad=bad):
                self.assertIn("remote must be github:<owner>/<repository>", self.refused("github:example/images", bad))
        for good in ("github:example/.github", "github:example/a..b", "github:example/images.git"):
            self.assertEqual(table(TABLE.replace("github:example/images", good)).remote, good)
        self.assertEqual(stagetable.github_repository("github:example/images"), ("example", "images"))
        self.assertIsNone(stagetable.github_repository(None))
        self.assertEqual(stagetable.stage2_tag("0123456789abcdef" + "f" * 48), "stage2-0123456789abcdef")


class DefinitionTest(unittest.TestCase):
    def test_an_installer_takes_a_table(self) -> None:
        found = parse_definition(with_stages())
        self.assertEqual(found.stages, {"rescue": table()})
        self.assertEqual(parse_definition(IMAGES).stages, {})

    def test_only_an_installer_that_is_there_takes_one(self) -> None:
        self.assertIn("stages.absent: not an image", problems(with_stages(image="absent")))
        self.assertIn(
            "stages.os: only an installer is built in stages, and os is an os image", problems(with_stages(image="os"))
        )

    def test_an_image_in_stages_has_no_children(self) -> None:
        text = with_stages() + child("below", "installer", "rescue")
        self.assertIn("stages.rescue: an image in stages is no parent, and below derives from it", problems(text))

    def test_the_tables_problems_come_with_the_definitions(self) -> None:
        found = problems(with_stages().replace("budget_mib = 4\n\n[stages.rescue.stage1", "\n[stages.rescue.stage1"))
        self.assertEqual(found, ["stages.rescue.stage1.budget_mib is required: a whole number of MiB, 1 or more"])


class IdentityTest(unittest.TestCase):
    def inputs(self, spec: Definition) -> dict[str, ImageInputs]:
        return compute(LOCK, spec, {})

    def test_without_a_table_the_recipe_has_no_trace_of_stages(self) -> None:
        plain = self.inputs(parse_definition(IMAGES))
        self.assertNotIn("stages", plain["rescue"].recipe)
        staged = self.inputs(parse_definition(with_stages()))
        moved = {name for name, one in identities(plain).items() if identities(staged)[name] != one}
        self.assertEqual(moved, {"rescue"}, "a table moves its own image and nothing else")

    def test_the_table_is_in_the_recipe_by_what_it_says(self) -> None:
        before = self.inputs(parse_definition(with_stages()))["rescue"]
        stages_ = before.recipe["stages"]
        self.assertEqual(stages_, {"revision": stagetable.REVISION, "table": stagetable.canonical(table())})
        reordered = TABLE.replace('"drivers/net/**", "fs/squashfs/**"', '"fs/squashfs/**", "drivers/net/**"')
        self.assertEqual(self.inputs(parse_definition(with_stages(reordered)))["rescue"].identity, before.identity)
        for old, new in (
            ("budget_mib = 4", "budget_mib = 5"),
            ('"fast-nic", ', ""),
            ("example/images", "example/other"),
        ):
            with self.subTest(old=old):
                changed = self.inputs(parse_definition(with_stages(TABLE.replace(old, new, 1))))["rescue"]
                self.assertNotEqual(changed.identity, before.identity)

    def test_only_an_image_in_stages_has_their_tools_in_its_recipe(self) -> None:
        spec = definition.parse(HEADER + with_stages())
        loaded = commands.Loaded(Path("."), spec, {}, None)
        found = commands.compute_inputs(LOCK, loaded, dict.fromkeys(spec.images, ()), {})
        for name, one in found.items():
            with self.subTest(name=name):
                self.assertEqual('"zstd"' in json.dumps(one.recipe["tools"]), name == "rescue")


class RevisionTest(unittest.TestCase):
    def test_the_mount_script_and_its_unit_move_only_with_the_revision(self) -> None:
        """They are bytes of every staged kit: a change raises stagetable.REVISION and records the digests here."""
        folder = Path(stages.__file__).resolve().parent / "stage2"
        found = {one: hashlib.sha256((folder / one).read_bytes()).hexdigest() for one in (stages.SCRIPT, stages.UNIT)}
        self.assertEqual(found, PROGRAMS[stagetable.REVISION])


if __name__ == "__main__":
    unittest.main()
