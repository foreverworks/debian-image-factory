"""The mount script stage 1 carries (build/stage2/stage2.sh), run under sh with the commands it calls replaced by
recorders: the three sources, the digest checked before anything is mounted, what is mounted, and what is undone
when it fails. FACTORY_ROOT points it at a directory."""

import hashlib
import os
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from debian_image_factory.build import stages

SCRIPT = Path(stages.__file__).resolve().parent / "stage2" / "stage2.sh"
GOOD = b"the second stage"
WANT = hashlib.sha256(GOOD).hexdigest()
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

STUBS = {
    "lsblk": 'cat "$STUB/lsblk" 2>/dev/null || true',
    "modprobe": ":",
    "systemctl": ":",
    # the last `settle` (after everything is mounted) waits while the test holds the run there
    "udevadm": 'if [ "$*" = "settle --timeout=120" ]; then while [ -e "$STUB/hold" ]; do sleep 0.05; done; fi',
    "systemd-networkd-wait-online": ":",
    # the last argument is where it is mounted; a vfat shows the fixture's ESP, a squashfs its usr
    "mount": """
        for where; do :; done
        case "$2" in
        vfat) cp -r "$STUB/esp/." "$where/" ;;
        squashfs) mkdir -p "$where/usr"; echo "x $where squashfs ro 0 0" >>"$FACTORY_ROOT/proc/mounts" ;;
        overlay)
            if [ -e "$STUB/no-overlay" ]; then exit 32; fi
            echo "x $where overlay rw 0 0" >>"$FACTORY_ROOT/proc/mounts"
            ;;
        esac""",
    "umount": """
        for where; do :; done
        grep -v "^x $where " "$FACTORY_ROOT/proc/mounts" >"$STUB/mounts" || true
        cp "$STUB/mounts" "$FACTORY_ROOT/proc/mounts\"""",
    # the URL is the last argument, -o's value the file
    "curl": """
        while [ "$#" -gt 1 ]; do if [ "$1" = -o ]; then out=$2; fi; shift; done
        if [ -e "$STUB/release" ]; then cp "$STUB/release" "$out"; else exit 22; fi""",
}


@unittest.skipUnless(shutil.which("flock"), "flock (util-linux) is what the script locks with")
class ScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="stage2-script-test-")
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.root, self.stub, programs = self.dir / "root", self.dir / "stub", self.dir / "bin"
        for folder in ("etc/factory", "proc", "usr", "run/systemd/netif/leases"):
            (self.root / folder).mkdir(parents=True)
        (self.root / "proc/mounts").write_text("")
        (self.stub / "esp").mkdir(parents=True)
        programs.mkdir()
        for name, body in STUBS.items():
            text = textwrap.dedent(body).strip()
            (programs / name).write_text(f'#!/bin/sh\necho "{name} $*" >>"$STUB/log"\n{text}\n')
            (programs / name).chmod(0o755)
        self.environment = {
            "PATH": f"{programs}:{os.environ['PATH']}",
            "FACTORY_ROOT": str(self.root),
            "FACTORY_PUSH_WAIT": "1",
            "FACTORY_LOCK_WAIT": "1",
            "STUB": str(self.stub),
        }
        self.run_dir = self.root / "run/factory"
        self.image = self.run_dir / "stage2.squashfs"
        self.env()

    def env(self, remote: str | None = "github:example/images") -> None:
        (self.root / "etc/factory/stage2.env").write_bytes(stages.stage2_env(WANT, ["usr"], remote))

    def mount(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(SCRIPT), *arguments],
            env=self.environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def log(self) -> list[str]:
        path = self.stub / "log"
        return path.read_text().splitlines() if path.exists() else []

    def on_esp(self, data: bytes, digest: str = WANT) -> None:
        (self.stub / "lsblk").write_text(f"/dev/sda \n/dev/sda1 {ESP_TYPE}\n/dev/sda2 other\n")
        (self.stub / "esp/factory").mkdir(exist_ok=True)
        (self.stub / f"esp/factory/stage2-{digest[:16]}.squashfs").write_bytes(data)

    def start(self) -> subprocess.Popen[str]:
        return subprocess.Popen(
            ["sh", str(SCRIPT)], env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

    def mounted_by_the_first(self) -> None:
        """Wait until a run that is held at udev has everything mounted."""
        mounts = self.root / "proc/mounts"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and "overlay" not in mounts.read_text():
            time.sleep(0.02)
        self.assertIn("overlay", mounts.read_text())

    def assert_mounted(self, done: subprocess.CompletedProcess[str], source: str) -> None:
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"stage2: using the {source} source", done.stdout)
        self.assertEqual((self.run_dir / "stage2.done").read_text(), f"{WANT}\n")
        self.assertFalse((self.run_dir / "stage2.waiting").exists())
        overlay = next(line for line in self.log() if line.startswith("mount -t overlay"))
        lower = self.run_dir / "stage2"
        over = self.run_dir / "overlay/usr"
        self.assertIn(f"lowerdir={self.root}/usr:{lower}/usr,upperdir={over}/upper,workdir={over}/work", overlay)
        self.assertTrue(overlay.endswith(f" {self.root}/usr"))

    def test_the_esp_source_copies_the_file_off_the_partition_before_mounting_it(self) -> None:
        self.on_esp(GOOD)
        self.assert_mounted(self.mount(), "esp")
        log = self.log()
        self.assertIn(f"mount -t vfat -o ro /dev/sda1 {self.run_dir}/esp", log)
        self.assertLess(log.index(f"umount {self.run_dir}/esp"), log.index(next(x for x in log if "squashfs" in x)))
        self.assertFalse([line for line in log if line.startswith("curl")], "the next sources are not asked")
        after = log[log.index(next(x for x in log if x.startswith("mount -t overlay"))) + 1 :]
        self.assertEqual(
            after,
            [
                "systemctl daemon-reload", "udevadm control --reload", "udevadm trigger --action=add",
                "udevadm settle --timeout=120",
            ],
        )  # fmt: skip

    def test_the_remote_source_is_the_release_asset_named_by_the_digest(self) -> None:
        (self.stub / "release").write_bytes(GOOD)
        (self.root / "run/systemd/netif/leases/2").write_text("ADDRESS=192.0.2.7\nDNS=192.0.2.1 192.0.2.2\n")
        done = self.mount()
        self.assert_mounted(done, "remote")
        self.assertIn("stage2: esp: no EFI system partition, next", done.stdout)
        asked = next(line for line in self.log() if line.startswith("curl"))
        url = f"https://github.com/example/images/releases/download/stage2-{WANT[:16]}/stage2.squashfs"
        self.assertTrue(asked.endswith(url), asked)
        self.assertEqual((self.root / "etc/resolv.conf").read_text(), "nameserver 192.0.2.1\nnameserver 192.0.2.2\n")

    def test_a_file_pushed_to_the_known_path_is_taken(self) -> None:
        self.env(remote=None)
        self.run_dir.mkdir()
        self.image.write_bytes(GOOD)
        self.assert_mounted(self.mount(), "push")

    def test_a_file_that_does_not_match_is_deleted_and_never_mounted(self) -> None:
        self.on_esp(b"another stage")
        (self.stub / "release").write_bytes(b"a third one")
        done = self.mount()
        self.assertEqual(done.returncode, 1)
        self.assertIn(f"stage2: esp gave {hashlib.sha256(b'another stage').hexdigest()}, not {WANT}", done.stderr)
        self.assertIn(f"stage2: remote gave {hashlib.sha256(b'a third one').hexdigest()}, not {WANT}", done.stderr)
        self.assertIn(f"stage2: no source gave a stage 2 with digest {WANT}", done.stderr)
        self.assertIn("stage2: push: nothing pushed in 1 s, next", done.stdout)
        self.assertFalse([line for line in self.log() if "squashfs -o" in line or "overlay" in line])
        self.assertFalse(self.image.exists())
        self.assertFalse((self.run_dir / "stage2.done").exists())

    def test_whoever_pushes_a_wrong_file_reads_that_it_was_refused_and_sends_it_again(self) -> None:
        (self.root / "etc/factory/stage2.sources").write_text("push\n")
        self.run_dir.mkdir()
        self.image.write_bytes(b"wrong")
        self.environment["FACTORY_PUSH_WAIT"] = "20"
        with subprocess.Popen(
            ["sh", str(SCRIPT)], env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as running:
            waiting = self.run_dir / "stage2.waiting"
            refused = f"refused {hashlib.sha256(b'wrong').hexdigest()}\n"
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not (waiting.exists() and waiting.read_text() == refused):
                time.sleep(0.02)
            self.assertEqual(waiting.read_text(), refused)
            part = self.run_dir / "stage2.squashfs.part"
            part.write_bytes(GOOD)
            part.rename(self.image)
            said, errors = running.communicate(timeout=30)
        self.assert_mounted(subprocess.CompletedProcess([], running.returncode, said, errors), "push")
        self.assertFalse(
            [line for line in self.log() if line.startswith(("lsblk", "curl"))], "only a push is waited for"
        )

    def test_a_second_run_that_cannot_get_the_lock_changes_nothing(self) -> None:
        self.on_esp(GOOD)
        (self.stub / "hold").touch()
        with self.start() as first:
            self.mounted_by_the_first()
            mounts = (self.root / "proc/mounts").read_text()
            done = self.mount()
            self.assertEqual(done.returncode, 1)
            self.assertIn("another run of stage2.sh holds", done.stderr)
            self.assertNotIn("unmounting", done.stderr)
            self.assertEqual((self.root / "proc/mounts").read_text(), mounts, "what the first mounted is still there")
            self.assertEqual([line for line in self.log() if line.startswith("umount") and "esp" not in line], [])
            (self.stub / "hold").unlink()
            said, errors = first.communicate(timeout=30)
        self.assert_mounted(subprocess.CompletedProcess([], first.returncode, said, errors), "esp")
        self.assertEqual(self.mount().stdout, f"stage2: mounted already ({WANT})\n")

    def test_a_second_run_that_waits_for_the_lock_finds_the_work_done(self) -> None:
        self.on_esp(GOOD)
        (self.stub / "hold").touch()
        self.environment["FACTORY_LOCK_WAIT"] = "30"
        with self.start() as first:
            self.mounted_by_the_first()
            with self.start() as second:
                time.sleep(0.3)
                self.assertIsNone(second.poll(), "it waits")
                (self.stub / "hold").unlink()
                said, _ = second.communicate(timeout=30)
            first.communicate(timeout=30)
        self.assertEqual((first.returncode, second.returncode, said), (0, 0, f"stage2: mounted already ({WANT})\n"))
        self.assertEqual(len([line for line in self.log() if line.startswith("mount -t overlay")]), 1)

    def test_what_is_mounted_is_never_written_again(self) -> None:
        """A loop mount that was detached lazily may still read the file: a later run writes new names only."""
        self.on_esp(GOOD)
        self.assert_mounted(self.mount(), "esp")
        (first,) = self.run_dir.glob("stage2-*.squashfs")
        self.assertFalse(self.image.exists(), "the name a push is waited at is free again")
        self.assertIn(f"mount -t squashfs -o ro,loop {first} {self.run_dir}/stage2", self.log())
        kept = self.dir / "kept"
        os.link(first, kept)
        later = b"a later stage 2"
        digest = hashlib.sha256(later).hexdigest()
        (self.root / "etc/factory/stage2.env").write_bytes(stages.stage2_env(digest, ["usr"], None))
        self.on_esp(later, digest)
        done = self.mount()
        self.assertEqual((done.returncode, (self.run_dir / "stage2.done").read_text()), (0, f"{digest}\n"), done.stderr)
        self.assertEqual(kept.read_bytes(), GOOD, "the file the first run mounted was not written over")
        (second,) = self.run_dir.glob("stage2-*.squashfs")
        self.assertEqual(second.read_bytes(), later)
        self.assertFalse(list(self.run_dir.glob("stage2.*.download")))

    def test_running_it_again_does_nothing(self) -> None:
        self.on_esp(GOOD)
        self.mount()
        (self.stub / "log").unlink()
        done = self.mount()
        self.assertEqual((done.returncode, done.stdout), (0, f"stage2: mounted already ({WANT})\n"))
        self.assertEqual(self.log(), [])

    def test_a_mount_that_fails_leaves_nothing_mounted_and_the_next_run_can_succeed(self) -> None:
        self.on_esp(GOOD)
        (self.stub / "no-overlay").touch()
        done = self.mount()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("stage2: failed, unmounting what was mounted", done.stderr)
        self.assertEqual((self.root / "proc/mounts").read_text(), "")
        self.assertFalse((self.run_dir / "stage2.done").exists())
        (self.stub / "no-overlay").unlink()
        self.assert_mounted(self.mount(), "esp")

    def test_a_top_level_directory_stage_2_does_not_have_fails(self) -> None:
        self.on_esp(GOOD)
        (self.root / "etc/factory/stage2.env").write_bytes(stages.stage2_env(WANT, ["opt"], None))
        done = self.mount()
        self.assertEqual(done.returncode, 1)
        self.assertIn("/opt is not a directory of both stages", done.stderr)

    def test_bad_configurations_are_named(self) -> None:
        self.assertEqual(self.mount("file").returncode, 2)
        self.env(remote=None)
        (self.root / "etc/factory/stage2.sources").write_text("floppy remote\n")
        done = self.mount()
        self.assertEqual(done.returncode, 1)
        self.assertIn("floppy: no such source, next", done.stdout)
        self.assertIn("remote: no remote is configured, next", done.stdout)
        (self.root / "etc/factory/stage2.env").unlink()
        self.assertIn("stage2.env is missing", self.mount().stderr)

    def test_it_is_plain_posix_shell(self) -> None:
        for shell in ("dash", "busybox"):
            if shutil.which(shell):
                command = [shell, "sh", "-n"] if shell == "busybox" else [shell, "-n"]
                self.assertEqual(subprocess.run([*command, str(SCRIPT)], check=False).returncode, 0, shell)


if __name__ == "__main__":
    unittest.main()
