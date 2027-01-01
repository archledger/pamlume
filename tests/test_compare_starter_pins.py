# SPDX-License-Identifier: MIT OR Apache-2.0
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_starter_pin as pin
import compare_starter_pins as compare

REV = "a" * 40


class ComparisonTests(unittest.TestCase):
    def test_tmpdir_and_isolated_homes_before_fetch(self):
        with (
            TemporaryDirectory() as directory,
            patch.dict(os.environ, TMPDIR=directory),
            patch.object(sys, "argv", ["compare", REV, "0.2.0"]),
            patch.object(compare, "projects", side_effect=InterruptedError) as projects,
        ):
            with self.assertRaises(InterruptedError):
                compare.main()
            root, _ = projects.call_args.args
            self.assertEqual(root.parent, Path(directory).resolve())
            self.assertEqual(Path(os.environ["HOME"]), root)
            self.assertEqual(Path(os.environ["CARGO_HOME"]), root / "cargo")
            self.assertEqual(Path(os.environ["TMPDIR"]), root)

    def test_tmpdir_ancestor_config_rejected_before_fetch(self):
        with TemporaryDirectory() as directory:
            config = Path(directory) / ".cargo"
            config.mkdir()
            (config / "config.toml").touch()
            result = subprocess.run(
                [sys.executable, "-B", compare.__file__, REV, "0.2.0"],
                env={"TMPDIR": directory, "PATH": ""}, capture_output=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"unexpected ancestor Cargo configuration", result.stderr)

    def test_module_comparison_requires_shipped_counts(self):
        with patch("subprocess.run") as run:
            compare.exercise(Path("session"), "session")
        self.assertIn("--shipped", run.call_args_list[0].args[0])

    def test_requires_full_revision_before_fetch(self):
        result = subprocess.run(
            [sys.executable, "-B", compare.__file__, "main", "0.2.0"], capture_output=True
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"full", result.stderr)

    def test_only_revisions_change_and_failure_restores_both_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with compare.projects(root, REV) as pairs:
                    self.assertEqual(pairs.keys(), pin.SHIPPED.keys())
                    for mode, (original, copy) in pairs.items():
                        before = (original / "Cargo.toml").read_bytes()
                        self.assertEqual(
                            (copy / "Cargo.toml").read_bytes(),
                            before.replace(pin.SHIPPED[mode].encode(), REV.encode()),
                        )
                        (copy / "Cargo.lock").write_bytes(b"interrupted")
                    raise RuntimeError("interrupted")
            for original, copy in pairs.values():
                for name in ("Cargo.toml", "Cargo.lock"):
                    self.assertEqual((original / name).read_bytes(), (copy / name).read_bytes())

    def test_version_change_allows_no_other_lock_edits(self):
        with TemporaryDirectory() as directory:
            with compare.projects(Path(directory), REV) as pairs:
                original, copy = pairs["client"]
                lock = copy / "Cargo.lock"
                updated = lock.read_bytes().replace(pin.SHIPPED["client"].encode(), REV.encode())
                updated = updated.replace(b"0.2.0", b"0.3.0")
                lock.write_bytes(updated)
                compare.check_update(original, copy, "client", REV, "0.3.0")
                lock.write_bytes(updated.replace(b"0.1.0", b"0.1.1"))
                with self.assertRaisesRegex(ValueError, "Cargo.lock"):
                    compare.check_update(original, copy, "client", REV, "0.3.0")

    def test_demo_output_is_exact(self):
        expected = b"Synthetic conversation passed.\n"
        compare.check_demo(expected, b"")
        for stdout, stderr in ((expected.rstrip(), b""), (expected, b"warning")):
            with self.assertRaises(ValueError):
                compare.check_demo(stdout, stderr)


if __name__ == "__main__":
    unittest.main()
