# SPDX-License-Identifier: GPL-3.0-or-later
"""Check linked PAM exports for every group selection without loading modules."""

import subprocess
import unittest
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory

import check_exports
import run


class GroupExportTests(unittest.TestCase):
    def test_only_selected_groups_are_exported(self):
        groups = ("Authentication", "Account", "Session", "Password")
        self.assertCountEqual(run.ENTRIES.keys(), groups)
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        library = Path(scratch.name) / "libpamlume.rlib"
        subprocess.run(
            [
                "rustc",
                "--edition=2021",
                "--crate-name=pamlume",
                "--crate-type=rlib",
                run.ROOT / "src/lib.rs",
                "-o",
                library,
            ],
            check=True,
            timeout=60,
        )

        for edition, order in (("2021", groups), ("2024", groups[::-1])):
            for size in range(1, len(order) + 1):
                for selected in combinations(order, size):
                    with self.subTest(edition=edition, groups=selected):
                        self.check_module(library, edition, selected)

    def check_module(self, library, edition, groups):
        module = library.with_name(f"{edition}-{'-'.join(groups)}.so")
        subprocess.run(
            [
                "rustc",
                f"--edition={edition}",
                "--crate-type=cdylib",
                "--extern",
                f"pamlume={library}",
                "-o",
                module,
                "-",
            ],
            cwd=run.CONSUMERS,
            input=run.module_source(groups),
            text=True,
            check=True,
            timeout=60,
        )
        expected = {name for group in groups for name in run.ENTRIES[group]}
        self.assertEqual(check_exports.inventory(module), expected)
