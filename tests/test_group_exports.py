# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check linked PAM exports for every group selection without loading modules."""

from io import StringIO
import json
import subprocess
import unittest
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory

import check_exports
import run


class GroupExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.library = Path(scratch.name) / "libpamlume.rlib"
        subprocess.run(
            [
                "rustc",
                "--edition=2021",
                "--crate-name=pamlume",
                "--crate-type=rlib",
                run.ROOT / "src/lib.rs",
                "-o",
                cls.library,
            ],
            check=True,
            timeout=60,
        )

    def compile_module(
        self, edition, module, source, *, extern_name="pamlume", expect_error=False
    ):
        flags = ["--error-format=json"] if expect_error else []
        return subprocess.run(
            [
                "rustc",
                f"--edition={edition}",
                "--crate-type=cdylib",
                *flags,
                "--extern",
                f"{extern_name}={self.library}",
                "-o",
                module,
                "-",
            ],
            cwd=run.CONSUMERS,
            input=source,
            text=True,
            capture_output=expect_error,
            check=not expect_error,
            timeout=60,
        )

    def test_only_selected_groups_are_exported(self):
        groups = ("Authentication", "Account", "Session", "Password")
        self.assertCountEqual(run.ENTRIES.keys(), groups)
        for edition, order in (("2021", groups), ("2024", groups[::-1])):
            for size in range(1, len(order) + 1):
                for selected in combinations(order, size):
                    with self.subTest(edition=edition, groups=selected):
                        self.check_module(edition, selected)

    def check_module(self, edition, groups):
        module = self.library.with_name(f"{edition}-{'-'.join(groups)}.so")
        self.compile_module(edition, module, run.module_source(groups))
        expected = {name for group in groups for name in run.ENTRIES[group]}
        self.assertEqual(check_exports.inventory(module), expected)

    def test_renamed_dependency_exports_only_session(self):
        source = (run.CONSUMERS / "session.rs").read_text()
        expected = set(run.ENTRIES["Session"])
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                module = self.library.with_name(f"{edition}-renamed.so")
                self.compile_module(edition, module, source, extern_name="renamed")
                self.assertEqual(check_exports.inventory(module), expected)

    def test_disjoint_groups_require_one_registration(self):
        probe = (run.CONSUMERS / "module.rs").read_text()
        account = "pamlume::export_module!(crate::Probe: Account);"
        session = "pamlume::export_module!(crate::Probe: Session);"
        for edition in ("2021", "2024"):
            for scope, calls in (
                ("same", f"{account}\n{session}"),
                ("siblings", f"mod a {{ {account} }}\nmod b {{ {session} }}"),
            ):
                with self.subTest(edition=edition, scope=scope):
                    module = self.library.with_name(f"{edition}-{scope}.so")
                    result = self.compile_module(
                        edition, module, f"{probe}\n{calls}\n", expect_error=True
                    )
                    self.assert_duplicate_registration(result)

    def assert_duplicate_registration(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        errors = []
        for diagnostic in map(json.loads, StringIO(result.stderr)):
            if not diagnostic["level"].startswith("error"):
                continue
            message = diagnostic["message"]
            spans = diagnostic["spans"]
            if not spans and message.startswith("aborting due to "):
                continue
            self.assertTrue(any(span["is_primary"] for span in spans), result.stderr)
            errors.append(message)
        expected = f"symbol `{run.MARKER}` is already defined"
        self.assertEqual(errors, [expected], result.stderr)
