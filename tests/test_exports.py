# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the export command with synthetic GNU readelf output."""

import re
import subprocess
import sys
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_exports


def symbols(*names):
    return "".join(
        f"{i}: 0000000000001000 32 FUNC GLOBAL DEFAULT 12 {name}\n"
        for i, name in enumerate(names, 1)
    )


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.module = self.directory / "module.so"
        self.module.touch()

    def invoke(self, *args, status=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = check_exports.main(list(map(str, args)))
            except SystemExit as error:
                code = error.code
        self.assertEqual(code, status, err.getvalue())
        self.assertEqual(out.getvalue() if status else err.getvalue(), "")
        return err.getvalue() if status else out.getvalue()

    def test_missing_arguments_show_usage(self):
        script = Path(__file__).with_name("check_exports.py")
        result = subprocess.run(
            [sys.executable, "-B", script], text=True, capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("MODULE GROUP", result.stderr)

    def test_invalid_groups_stop_before_inspection(self):
        with patch("subprocess.run") as readelf:
            invalid = (
                (),
                ("",),
                ("account",),
                ("Account", "Other"),
                ("Session", "Session"),
            )
            for groups in invalid:
                with self.subTest(groups=groups):
                    error = self.invoke(self.module, *groups, status=2)
                    self.assertIn("GROUP", error)
            readelf.assert_not_called()

    def test_each_group_and_reordered_combination(self):
        for groups, names in (
            (("Account",), ("pam_sm_acct_mgmt",)),
            (("Authentication",), ("pam_sm_authenticate", "pam_sm_setcred")),
            (("Session",), ("pam_sm_open_session", "pam_sm_close_session")),
            (("Password",), ("pam_sm_chauthtok",)),
            (
                ("Password", "Session"),
                ("pam_sm_close_session", "pam_sm_open_session", "pam_sm_chauthtok"),
            ),
        ):
            result = subprocess.CompletedProcess([], 0, symbols(*names), "")
            with (
                self.subTest(groups=groups),
                patch("subprocess.run", return_value=result),
            ):
                output = self.invoke(self.module, *groups)
                self.assertCountEqual(re.findall(r"\bpam_sm_\w+\b", output), names)

    def test_special_filenames_passed_as_absolute_paths(self):
        result = subprocess.CompletedProcess([], 0, symbols("pam_sm_acct_mgmt"), "")
        command = ["/usr/bin/readelf", "--wide", "--dyn-syms"]
        with chdir(self.directory):
            for name in ("@module.so", "-module.so", "module file.so"):
                Path(name).touch()
                with (
                    self.subTest(name=name),
                    patch("subprocess.run", return_value=result) as readelf,
                ):
                    self.invoke("--", name, "Account")
                    readelf.assert_called_once()
                    self.assertEqual(
                        readelf.call_args.args[0], [*command, self.directory / name]
                    )

    def test_missing_file_and_directory_stop_before_inspection(self):
        with patch("subprocess.run") as readelf:
            for path in (self.directory / "missing.so", self.directory):
                with self.subTest(path=path):
                    error = self.invoke(path, "Account", status=1)
                    self.assertIn("regular file", error)
                    self.assertIn(str(path), error)
            readelf.assert_not_called()

    def test_rejects_mismatched_or_invalid_exports(self):
        account = symbols("pam_sm_acct_mgmt")
        for rows, detail in (
            (symbols("pam_sm_chauthtok"), "pam_sm_chauthtok"),
            (symbols("pam_sm_acct_mgmt", "pam_sm_extra"), "pam_sm_extra"),
            (account.replace("FUNC", "OBJECT"), "OBJECT"),
            (account.replace("12", "UND"), "found []"),
            ("", "found []"),
        ):
            result = subprocess.CompletedProcess([], 0, rows, "")
            with self.subTest(rows=rows), patch("subprocess.run", return_value=result):
                error = self.invoke(self.module, "Account", status=1)
                self.assertIn("pam_sm_acct_mgmt", error)
                self.assertIn(detail, error)

    def test_reports_tool_errors(self):
        for failure, detail in (
            (
                FileNotFoundError(2, "No such file", "/usr/bin/readelf"),
                "/usr/bin/readelf",
            ),
            (subprocess.TimeoutExpired(["readelf"], 30), "timed out"),
            (
                subprocess.CalledProcessError(1, ["readelf"], stderr="bad ELF"),
                "bad ELF",
            ),
        ):
            with (
                self.subTest(failure=failure),
                patch("subprocess.run", side_effect=failure),
            ):
                error = self.invoke(self.module, "Account", status=1)
                self.assertIn("readelf", error)
                self.assertIn(detail, error)
