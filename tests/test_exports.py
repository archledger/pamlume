# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the export command with synthetic GNU readelf output."""

import re
import shutil
import subprocess
import sys
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_exports
from native import isolate


def symbols(*names):
    return "".join(
        f"{i}: 0000000000001000 32 FUNC GLOBAL DEFAULT 12 {name}\n"
        for i, name in enumerate(names, 1)
    )


def output(rows, stderr=""):
    return subprocess.CompletedProcess([], 0, rows, stderr)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.module = self.directory / "module.so"
        self.module.touch()
        self.candidate = self.directory / "candidate.so"
        self.candidate.touch()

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

    def test_copied_checker_runs_without_sibling_modules(self):
        script = self.directory / "check_exports.py"
        shutil.copyfile(Path(__file__).with_name(script.name), script)
        command = [sys.executable, "-I", "-B", script]
        help_result = subprocess.run(
            [*command, "--help"], cwd=self.directory, capture_output=True, text=True
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--compare BASELINE CANDIDATE", help_result.stdout)
        self.assertEqual(help_result.stderr, "")
        missing = subprocess.run(
            [*command, "--list", "missing.so"], cwd=self.directory, capture_output=True, text=True
        )
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(missing.stdout, "")
        self.assertEqual(missing.stderr, "Cannot check missing.so: expected a regular file\n")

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
            for name in ("@module.so", "-module.so", "module file.so", "--list"):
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
                for args in ((path, "Account"), ("--list", path)):
                    with self.subTest(args=args):
                        error = self.invoke(*args, status=1)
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

    def test_usage_and_mixed_modes(self):
        help_text = self.invoke("--help")
        self.assertIn("MODULE GROUP", help_text)
        self.assertIn("--compare BASELINE CANDIDATE", help_text)
        self.assertIn("--list MODULE", help_text)
        with patch("subprocess.run") as readelf:
            for args in (
                ("--list",),
                ("--list", self.module, "Account"),
                ("--list", self.module, self.candidate),
                ("--list", "--list", self.module),
                ("--list", "--compare", self.module, self.candidate),
                ("--compare", self.module, "--list", self.candidate),
                (self.module, "--list", "Account"),
                ("--lis", self.module),
                ("--compare",),
                ("--compare", self.module),
                ("--compare", self.module, self.candidate, "Account"),
                ("--compare", "--compare", self.module, self.candidate),
                (self.module, "--compare", "Account"),
                ("--comp", self.module, self.candidate),
            ):
                with self.subTest(args=args):
                    self.invoke(*args, status=2)
            readelf.assert_not_called()

    def test_list_orders_groups_and_hooks_independently_of_symbol_order(self):
        names = (
            "pam_sm_close_session",
            "pam_sm_setcred",
            "pam_sm_open_session",
            "pam_sm_acct_mgmt",
            "pam_sm_chauthtok",
        )
        for order in (names, names[::-1]):
            with (
                self.subTest(order=order),
                patch("subprocess.run", return_value=output(symbols(*order))) as tool,
            ):
                self.assertEqual(
                    self.invoke("--list", self.module),
                    "Authentication (partial): pam_sm_setcred\n"
                    "Account (complete): pam_sm_acct_mgmt\n"
                    "Session (complete): pam_sm_open_session pam_sm_close_session\n"
                    "Password (complete): pam_sm_chauthtok\n",
                )
                tool.assert_called_once()

    def test_list_shows_only_defined_hooks_for_option_like_filename(self):
        rows = symbols("pam_sm_close_session")
        rows += symbols("pam_sm_open_session").replace("12", "UND")
        with chdir(self.directory), patch("subprocess.run", return_value=output(rows)):
            Path("-module.so").touch()
            self.assertEqual(
                self.invoke("--list", "--", "-module.so"),
                "Session (partial): pam_sm_close_session\n",
            )

    def test_compare_matches_reordered_individual_hooks_and_handles_paths(self):
        names = ("pam_sm_setcred", "pam_sm_acct_mgmt")
        unrelated = symbols("other_pam_sm_hook").replace(
            "DEFAULT", "DEFAULT [VARIANT_PCS]"
        )
        results = [
            output(symbols(*names) + unrelated),
            output(symbols(*reversed(names))),
        ]
        paths = ("@old build.so", "-new build.so")
        with (
            chdir(self.directory),
            patch("subprocess.run", side_effect=results) as tool,
        ):
            for path in paths:
                Path(path).touch()
            result = self.invoke("--compare", "--", *paths)
        self.assertEqual(
            result, "Matched PAM exports: pam_sm_acct_mgmt pam_sm_setcred\n"
        )
        self.assertEqual(
            [call.args[0][-1] for call in tool.call_args_list],
            [self.directory / path for path in paths],
        )

    def test_compare_reports_only_changes_relative_to_baseline(self):
        common = ("pam_sm_chauthtok",)
        old = (*common, "pam_sm_setcred", "pam_sm_authenticate")
        new = (*common, "pam_sm_open_session", "pam_sm_close_session")
        removed = "Removed PAM exports: pam_sm_authenticate pam_sm_setcred\n"
        added = "Added PAM exports: pam_sm_close_session pam_sm_open_session\n"
        for before, after, expected in (
            (old, new, removed + added),
            (old, common, removed),
            (common, new, added),
        ):
            results = [output(symbols(*before)), output(symbols(*after))]
            with (
                self.subTest(expected=expected),
                patch("subprocess.run", side_effect=results),
            ):
                error = self.invoke("--compare", self.module, self.candidate, status=1)
                self.assertEqual(error, expected)

    def test_list_and_compare_reject_invalid_inventory_or_tool_failure(self):
        name = "pam_sm_authenticate"
        rows = symbols(name)
        annotated = symbols("pam_sm_setcred").replace(
            "DEFAULT", "DEFAULT [VARIANT_PCS]"
        )
        for failure, detail in (
            (output(""), "no PAM exports"),
            (output(symbols(name, name)), "duplicate"),
            (output(symbols(name, "pam_sm_other")), "pam_sm_other"),
            (output(symbols(name + "@@VER")), "@@VER"),
            (output(symbols(" " + name)), "malformed"),
            (output(rows + annotated), "VARIANT_PCS"),
            (output(symbols(name + " extra")), "extra"),
            (output(rows + "bad pam_sm_setcred\n"), "pam_sm_setcred"),
            (output(rows.replace("FUNC", "OBJECT")), "OBJECT"),
            (output(rows.replace("GLOBAL", "WEAK")), "WEAK"),
            (output(rows.replace("DEFAULT", "PROTECTED")), "PROTECTED"),
            (output(rows, "warning"), "warning"),
            (subprocess.TimeoutExpired(["readelf"], 30), "timed out"),
            (
                subprocess.CalledProcessError(1, ["readelf"], stderr="bad ELF"),
                "bad ELF",
            ),
        ):
            with (
                self.subTest(mode="--list", detail=detail),
                patch("subprocess.run", side_effect=[failure]),
            ):
                error = self.invoke("--list", self.module, status=1)
                self.assertIn(str(self.module), error)
                self.assertIn(detail, error)
            for index, path in enumerate((self.module, self.candidate)):
                results = [output(rows), output(rows)]
                results[index] = failure
                with (
                    self.subTest(path=path, detail=detail),
                    patch("subprocess.run", side_effect=results),
                ):
                    error = self.invoke(
                        "--compare", self.module, self.candidate, status=1
                    )
                    self.assertIn(str(path), error)
                    self.assertIn(detail, error)
                    self.assertNotRegex(error, r"(Added|Removed|Matched) PAM exports")

    def test_compare_requires_two_regular_files(self):
        result = output(symbols("pam_sm_setcred"))
        for before, after, bad in (
            (self.directory, self.module, self.directory),
            (self.module, self.directory / "absent", self.directory / "absent"),
        ):
            with self.subTest(bad=bad), patch("subprocess.run", return_value=result):
                error = self.invoke("--compare", before, after, status=1)
                self.assertIn(str(bad), error)
                self.assertIn("regular file", error)

    def test_export_only_checks_do_not_hash_the_module(self):
        with (patch("subprocess.run", return_value=output(symbols("pam_sm_acct_mgmt"))),
              patch.object(check_exports, "digest", side_effect=AssertionError("unexpected digest"))):
            self.invoke(self.module, "Account")
            self.invoke(self.module, "Session", status=1)

    def test_inspector_keeps_preinspection_digest_and_strict_inventory(self):
        name = "pam_sm_acct_mgmt"
        original = isolate.Module(self.module, isolate.digest(self.module))

        def change_file(*args, **kwargs):
            self.module.write_bytes(b"changed")
            return output(symbols(name))

        with patch("subprocess.run", side_effect=change_file):
            self.assertEqual(isolate.inspect_module(self.module, [name]), original)
        for result, expected in (
            (output(""), []),
            (output(symbols(name), "warning"), [name]),
            (output(symbols(name, name)), [name]),
            (output(symbols(name)), [name, name]),
        ):
            with (
                self.subTest(result=result, expected=expected),
                patch("subprocess.run", return_value=result),
                self.assertRaises(ValueError),
            ):
                isolate.inspect_module(self.module, expected)
