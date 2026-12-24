# SPDX-License-Identifier: GPL-3.0-or-later
"""Check export_module! diagnostics without linking or running a PAM module."""

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


class RegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        rustc = ["rustc", "--edition=2021", "--emit=metadata", "--out-dir", scratch.name]
        library = Path(__file__).resolve().parents[1] / "src/lib.rs"
        subprocess.run([*rustc, "--crate-name=pamlume", "--crate-type=lib", library], check=True)
        cls.consumer = [*rustc, "--crate-type=cdylib", "--error-format=json",
                        "--extern", f"renamed={scratch.name}/libpamlume.rmeta", "-"]

    def register(self, selection):
        source = """
            use renamed::{Account, AccountFlags, Arguments, Context, Status};
            pub struct Unimplemented;
            struct Probe;
            impl Account for Probe {
                fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
                    Status::PERM_DENIED
                }
            }
        """ + f"renamed::export_module!({selection});"
        return subprocess.run(self.consumer, input=source, capture_output=True,
                              text=True, check=False)

    def rejection(self, selection):
        result = self.register(selection)
        self.assertEqual(result.returncode, 1, result.stderr)
        diagnostics = map(json.loads, result.stderr.splitlines())
        errors = [d for d in diagnostics if d["level"] == "error" and d["spans"]]
        self.assertTrue(errors, result.stderr)
        return errors

    def test_renamed_crate_with_path_and_trailing_comma(self):
        result = self.register("crate::Probe: Account,")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_trait_names_required_methods(self):
        for group, methods in (
            ("Authentication", "`authenticate` and `set_credentials`"),
            ("Account", "`check_account`"),
            ("Session", "`open_session` and `close_session`"),
            ("Password", "`change_token`"),
        ):
            with self.subTest(group=group):
                for error in self.rejection(f"Unimplemented: {group}"):
                    self.assertEqual(error["code"]["code"], "E0277")
                    self.assertEqual(error["message"],
                                     f"the trait bound `Unimplemented: {group}` is not satisfied")
                    notes = [c["message"] for c in error["children"] if c["level"] == "note"]
                    self.assertIn(f"`{group}` requires {methods}", notes)

    def test_missing_colon_shows_correct_syntax(self):
        for selection in ("Probe", "Probe, Account", "crate::Probe, Account, Session,"):
            with self.subTest(selection=selection):
                error, = self.rejection(selection)
                self.assertIn("`:`", error["message"])
                self.assertIn("export_module!(Module: Account)", error["message"])

    def test_empty_and_unknown_groups_keep_their_own_errors(self):
        for selection, message in (
            ("", "select at least one PAM service group"),
            ("Probe:", "select at least one PAM service group"),
            ("Probe: Account, Unknown", "unknown PAM service group: Unknown"),
        ):
            with self.subTest(selection=selection):
                error, = self.rejection(selection)
                self.assertEqual(error["message"], message)
