# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check downstream module APIs without linking a PAM module."""

from io import StringIO
import json
import re
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

VIEW_TRAITS = ("Clone", "Copy", "Send", "Sync", "std::fmt::Debug", "std::fmt::Display")
PASSWORD_READERS = (
    ("with_cached_old(", "OldPassword", "NewPassword"),
    ("acquire_old(None, ", "OldPassword", "NewPassword"),
    ("with_cached_new(", "NewPassword", "OldPassword"),
    ("acquire_new(None, ", "NewPassword", "OldPassword"),
)
SINGLE_READERS = (
    ("Context", "with_cached_token("),
    ("Context", "acquire_token(None, "),
    ("Context", 'prompt(renamed::Echo::Off, c"", '),
    *(("PasswordAccess", call) for call, _, _ in PASSWORD_READERS),
)
BATCH_READER = ("Context", 'converse(&[renamed::Message::EchoOff(c"")], ')


def primary_lines(diag):
    return {
        line["text"].strip()
        for span in diag["spans"]
        if span["is_primary"]
        for line in span["text"]
    }


class RegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        rustc = ["rustc", "--emit=metadata", "--out-dir", scratch.name]
        library = Path(__file__).resolve().parents[1] / "src/lib.rs"
        lib_args = ["--edition=2021", "--crate-name=pamlume", "--crate-type=lib"]
        subprocess.run([*rustc, *lib_args, library], check=True, timeout=30)
        cls.consumer = [
            *rustc,
            "--crate-type=cdylib",
            "--error-format=json",
            "--extern",
            f"renamed={scratch.name}/libpamlume.rmeta",
        ]

    def compile_consumer(self, source, edition="2021"):
        return subprocess.run(
            [*self.consumer, f"--edition={edition}", "-"],
            input=source,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_exhaustive_module_enums(self):
        fixture = Path(__file__).with_name("consumers") / "exhaustive.rs"
        source = fixture.read_text(encoding="utf-8")
        self.assertTrue(source.strip(), "empty exhaustive match fixture")
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                result = self.compile_consumer(source, edition)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")

    def test_diagnostic_methods_with_same_name_extension(self):
        source = """
            use renamed::{Context, DiagnosticLevel};
            use std::ffi::CStr;

            trait Extension {
                fn log_diagnostic(&mut self, _: DiagnosticLevel, _: &CStr) -> bool { true }
            }
            impl Extension for Context<'_> {}

            pub fn check<'call>(ctx: &mut Context<'call>, message: &CStr) {
                let _: fn(&mut Context<'call>, &CStr) = Context::warning;
                let _: fn(&mut Context<'call>, DiagnosticLevel, &CStr) = Context::log_diagnostic;
                let _: () = ctx.log_diagnostic(DiagnosticLevel::Error, message);
                let _: bool = Extension::log_diagnostic(ctx, DiagnosticLevel::Info, message);
            }
        """
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                result = self.compile_consumer(source, edition)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")

    def test_pending_username_requires_a_decision(self):
        source = """
            #![deny(unused_must_use)]
            pub fn lookup(ctx: &mut renamed::Context<'_>) -> Result<(), renamed::Error> {
                let _ = ctx.acquire_user(None)?;
                Ok(())
            }
        """
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                result = self.compile_consumer(source, edition)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                result = self.compile_consumer(source.replace("let _ = ", ""), edition)
                self.errors_at(result, {"unused_must_use"}, "ctx.acquire_user(None)?;")

    def test_diagnostic_level_requires_wildcard(self):
        source = """
            use renamed::DiagnosticLevel;

            pub fn check(level: DiagnosticLevel) {
                match level {
                    DiagnosticLevel::Error | DiagnosticLevel::Warning | DiagnosticLevel::Info => {}
                    _ => {}
                }
            }
        """
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                result = self.compile_consumer(source, edition)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                result = self.compile_consumer(source.replace("_ => {}", ""), edition)
                error, = self.errors_at(result, {"E0004"}, "match level {")
                notes = [c["message"] for c in error["children"] if c["level"] == "note"]
                self.assertTrue(any("non-exhaustive" in note for note in notes), error)

    def register(self, selection):
        source = """
            use renamed::{Account, AccountFlags, Arguments, Context, Session, SessionFlags, Status};
            pub struct Unimplemented;
            struct Probe;
            impl Account for Probe {
                fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> Status {
                    Status::PERM_DENIED
                }
            }
            impl Session for Probe {
                fn open_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
                    Status::IGNORE
                }
                fn close_session(_: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> Status {
                    Status::IGNORE
                }
            }
        """ + f"renamed::export_module!({selection});"
        return self.compile_consumer(source)

    def rejection(self, selection):
        result = self.register(selection)
        self.assertEqual(result.returncode, 1, result.stderr)
        diagnostics = map(json.loads, StringIO(result.stderr))
        errors = [d for d in diagnostics if d["level"] == "error" and d["spans"]]
        self.assertTrue(errors, result.stderr)
        return errors

    def compile_account(self, edition, value):
        source = f"""
            use renamed::{{Account, AccountFlags, Arguments, Context, Status}};
            use std::ffi::CStr;

            fn require_static<T: 'static>(_: T) {{}}

            struct Probe;
            impl Account for Probe {{
                fn check_account(ctx: &mut Context<'_>, _: AccountFlags, args: Arguments<'_>) -> Status {{
                    let _service = ctx.service();
                    let _first: Option<&CStr> = args.as_slice().first().copied();
                    require_static({value});
                    Status::PERM_DENIED
                }}
            }}
            renamed::export_module!(Probe: Account);
        """
        return self.compile_consumer(source, edition)

    def errors_at(self, result, codes, site):
        self.assertEqual(result.returncode, 1, result.stderr)
        errors = []
        for diag in map(json.loads, StringIO(result.stderr)):
            if diag["level"] == "failure-note" and any(code in diag["message"] for code in codes):
                continue
            self.assertEqual(diag["level"], "error", diag)
            if diag["code"] is None and not diag["spans"]:
                self.assertTrue(diag["message"].startswith("aborting due to "), diag)
                continue
            self.assertIn((diag["code"] or {}).get("code"), codes, diag)
            self.assertEqual(primary_lines(diag), {site}, diag)
            errors.append(diag)
        self.assertEqual({error["code"]["code"] for error in errors}, codes, result.stderr)
        return errors

    def test_account_callback_borrows_cannot_escape(self):
        decision = 'args.as_slice() == [c"maintenance"]'
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition, value="owned decision"):
                result = self.compile_account(edition, decision)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
            for value in ("ctx", "args", "args.as_slice().first().copied()"):
                with self.subTest(edition=edition, value=value):
                    result = self.compile_account(edition, value)
                    self.errors_at(result, {"E0521"}, f"require_static({value});")

    def check_reader(self, edition, receiver, call, owned, borrowed):
        def compile_capture(value):
            source = f"""
                pub fn check(reader: &mut renamed::{receiver}<'_>) {{
                    let mut saved = None;
                    let _ = reader.{call}|view| {{
                        saved = Some({value});
                    }});
                    let _ = saved.is_some();
                }}
            """
            return self.compile_consumer(source, edition)

        with self.subTest(edition=edition, call=call, value=owned):
            result = compile_capture(owned)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
        for value in borrowed:
            with self.subTest(edition=edition, call=call, value=value):
                result = compile_capture(value)
                self.errors_at(result, {"E0521"}, f"saved = Some({value});")

    def test_reader_borrows_cannot_escape(self):
        for edition in ("2021", "2024"):
            for receiver, call in SINGLE_READERS:
                self.check_reader(
                    edition,
                    receiver,
                    call,
                    "view.expose_bytes().is_empty()",
                    ("view", "view.expose_bytes()"),
                )
            self.check_reader(
                edition,
                *BATCH_READER,
                "view.get(0).is_some()",
                ("view", "view.get(0)", "view.get(0).unwrap().expose_bytes()"),
            )

    def test_reader_requires_exclusive_context(self):
        for edition in ("2021", "2024"):
            for receiver, call in (*SINGLE_READERS, BATCH_READER):
                if receiver == "PasswordAccess":
                    setup = "let mut access = ctx.password().unwrap();"
                    target = "access"
                    codes = {"E0500"}
                else:
                    setup = ""
                    target = "ctx"
                    codes = {"E0500", "E0501"}
                with self.subTest(edition=edition, call=call):
                    control = f"let _ = {target}.{call}|_| ());"
                    source = f"""
                        pub fn check(ctx: &mut renamed::Context<'_>) {{
                            {setup}
                            {control}
                            let _ = ctx.service();
                        }}
                    """
                    result = self.compile_consumer(source, edition)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    site = f"let _ = {target}.{call}|_| ctx.service());"
                    result = self.compile_consumer(source.replace(control, site), edition)
                    self.errors_at(result, codes, site)

    def test_password_reader_view_types(self):
        for edition in ("2021", "2024"):
            for call, expected, other in PASSWORD_READERS:
                with self.subTest(edition=edition, call=call):
                    control = f"let _: renamed::{expected}<'_> = view;"
                    source = f"""
                        pub fn check(access: &mut renamed::PasswordAccess<'_>) {{
                            let _ = access.{call}|view| {{
                                {control}
                            }});
                        }}
                    """
                    result = self.compile_consumer(source, edition)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    site = f"let _: renamed::{other}<'_> = view;"
                    result = self.compile_consumer(source.replace(control, site), edition)
                    self.errors_at(result, {"E0308"}, site)

    def compile_bound(self, edition, trait, ty):
        source = f"""
            fn require<T: {trait}>() {{}}
            pub fn check() {{
                require::<{ty}>();
            }}
        """
        return self.compile_consumer(source, edition)

    def check_rejected_bound(self, edition, trait, ty):
        with self.subTest(edition=edition, trait=trait, ty=ty):
            result = self.compile_bound(edition, trait, f"renamed::{ty}")
            site = f"require::<renamed::{ty}>();"
            for error in self.errors_at(result, {"E0277"}, site):
                notes = [
                    primary_lines(child)
                    for child in error["children"]
                    if child["level"] == "note"
                ]
                self.assertIn({f"fn require<T: {trait}>() {{}}"}, notes, error)

    def test_trait_bound_controls(self):
        for edition in ("2021", "2024"):
            for trait in VIEW_TRAITS:
                ty = "u8" if trait == "std::fmt::Display" else "renamed::Status"
                with self.subTest(edition=edition, trait=trait, ty=ty):
                    result = self.compile_bound(edition, trait, ty)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")

    def test_context_rejects_clone_send_and_sync_bounds(self):
        for edition in ("2021", "2024"):
            for trait in ("Clone", "Send", "Sync"):
                self.check_rejected_bound(edition, trait, "Context<'_>")

    def test_reader_view_bounds(self):
        for edition in ("2021", "2024"):
            for trait in VIEW_TRAITS:
                for view in ("AuthToken", "OldPassword", "NewPassword", "Reply"):
                    self.check_rejected_bound(edition, trait, f"{view}<'_>")
            for trait in ("Send", "Sync"):
                self.check_rejected_bound(edition, trait, "Replies<'_>")

    def test_renamed_crate_with_path_and_trailing_comma(self):
        result = self.register("crate::Probe: Account,")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bare_groups_in_either_order(self):
        for selection in ("Probe: Account, Session", "crate::Probe: Session, Account,"):
            with self.subTest(selection=selection):
                result = self.register(selection)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_implementations_require_every_callback(self):
        for group, methods in (
            ("Authentication", ["authenticate", "set_credentials"]),
            ("Account", ["check_account"]),
            ("Session", ["open_session", "close_session"]),
            ("Password", ["change_token"]),
        ):
            site = f"impl renamed::{group} for Probe {{}}"
            for edition in ("2021", "2024"):
                with self.subTest(group=group, edition=edition):
                    result = self.compile_consumer(f"pub struct Probe;\n{site}", edition)
                    error, = self.errors_at(result, {"E0046"}, site)
                    self.assertCountEqual(re.findall(r"`(\w+)`", error["message"]), methods)

    def test_missing_trait_names_required_methods(self):
        for group, methods, flags in (
            ("Authentication", "`authenticate` and `set_credentials`", "AuthFlags"),
            ("Account", "`check_account`", "AccountFlags"),
            ("Session", "`open_session` and `close_session`", "SessionFlags"),
            ("Password", "`change_token`", "PasswordFlags"),
        ):
            with self.subTest(group=group):
                for error in self.rejection(f"Unimplemented: {group}"):
                    self.assertEqual(error["code"]["code"], "E0277")
                    self.assertEqual(error["message"],
                                     f"the trait bound `Unimplemented: {group}` is not satisfied")
                    notes = [c["message"] for c in error["children"] if c["level"] == "note"]
                    self.assertIn(f"`{group}` requires {methods}", notes)
                    signature = f"`fn(&mut Context<'_>, {flags}, Arguments<'_>) -> Status`"
                    hints = [note for note in notes if signature in note]
                    self.assertEqual(len(hints), 1, notes)
                    if group == "Authentication":
                        self.assertIn(f"{signature} for `authenticate`", hints[0])
                        self.assertIn("`CredentialFlags` for `set_credentials`", hints[0])

    def test_missing_colon_shows_correct_syntax(self):
        for selection in ("Probe", "Probe, Account", "crate::Probe, Account, Session,"):
            with self.subTest(selection=selection):
                error, = self.rejection(selection)
                self.assertIn("`:`", error["message"])
                self.assertIn("export_module!(Module: Account)", error["message"])

    def test_malformed_groups_show_bare_names_and_comma_separator(self):
        for selection in (
            "Probe: renamed::Account",
            "crate::Probe: Account, renamed::Session",
            'Probe: "Account"',
            "Probe: Account Session",
            "Probe: Account; Session",
            "Probe: Account,, Session",
            "Probe: ,Account",
        ):
            with self.subTest(selection=selection):
                error, = self.rejection(selection)
                self.assertIn("bare", error["message"])
                self.assertIn("comma", error["message"])
                self.assertIn("export_module!(Module: Account, Session)", error["message"])

    def test_repeated_group_still_reports_duplicate_definition(self):
        error, = self.rejection("Probe: Account, Account")
        self.assertEqual(error["code"]["code"], "E0428")

    def test_empty_and_unknown_groups_keep_their_own_errors(self):
        for selection, message in (
            ("", "select at least one PAM service group"),
            ("Probe:", "select at least one PAM service group"),
            ("Probe: Account, Unknown", "unknown PAM service group: Unknown"),
        ):
            with self.subTest(selection=selection):
                error, = self.rejection(selection)
                self.assertEqual(error["message"], message)
