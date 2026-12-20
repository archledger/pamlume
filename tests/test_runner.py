# SPDX-License-Identifier: GPL-3.0-or-later

import io
import subprocess
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import run
from native import isolate
from run import parse_args, require_rejection, select_cdylib


class RunnerTests(unittest.TestCase):
    def test_explicit_build_options(self):
        valid = ["compile", "--toolchain", "1.88.0", "--profile", "debug"]
        self.assertEqual(parse_args(valid).profile, "debug")
        self.assertEqual(parse_args([*valid[:-1], "release"]).profile, "release")
        for invalid in [
            valid[:3],
            ["compile", "--profile", "debug"],
            ["compile", "--toolchain", "", "--profile", "debug"],
            [*valid[:-1], "dev"],
            valid[1:],
        ]:
            with self.subTest(argv=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args(invalid)

    def test_artifact_identity(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve() / "debug"
            root.mkdir()
            package_id = "path+file:///fixture#0.1.0"
            target = "fixture"
            expected = root / "libfixture.so"
            expected.touch()
            decoy = root / "libstale.so"
            decoy.touch()
            outside = root.parent / expected.name
            outside.touch()
            link = root / "liblink.so"
            link.symlink_to(outside)
            identity = {"name": target, "kind": ["cdylib"], "crate_types": ["cdylib"]}
            artifact = {
                "reason": "compiler-artifact",
                "package_id": package_id,
                "target": identity,
                "filenames": [str(expected)],
                "fresh": False,
            }
            dependency = dict(artifact, package_id="other", filenames=[str(decoy)])
            finished = {"reason": "build-finished", "success": True}
            messages = [dependency, artifact, finished]
            ambiguous = [artifact, artifact, finished]
            wrong_target = [dict(artifact, target=dict(identity, name="other")), finished]
            self.assertEqual(select_cdylib(messages, package_id, target, root), expected)
            with self.assertRaises(ValueError):
                select_cdylib(ambiguous, package_id, target, root)
            with self.assertRaises(ValueError):
                select_cdylib(wrong_target, package_id, target, root)

            for invalid in [
                [],
                [artifact],
                [finished],
                [dependency, finished],
                [artifact, dict(finished, success=False)],
                [artifact, finished, finished],
                [finished, artifact],
                [dict(artifact, fresh=True), finished],
                [dict(artifact, fresh=True), artifact, finished],
                [dict(artifact, package_id="other"), finished],
                [dict(artifact, reason="compiler-message"), finished],
                [dict(artifact, target=dict(identity, crate_types=["lib"])), finished],
                [dict(artifact, target=dict(identity, kind=["example"])), finished],
                [dict(artifact, filenames=[str(expected), str(decoy)]), finished],
                [dict(artifact, filenames=[str(decoy)]), finished],
                [dict(artifact, filenames=[str(outside)]), finished],
                [dict(artifact, filenames=[str(link)]), finished],
                [dict(artifact, filenames=[]), finished],
            ]:
                with self.subTest(messages=invalid), self.assertRaises(ValueError):
                    select_cdylib(invalid, package_id, target, root)

            expected.unlink()
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)
            expected.symlink_to(outside)
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)
            expected.unlink()
            expected.mkdir()
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)

    def test_unrelated_failure_is_not_a_rejection(self):
        diagnostic = {
            "reason": "compiler-message",
            "package_id": "fixture",
            "target": {"name": "fixture"},
            "message": {
                "level": "error",
                "code": {"code": "E0046"},
                "message": "not all trait items implemented, missing: `close_session`",
                "children": [],
                "spans": [],
            },
        }
        failed = {"reason": "build-finished", "success": False}
        messages = [diagnostic, failed]
        expected = ("E0046", ("close_session",))
        require_rejection(messages, 101, "", "fixture", expected)
        wrong = dict(diagnostic, message=dict(diagnostic["message"], message="other error"))
        crash = dict(diagnostic, message=dict(diagnostic["message"], level="error: internal compiler error"))
        wrong_code = dict(diagnostic, message=dict(diagnostic["message"], code={"code": "E0277"}))
        artifact = {"reason": "compiler-artifact", "package_id": "fixture"}
        for events, code, stderr in [
            (messages, 0, ""),
            (messages, -11, ""),
            (messages, 101, "error: internal compiler error"),
            (messages, 101, "error: could not compile `fixture` (lib) due to 2 previous errors"),
            ([diagnostic], 101, ""),
            ([diagnostic, dict(failed, success=True)], 101, ""),
            ([dict(diagnostic, package_id="other"), failed], 101, ""),
            ([dict(diagnostic, target={"name": "other"}), failed], 101, ""),
            ([wrong_code, failed], 101, ""),
            ([diagnostic, artifact, failed], 101, ""),
            ([diagnostic, crash, failed], 101, ""),
            ([wrong, failed], 101, ""),
            ([diagnostic, wrong, failed], 101, ""),
            ([diagnostic, dict(wrong, package_id="other"), failed], 101, ""),
        ]:
            with self.subTest(events=events, code=code, stderr=stderr), self.assertRaises(ValueError):
                require_rejection(events, code, stderr, "fixture", expected)

    def test_every_unsafe_bridge_requires_its_own_error(self):
        def unsafe_call(name):
            return {
                "reason": "compiler-message",
                "package_id": "fixture",
                "target": {"name": "fixture"},
                "message": {
                    "level": "error",
                    "code": {"code": "E0133"},
                    "message": f"call to unsafe function `pamlume::__private::{name}` is unsafe",
                },
            }

        first = unsafe_call("open_session")
        second = unsafe_call("close_session")
        failed = {"reason": "build-finished", "success": False}
        expected = ("E0133", ("open_session", "close_session"))
        require_rejection([second, first, failed], 101, "", "fixture", expected)
        for invalid in [
            [first],
            [first, first],
            [first, second, unsafe_call("other")],
            [unsafe_call("open_session::close_session"), unsafe_call("other")],
        ]:
            with self.subTest(errors=invalid), self.assertRaises(ValueError):
                require_rejection([*invalid, failed], 101, "", "fixture", expected)

    def test_rejection_requires_whole_identifiers(self):
        for code, name, message in [
            ("E0046", "close_session", "missing: `{}`"),
            (None, "pamlume_module_registration", "symbol `{}` is already defined"),
        ]:
            expected = (code, (name,) if code else (name, "already defined"))

            def check(actual):
                diagnostic = {
                    "reason": "compiler-message", "package_id": "fixture",
                    "target": {"name": "fixture"},
                    "message": {
                        "level": "error", "code": {"code": code} if code else None,
                        "message": message.format(actual), "children": [], "spans": [],
                    },
                }
                failed = {"reason": "build-finished", "success": False}
                require_rejection([diagnostic, failed], 101, "", "fixture", expected)

            check(name)
            for near in (name + "_extra", name + "_v2", "other_" + name):
                with self.subTest(near=near), self.assertRaises(ValueError):
                    check(near)

    def test_no_host_fallback(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            starts = root / "starts"
            driver = root / "sentinel"
            driver.write_text(f"#!/bin/sh\necho started >> '{starts}'\n")
            driver.chmod(0o700)
            failed = root / "failed-launcher"
            failed.write_text("#!/bin/sh\nexit 41\n")
            failed.chmod(0o700)
            module = isolate.Module(driver, isolate.digest(driver))
            args = (driver, module, run.DIRECT_POLICY, "pam_sm_open_session")
            with patch.object(isolate, "BWRAP", failed), self.assertRaises(subprocess.CalledProcessError) as error:
                isolate.run_case(*args)
            self.assertEqual(error.exception.returncode, 41)
            with patch.object(isolate, "BWRAP", root / "absent"), self.assertRaises(FileNotFoundError):
                isolate.run_case(*args)
            with patch("os.geteuid", return_value=0), self.assertRaises(PermissionError):
                isolate.run_case(*args)
            with patch("subprocess.run") as launch:
                for policy, case in [("", "panic"), (run.DIRECT_POLICY, ""), (run.DIRECT_POLICY, "../other")]:
                    with self.assertRaises(ValueError):
                        isolate.run_case(driver, module, policy, case)
                with self.assertRaises(FileNotFoundError):
                    isolate.run_case(root / "missing-driver", *args[1:])
                launch.assert_not_called()
            with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("bwrap", 30)) as launch:
                with self.assertRaises(subprocess.TimeoutExpired):
                    isolate.run_case(*args)
                self.assertEqual(launch.call_count, 1)
                self.assertEqual(launch.call_args.kwargs["timeout"], 30)
            self.assertFalse(starts.exists())

    def test_wrong_object(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            selected = root / "libfixture.so"
            decoy = root / "libstale.so"
            session = ("pam_sm_open_session", "pam_sm_close_session")
            for path, names in [(selected, session), (decoy, (*session, "pam_sm_other"))]:
                source = "".join(f"void {name}(void) {{}}\n" for name in names)
                subprocess.run(["cc", "-shared", "-x", "c", "-", "-o", path],
                               input=source, text=True, check=True, timeout=30)
            module = isolate.inspect_module(selected, session)
            self.assertEqual(module.path, selected)
            for path, expected in [(selected, (*session, "pam_sm_acct_mgmt")),
                                   (selected, session[:1]), (decoy, session), (selected, ())]:
                with self.subTest(expected=expected), self.assertRaises(ValueError):
                    isolate.inspect_module(path, expected)
            for bad in [replace(module, path=decoy), replace(module, digest="0" * 64)]:
                with patch("subprocess.run") as launch, self.assertRaisesRegex(ValueError, "digest"):
                    isolate.run_case(selected, bad, run.DIRECT_POLICY, "pam_sm_open_session")
                launch.assert_not_called()
            case = "pam_sm_open_session"
            with patch("time.monotonic_ns", return_value=99):
                for identity in [
                    "", f"{case} {module.digest} 12:1", f"{case} {module.digest} 12:1 98",
                    f"{case} {module.digest} 12:0 99", f"{case} {isolate.digest(decoy)} 12:1 99",
                    f"pam_sm_close_session {module.digest} 12:1 99",
                ]:
                    fake = subprocess.CompletedProcess([], 0, f"identity {identity}\n", "")
                    with (self.subTest(identity=identity), patch("subprocess.run", return_value=fake),
                          self.assertRaisesRegex(ValueError, "identity")):
                        isolate.run_case(selected, module, run.DIRECT_POLICY, case)

    def test_direct_matrix(self):
        entries = ("pam_sm_authenticate", "pam_sm_setcred", "pam_sm_acct_mgmt",
                   "pam_sm_open_session", "pam_sm_close_session", "pam_sm_chauthtok")
        self.assertCountEqual(run.direct_cases(False), (*entries, "panic", "panic-drop"))
        self.assertCountEqual(run.direct_cases(True),
                              ("session-pam_sm_open_session", "session-pam_sm_close_session"))
        case = "session-pam_sm_open_session"
        good = ("pam_sm_open_session 25 1\n" * 2 + "pam_sm_open_session 3 0\n" * 4
                + "pam_sm_open_session 25 1\n" * 3)
        run.check_direct(case, good, "")
        for bad in ["", good + good, good.replace("25 1", "25 0"), good.replace("3 0", "3 1"),
                    good.replace("open", "close"), good.replace("25 1", "0 1"), good + "extra\n"]:
            with self.subTest(output=bad), self.assertRaises(ValueError):
                run.check_direct(case, bad, "")
        with self.assertRaises(ValueError):
            run.check_direct(case, good, "unexpected output")
        with self.assertRaises(ValueError):
            run.check_direct("session-pam_sm_acct_mgmt", good.replace("open_session", "acct_mgmt"), "")

    def test_panic_hook_and_independent_next_call(self):
        results = "pam_sm_authenticate 4 1\npam_sm_authenticate 25 1\n"
        location = "\nthread '<unnamed>' panicked at fixture.rs:10:2:\n"
        note = "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
        ordinary = location + "fixture unwind\n" + note
        disposal = location + "Box<dyn Any>\n" + note + location + "fixture disposal\n"
        run.check_direct("panic", results, ordinary)
        run.check_direct("panic-drop", results, disposal)
        for bad in ["", ordinary, disposal + "probe-first", disposal + "probe-user-42",
                    disposal.replace("fixture disposal", "pamlume-test")]:
            with self.subTest(stderr=bad), self.assertRaises(ValueError):
                run.check_direct("panic-drop", results, bad)
        for bad in [results.splitlines()[0] + "\n", results.replace("25 1", "4 1"),
                    results.replace("4 1", "4 0")]:
            with self.subTest(output=bad), self.assertRaises(ValueError):
                run.check_direct("panic", bad, ordinary)
