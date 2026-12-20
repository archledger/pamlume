# SPDX-License-Identifier: GPL-3.0-or-later

import io
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory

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
