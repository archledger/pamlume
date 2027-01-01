# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the receipt CLI with local Git history and synthetic reports."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from native import profiles
import rollback


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_receipt(directory, scope, *, overrides=None):
    """Build synthetic evidence, including fresh digests after report edits."""
    evidence = {}
    for kind in ("tests", "compatibility", "rollback", "review"):
        report = {"kind": kind, "scope": scope, "result": "pass",
                  "summary": f"Synthetic {kind} example"}
        if kind == "review":
            report.update(reviewer="reviewer-1", independent=True, disposition="approve")
        if overrides and kind in overrides:
            report.update(overrides[kind])
        data = json.dumps(report).encode()
        name = f"{kind}.json"
        (directory / name).write_bytes(data)
        evidence[name] = digest(data)
    receipt = {"schema": "pamlume-qualification-v1", "scope": scope, "evidence": evidence}
    (directory / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
    return receipt


class ReleaseTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
            cwd=self.repo, env=self.env, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = {"PATH": "/usr/bin", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ALLOW_PROTOCOL": "file"}
        self.repo = self.root / "candidate"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        (self.repo / "Cargo.lock").write_text("fixture")
        self.git("add", ".")
        self.git("commit", "-qm", "predecessor")
        old = self.git("rev-parse", "HEAD")
        source = Path(__file__).resolve().parent
        tests = self.repo / "tests"
        shutil.copytree(source / "native", tests / "native",
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(source / "check_release.py", tests)
        self.git("add", ".")
        self.git("commit", "-qm", "candidate")
        (self.root / "predecessor.crate").write_bytes(b"package")
        (self.root / "predecessor.lock").write_bytes(b"consumer lock")
        self.scope = {
            "commit": self.git("rev-parse", "HEAD"), "tree": self.git("rev-parse", "HEAD^{tree}"),
            "predecessor": old, "rustc": "1.88.0", "features": [],
            "profile_id": "arch-x86_64-gnu", "profile_sha256": profiles.APPROVED["arch-x86_64-gnu"],
            "limitations": "Synthetic inputs only", "package_sha256": digest(b"package"),
            "lock_sha256": digest(b"consumer lock"),
        }
        self.path = self.root / "receipt.json"
        self.receipt = write_receipt(self.root, self.scope)

    def verify(self, *, valid=False, path=None):
        result = subprocess.run(
            [sys.executable, "-B", "tests/check_release.py", path or self.path],
            cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
        if not valid:
            self.assertTrue(result.stderr.strip())
            self.assertNotIn("Traceback", result.stderr)
        return result.stderr

    def test_sibling_path_explains_how_to_name_the_same_receipt(self):
        self.verify(valid=True)
        error = self.verify(path=Path("../receipt.json"))
        self.assertIn("use a physical path without '..'", error)

    def test_accepts_scoped_receipts(self):
        self.verify(valid=True)
        for name, sha in profiles.APPROVED.items():
            scope = dict(self.scope, profile_id=name, profile_sha256=sha, rustc="1.100.1")
            write_receipt(self.root, scope)
            self.verify(valid=True)
        write_receipt(self.root, dict(self.scope, features=["client"]))
        self.verify(valid=True)

    def test_rejects_ignored_copy_below_checkout(self):
        nested = self.repo / "ignored"
        (self.repo / ".git/info/exclude").write_text("/ignored/\n")
        shutil.copytree(self.repo / "tests", nested / "tests")
        self.verify(valid=True)
        self.repo = nested
        self.verify()

    def test_rehearsal_to_receipt(self):
        old, new = self.scope["predecessor"], self.scope["commit"]
        previous = rollback.Snapshot(old, b"old archive", b"old lock")
        candidate = rollback.Snapshot(new, b"new archive", b"new lock")
        compiler = "host: x86_64-unknown-linux-gnu\nrelease: 1.88.0"
        output = self.root / "rehearsal"
        with (
            patch.object(rollback, "PREDECESSOR", old),
            patch.object(rollback, "checkout_identity", return_value=(new, self.scope["tree"])),
            patch.object(rollback, "check_predecessor") as ancestry,
            patch.object(rollback, "check_checkout") as recheck,
            patch.object(profiles.RuntimeProfile, "validate", return_value=[]),
            patch.object(rollback.run, "rust_tools", return_value=("cargo", "rustc")),
            patch.object(rollback.run, "version", return_value=compiler),
            patch.object(rollback, "exercise") as exercise,
        ):
            exercise.side_effect = [previous, candidate, previous]
            result = rollback.rehearse("1.88.0", output)
            ancestry.assert_called_once_with(new, old)
            recheck.assert_called_once_with({"commit": new, "tree": self.scope["tree"], "predecessor": old})
            self.assertEqual(
                [(stage.name, pin, saved) for (stage, pin, _, _, *saved), _ in exercise.call_args_list],
                [("previous", old, []), ("candidate", new, []), ("restored", old, [previous])],
            )
            failed = self.root / "failed"
            recheck.reset_mock()
            exercise.side_effect = [previous, candidate, rollback.RollbackError("mismatch")]
            with self.assertRaisesRegex(rollback.RollbackError, "restored: mismatch"):
                rollback.rehearse("1.88.0", failed)
            recheck.assert_not_called()
            self.assertFalse(failed.exists())

        self.assertEqual(result.pop("result"), "pass")
        self.assertEqual(result.pop("candidate_package_sha256"), digest(candidate.package))
        result["limitations"] = "Synthetic rehearsal only"
        self.assertEqual(result, dict(self.scope, limitations=result["limitations"],
                                      package_sha256=digest(previous.package),
                                      lock_sha256=digest(previous.lock)))
        write_receipt(output, result)
        self.verify(valid=True, path=output / "receipt.json")

    def test_rejects_mixed_release_evidence(self):
        for field, value in (
            ("commit", self.scope["predecessor"]), ("tree", self.git("rev-parse", "HEAD~^{tree}")),
            ("features", ["client"]), ("rustc", "1.100.1"), ("profile_id", "unsupported"),
            ("profile_sha256", "a" * 64), ("predecessor", "a" * 40),
            ("package_sha256", "a" * 64), ("lock_sha256", "b" * 64),
            ("limitations", "Different conditions"),
        ):
            with self.subTest(field=field):
                mixed = {**self.scope, field: value}
                write_receipt(self.root, self.scope, overrides={"tests": {"scope": mixed}})
                self.verify()
        write_receipt(self.root, self.scope)
        (self.root / "review.json").unlink()
        self.verify()
        write_receipt(self.root, self.scope)
        with (self.root / "compatibility.json").open("ab") as stream:
            stream.write(b" ")
        self.verify()

    def test_rejects_bad_reports_even_if_rehashed(self):
        for fields in (
            {"kind": "rollback"}, {"result": "fail"}, {"summary": " "}, {"scope": []},
            {"disposition": "pending"}, {"independent": 1}, {"independent": False},
            {"reviewer": None}, {"reviewer": "  "}, {"reviewer": "---"}, {"extra": True},
        ):
            with self.subTest(fields=fields):
                write_receipt(self.root, self.scope, overrides={"review": fields})
                self.verify()

    def test_rejects_invalid_scope_even_when_consistent(self):
        alpine = "alpine-x86_64-musl"
        for fields in (
            {"commit": self.scope["predecessor"]}, {"tree": "f" * 40},
            {"predecessor": self.scope["commit"]}, {"predecessor": "HEAD~"},
            {"predecessor": self.scope["predecessor"][:12]}, {"predecessor": "f" * 40},
            {"predecessor": self.scope["tree"]}, {"profile_id": "linux"}, {"profile_id": []},
            {"profile_sha256": "a" * 64}, {"features": ["client", "client"]},
            {"features": ["default"]}, {"features": False}, {"limitations": " "},
            {"rustc": "stable"}, {"rustc": "1.87.9"}, {"rustc": "1.88"},
            {"rustc": "1.088.0"}, {"rustc": "1.88.0-beta"}, {"rustc": 1.88},
            {"features": ["client"], "profile_id": alpine,
             "profile_sha256": profiles.APPROVED[alpine]},
        ):
            with self.subTest(fields=fields):
                write_receipt(self.root, {**self.scope, **fields})
                self.verify()

    def test_rejects_other_history_and_dirty_checkout(self):
        unrelated = self.git("commit-tree", self.scope["tree"], "-m", "other root")
        write_receipt(self.root, dict(self.scope, predecessor=unrelated))
        self.verify()
        write_receipt(self.root, self.scope)
        (self.repo / "extra").touch()
        self.verify()
        self.git("add", ".")
        self.verify()
        self.git("commit", "-qm", "later")
        self.verify()

    def test_rejects_modified_profile_in_clean_checkout(self):
        profile = self.repo / "tests/native/profiles/arch-x86_64-gnu.json"
        profile.write_text("{}")
        self.git("commit", "-qam", "change runtime")
        self.scope.update(commit=self.git("rev-parse", "HEAD"),
                          tree=self.git("rev-parse", "HEAD^{tree}"))
        write_receipt(self.root, self.scope)
        self.verify()

    def test_rejects_shallow_clone_without_predecessor(self):
        shallow = self.root / "shallow"
        self.git("clone", "--depth=1", self.repo.as_uri(), str(shallow))
        self.repo = shallow
        self.verify()

    def test_rejects_duplicate_rollback_artifacts(self):
        (self.root / "predecessor.lock").write_bytes(b"package")
        write_receipt(self.root, dict(self.scope, lock_sha256=digest(b"package")))
        self.verify()

    def test_rejects_changed_or_empty_artifacts(self):
        for name, field in (("predecessor.crate", "package_sha256"),
                            ("predecessor.lock", "lock_sha256")):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(b"stale")
            self.verify()
            path.write_bytes(b"")
            write_receipt(self.root, {**self.scope, field: digest(b"")})
            self.verify()
            path.write_bytes(original)
            write_receipt(self.root, self.scope)

    def test_rejects_malformed_receipts_and_aliased_reports(self):
        content = self.path.read_bytes()
        for bad in (b"", b"{", b"[]", b"null", b"NaN", b"\xff", b'{"scope": null,' + content[1:]):
            self.path.write_bytes(bad)
            self.verify()
        for fields in ({"schema": True}, {"evidence": {}}, {"evidence": []}, {"other": 0}):
            self.path.write_text(json.dumps({**self.receipt, **fields}))
            self.verify()
        evidence = self.receipt["evidence"]
        evidence["../tests.json"] = evidence.pop("tests.json")
        self.path.write_text(json.dumps(self.receipt))
        self.verify()

    def test_rejects_missing_or_malformed_report_digest(self):
        for bad in (None, True, "", "0" * 64, []):
            with self.subTest(digest=bad):
                self.receipt["evidence"]["rollback.json"] = bad
                self.path.write_text(json.dumps(self.receipt))
                self.verify()

    def test_rejects_duplicate_report_fields_even_if_rehashed(self):
        path = self.root / "tests.json"
        data = b'{"result":"fail",' + path.read_bytes()[1:]
        path.write_bytes(data)
        self.receipt["evidence"]["tests.json"] = digest(data)
        self.path.write_text(json.dumps(self.receipt))
        self.verify()

    def test_rejects_links(self):
        for name in ("receipt.json", "review.json", "predecessor.crate"):
            path = self.root / name
            saved = path.rename(self.root / "saved")
            path.symlink_to(saved)
            self.verify()
            path.unlink()
            saved.rename(path)
        link = self.root / "alias"
        link.symlink_to(self.root)
        self.verify(path=link / "receipt.json")
        (self.root / "copy").hardlink_to(self.root / "tests.json")
        self.verify()
