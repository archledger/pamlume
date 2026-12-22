# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic archives and local Git history only. No Rust or PAM execution."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

from rollback import Snapshot, check_guest, check_resolution, checkout, stage_error, verify_package


class RollbackTests(unittest.TestCase):
    def test_help_from_outside_checkout(self):
        script = Path(__file__).resolve().with_name("rollback.py")
        with TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, "-B", script, "--help"], cwd=tmp,
                                    capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--toolchain", result.stdout)
        self.assertIn("--output", result.stdout)

    def test_rejects_root_or_nonisolated_guest(self):
        loopback = "Inter-| guest\n face | guest\n    lo: 0 0 0\n"
        check_guest(1000, "flags : hypervisor", loopback)
        for args in ((0, "hypervisor", loopback), (1000, "nohypervisor", loopback),
                     (1000, "hypervisor", ""), (1000, "hypervisor", loopback + "eth0: 0\n")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                check_guest(*args)

    def test_failed_command_names_stage_without_private_details(self):
        with self.assertRaises(ValueError) as failure:
            with stage_error("previous"):
                with stage_error("cargo package"):
                    raise subprocess.CalledProcessError(1, ["/private/path"], stderr="private data")
        message = str(failure.exception)
        self.assertIn("previous", message)
        self.assertIn("cargo package", message)
        self.assertNotIn("private", message)

    def test_restore_requires_exact_saved_bytes(self):
        saved = Snapshot("a" * 40, b"package", b"lock")
        saved.check_restored(Snapshot("a" * 40, b"package", b"lock"))
        for new in (Snapshot("b" * 40, b"package", b"lock"),
                    Snapshot("a" * 40, b"package!", b"lock"),
                    Snapshot("a" * 40, b"package", b"lock!")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                saved.check_restored(new)


class PackageTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "original"
        self.repo.mkdir()
        env = {"PATH": "/usr/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_ALLOW_PROTOCOL": ""}

        def git(*args):
            return subprocess.run(
                ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                cwd=self.repo, env=env, check=True, capture_output=True, text=True,
            ).stdout.strip()

        git("init", "-q", "-b", "main")
        manifest = b'[package]\nname = "pamlume"\nversion = "0.1.0"\n'
        self.inputs = {"Cargo.toml": manifest, "Cargo.lock": b"lock", "src/lib.rs": b"// old"}
        for name, data in self.inputs.items():
            path = self.repo / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        git("add", ".")
        git("commit", "-qm", "previous")
        self.pin = git("rev-parse", "HEAD")
        (self.repo / "src/lib.rs").write_bytes(b"// new")
        git("commit", "-qam", "current")
        self.head = git("rev-parse", "HEAD")
        self.source = self.root / "pamlume"
        self.vcs = {"git": {"sha1": self.pin}, "path_in_vcs": ""}

    def archive(self, overrides):
        files = {**self.inputs, "Cargo.toml.orig": self.inputs["Cargo.toml"],
                 ".cargo_vcs_info.json": json.dumps(self.vcs).encode(), **overrides}
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, data in files.items():
                if data is not None:
                    info = tarfile.TarInfo("pamlume-0.1.0/" + name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
        return stream.getvalue()

    def test_old_checkout_is_independent_and_matches_package(self):
        checkout(self.repo, self.pin, self.source)
        verify_package(self.source, self.pin, self.archive({}))
        self.assertEqual((self.source / "src/lib.rs").read_bytes(), b"// old")
        self.assertEqual((self.repo / "src/lib.rs").read_bytes(), b"// new")
        with self.assertRaises(ValueError):
            verify_package(self.source, self.head, self.archive({}))
        (self.source / "src/lib.rs").write_bytes(b"// changed")
        with self.assertRaises(ValueError):
            verify_package(self.source, self.pin, self.archive({"src/lib.rs": b"// changed"}))

    def test_rejects_wrong_revision_dirty_and_changed_archive(self):
        checkout(self.repo, self.pin, self.source)
        for git in ({"sha1": self.head}, {"sha1": self.pin, "dirty": True}):
            with self.subTest(git=git), self.assertRaises(ValueError):
                data = json.dumps({**self.vcs, "git": git}).encode()
                verify_package(self.source, self.pin, self.archive({".cargo_vcs_info.json": data}))
        for path, data in (("src/lib.rs", b"changed"), ("src/lib.rs", None),
                           ("Cargo.lock", b"changed"), ("Cargo.toml.orig", b"changed"),
                           ("Cargo.toml", b"[package]"), ("extra", b"extra")):
            with self.subTest(path=path, data=data), self.assertRaises(ValueError):
                verify_package(self.source, self.pin, self.archive({path: data}))


class ConsumerTests(unittest.TestCase):
    def test_rejects_substituted_cargo_source(self):
        stage = Path("/stage")
        consumer = {"name": "rollback_probe", "manifest_path": "/stage/consumer/Cargo.toml"}
        library = {"name": "pamlume", "manifest_path": "/stage/pamlume/Cargo.toml"}
        check_resolution(stage, [consumer, library])
        for packages in ([consumer], [consumer, dict(library, manifest_path="/other/Cargo.toml")],
                         [consumer, library, {"name": "extra", "manifest_path": "/other/Cargo.toml"}]):
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                check_resolution(stage, packages)

    def test_retains_verified_bytes_without_overwriting(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "release"
            Snapshot("a" * 40, b"crate", b"lock").retain(output)
            with self.assertRaises(FileExistsError):
                Snapshot("b" * 40, b"wrong", b"wrong").retain(output)
            self.assertEqual((output / "predecessor.crate").read_bytes(), b"crate")
            self.assertEqual((output / "predecessor.lock").read_bytes(), b"lock")
