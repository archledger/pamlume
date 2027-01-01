# SPDX-License-Identifier: MIT OR Apache-2.0
"""Synthetic archives and local Git history only. No Rust or PAM execution."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

from check_release import checkout_identity
from rollback import (
    RollbackError, Snapshot, check_guest, check_resolution, checkout, stage_error, verify_package,
)


class RollbackTests(unittest.TestCase):
    def test_dirty_checkout_reports_the_reason_without_filenames(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q", root], check=True)
            (root / "private-name").touch()
            with self.assertRaisesRegex(RollbackError, "^candidate and ancestry: dirty checkout$"):
                with stage_error("candidate and ancestry"):
                    checkout_identity(root)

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
        package = (b'[package]\nname = "pamlume"\nversion = "0.1.0"\n'
                   b'license = "GPL-3.0-or-later"\n'
                   b'edition = "2021"\nrust-version = "1.88"\npublish = false\n')
        features = b"[features]\nclient = []\n"
        manifest = package + features
        self.normalized = (package + b"build = false\n" + features
                           + b'[lib]\nname = "pamlume"\npath = "src/lib.rs"\n')
        self.inputs = {"Cargo.toml": manifest, "Cargo.lock": b"lock", "src/lib.rs": b"// old",
                       "COPYING": b"original terms"}
        for name, data in self.inputs.items():
            path = self.repo / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        git("add", ".")
        git("commit", "-qm", "previous")
        self.pin = git("rev-parse", "HEAD")
        (self.repo / "src/lib.rs").write_bytes(b"// new")
        self.git = git
        git("commit", "-qam", "current")
        self.head = git("rev-parse", "HEAD")
        self.source = self.root / "pamlume"
        self.vcs = {"git": {"sha1": self.pin}, "path_in_vcs": ""}

    def archive(self, overrides):
        files = {**self.inputs, "Cargo.toml": self.normalized,
                 "Cargo.toml.orig": self.inputs["Cargo.toml"],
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

    def test_dual_license_archive(self):
        self.git("rm", "-q", "COPYING")
        self.inputs.pop("COPYING")
        self.inputs["src/lib.rs"] = b"// new"
        self.inputs["Cargo.toml"] = self.inputs["Cargo.toml"].replace(
            b"GPL-3.0-or-later", b"MIT OR Apache-2.0")
        self.normalized = self.normalized.replace(b"GPL-3.0-or-later", b"MIT OR Apache-2.0")
        self.inputs.update({"LICENSE-MIT": b"MIT terms", "LICENSE-APACHE": b"Apache terms"})
        for name, data in self.inputs.items():
            (self.repo / name).write_bytes(data)
        self.git("add", ".")
        self.git("commit", "-qm", "offer a choice of licenses")
        pin = self.git("rev-parse", "HEAD")
        self.vcs["git"]["sha1"] = pin
        checkout(self.repo, pin, self.source)
        verify_package(self.source, pin, self.archive({}))
        with self.assertRaises(RollbackError):
            verify_package(self.source, pin, self.archive({
                "Cargo.toml": self.normalized.replace(b"MIT OR", b"MIT AND"),
            }))
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            for data in (None, b"changed"):
                with self.subTest(name=name, data=data), self.assertRaises(ValueError):
                    verify_package(self.source, pin, self.archive({name: data}))

    def test_rejects_wrong_revision_dirty_and_changed_archive(self):
        checkout(self.repo, self.pin, self.source)
        for git in ({"sha1": self.head}, {"sha1": self.pin, "dirty": True}):
            with self.subTest(git=git), self.assertRaises(ValueError):
                data = json.dumps({**self.vcs, "git": git}).encode()
                verify_package(self.source, self.pin, self.archive({".cargo_vcs_info.json": data}))
        for path, data in (("src/lib.rs", b"changed"), ("src/lib.rs", None), ("COPYING", None),
                           ("Cargo.lock", b"changed"), ("Cargo.toml.orig", b"changed"),
                           ("Cargo.toml", b"[package]"), ("extra", b"extra")):
            with self.subTest(path=path, data=data), self.assertRaises(ValueError):
                verify_package(self.source, self.pin, self.archive({path: data}))

    def test_rejects_malformed_normalized_package_without_leaking_details(self):
        checkout(self.repo, self.pin, self.source)
        for manifest in (b"package = 1", b'package = "private"'):
            with self.subTest(manifest=manifest):
                with self.assertRaises(RollbackError) as failure, stage_error("package verification"):
                    verify_package(self.source, self.pin, self.archive({"Cargo.toml": manifest}))
                self.assertIn("package verification", str(failure.exception))
                self.assertNotIn("private", str(failure.exception))

    def test_rejects_normalized_build_changes_with_unchanged_original(self):
        checkout(self.repo, self.pin, self.source)
        for old, new in (
            (b"src/lib.rs", b"src/other.rs"),
            (b"0.1.0", b"0.2.0"),
            (b"GPL-3.0-or-later", b"MIT"),
            (b'[package]\nname = "pamlume"', b'[package]\nname = "other"'),
            (b'[lib]\nname = "pamlume"', b'[lib]\nname = "other"'),
            (b"[lib]", b"[lib]\nproc-macro = true"),
            (b"2021", b"2024"), (b"1.88", b"1.89"),
            (b"build = false", b'build = "src/lib.rs"'),
            (b"build = false", b"build = 0"),
            (b"build = false", b""),
            (b"publish = false", b"publish = true"),
            (b"publish = false", b"publish = 0"),
            (b"publish = false", b""),
            (b"[features]\nclient = []", b""),
            (b"client = []", b'client = []\ndefault = ["client"]'),
        ):
            with self.subTest(old=old, new=new):
                changed = self.normalized.replace(old, new)
                self.assertNotEqual(changed, self.normalized)
                with self.assertRaises(RollbackError):
                    verify_package(self.source, self.pin, self.archive({"Cargo.toml": changed}))

    def test_rejects_normalized_dependencies(self):
        checkout(self.repo, self.pin, self.source)
        for table in ("dependencies", "build-dependencies", "dev-dependencies",
                      "build_dependencies", "dev_dependencies", "target.'cfg(unix)'.dependencies"):
            with self.subTest(table=table), self.assertRaises(RollbackError):
                changed = self.normalized + f'[{table}]\nextra = "1"\n'.encode()
                verify_package(self.source, self.pin, self.archive({"Cargo.toml": changed}))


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
