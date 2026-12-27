# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the starter modes without running Cargo or loading a module."""

import subprocess
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "starter/create.sh"
GIT = "https://github.com/archledger/pamlume"


class StarterTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def create(self, *args):
        return subprocess.run(
            ["sh", SCRIPT, *args], cwd=self.directory, capture_output=True, text=True
        )


class ArgumentTests(StarterTestCase):
    def test_requires_one_nonempty_destination(self):
        for args in (
            (),
            ("",),
            ("first", "second"),
            ("--client",),
            ("--client", ""),
            ("--client", "demo", "extra"),
            ("demo", "--client"),
            ("--client", "--client"),
            ("--client", "--client", "demo"),
            ("--client", "--identity"),
            ("--identity", "--client"),
            ("--client", "--scripted"),
            ("--scripted", "--client"),
            ("--client", "--identity", "demo"),
            ("--identity", "--client", "demo"),
            ("--client", "--scripted", "demo"),
            ("--scripted", "--client", "demo"),
            ("--identity", ""),
            ("--other", "demo"),
            ("demo", "--identity"),
            ("--identity", "demo", "extra"),
            ("--identity",),
            ("--scripted",),
            ("--identity", "--identity"),
            ("--scripted", ""),
            ("--scripted", "demo", "extra"),
            ("demo", "--scripted"),
            ("--identity", "--scripted"),
            ("--scripted", "--identity"),
            ("--scripted", "--scripted"),
            ("--identity", "--scripted", "demo"),
            ("--scripted", "--identity", "demo"),
        ):
            with self.subTest(args=args):
                result = self.create(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage", result.stderr)
                self.assertIn("[--identity|--scripted|--client]", result.stderr)
                self.assertEqual(list(self.directory.iterdir()), [])

    def test_explicit_relative_mode_names_create_session_projects(self):
        for name in ("--identity", "--scripted", "--client"):
            with self.subTest(name=name):
                result = self.create(f"./{name}")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    (self.directory / name / "src/lib.rs").read_bytes(),
                    (ROOT / "starter/src/lib.rs").read_bytes(),
                )


class SessionStarterTests(StarterTestCase):
    flags = ()
    entry = "src/lib.rs"
    features = ()
    dev_features = ()
    package = "pam_session_demo"
    revision = "e2957b9d746d04855aac106c14a64b1ea13499d8"
    templates = ROOT / "starter"
    source = ROOT / "starter/src/lib.rs"

    def test_creates_standalone_project_from_another_directory(self):
        project = self.directory / "-starter demo"
        result = self.create(*self.flags, project.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            {str(path.relative_to(project)) for path in project.rglob("*")},
            {
                "Cargo.toml",
                "Cargo.lock",
                ".gitignore",
                "src",
                self.entry,
                "LICENSE-APACHE",
                "LICENSE-MIT",
            },
        )
        self.assertEqual((project / ".gitignore").read_bytes(), b"/target/\n")
        for name in ("LICENSE-APACHE", "LICENSE-MIT"):
            self.assertEqual((project / name).read_bytes(), (ROOT / name).read_bytes())
        self.assertEqual(
            (project / self.entry).read_bytes(),
            self.source.read_bytes(),
        )
        for name in ("Cargo.toml", "Cargo.lock"):
            self.assertEqual(
                (project / name).read_bytes(),
                (self.templates / f"{name}.in").read_bytes(),
            )

    def test_only_the_pinned_git_dependency_is_resolved(self):
        project = self.directory / "demo"
        result = self.create(*self.flags, project)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = tomllib.loads((project / "Cargo.toml").read_text())
        expected = {
            "package": {
                "name": self.package,
                "version": "0.1.0",
                "edition": "2021",
                "rust-version": "1.88",
                "license": "MIT OR Apache-2.0",
                "publish": False,
            },
            "workspace": {},
            "dependencies": {"pamlume": {"git": GIT, "rev": self.revision}},
        }
        if self.entry == "src/lib.rs":
            expected["lib"] = {"crate-type": ["cdylib"]}
        if self.features:
            expected["dependencies"]["pamlume"]["features"] = list(self.features)
        if self.dev_features:
            expected["dev-dependencies"] = {
                "pamlume": {
                    "git": GIT,
                    "rev": self.revision,
                    "features": list(self.dev_features),
                }
            }
        self.assertEqual(manifest, expected)
        lock = tomllib.loads((project / "Cargo.lock").read_text())
        self.assertEqual(set(lock), {"version", "package"})
        self.assertEqual(lock["version"], 4)
        self.assertCountEqual(
            lock["package"],
            [
                {
                    "name": self.package,
                    "version": "0.1.0",
                    "dependencies": ["pamlume"],
                },
                {
                    "name": "pamlume",
                    "version": "0.2.0",
                    "source": f"git+{GIT}?rev={self.revision}#{self.revision}",
                },
            ],
        )

    def test_existing_files_directories_and_links_are_untouched(self):
        folder = self.directory / "project"
        folder.mkdir()
        file = folder / "Cargo.toml"
        file.write_text("keep me")
        empty = self.directory / "empty"
        empty.mkdir()
        link = self.directory / "link"
        link.symlink_to(folder)
        dangling = self.directory / "dangling"
        missing = self.directory / "missing"
        dangling.symlink_to(missing)
        for path in (file, folder, empty, link, dangling):
            with self.subTest(path=path):
                result = self.create(*self.flags, path)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Usage", result.stderr)
                self.assertEqual(list(folder.iterdir()), [file])
                self.assertEqual(file.read_text(), "keep me")
                self.assertEqual(list(empty.iterdir()), [])
                self.assertEqual(link.readlink(), folder)
                self.assertEqual(dangling.readlink(), missing)
                self.assertFalse(missing.exists())


class IdentityStarterTests(SessionStarterTests):
    flags = ("--identity",)
    package = "pam_identity_demo"
    revision = "ac3050b7e1f3cfed506d99e37c9b50b4f9445063"
    templates = ROOT / "starter/identity"
    source = ROOT / "tests/identity_policy.rs"


class ScriptedStarterTests(SessionStarterTests):
    flags = ("--scripted",)
    package = "pam_scripted_demo"
    revision = "644bcc965c947b2978e6d1367cec6323a1e2b213"
    templates = ROOT / "starter/scripted"
    source = templates / "src/lib.rs"
    dev_features = ("test-support",)


class ClientStarterTests(SessionStarterTests):
    flags = ("--client",)
    package = "pam_client_demo"
    revision = "116a643d61171911e3d3d546bd94aa22f4bb90e0"
    templates = ROOT / "starter/client"
    entry = "src/main.rs"
    source = templates / entry
    features = ("client",)


if __name__ == "__main__":
    unittest.main()
