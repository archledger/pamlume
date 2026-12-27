# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the session starter without running Cargo or loading a module."""

import subprocess
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "starter/create.sh"
GIT = "https://github.com/archledger/pamlume"
REV = "e2957b9d746d04855aac106c14a64b1ea13499d8"


class StarterTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def create(self, *args):
        return subprocess.run(
            ["sh", SCRIPT, *args], cwd=self.directory, capture_output=True, text=True
        )

    def test_creates_standalone_project_from_another_directory(self):
        project = self.directory / "-session demo"
        result = self.create(project.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            {str(path.relative_to(project)) for path in project.rglob("*")},
            {
                "Cargo.toml",
                "Cargo.lock",
                ".gitignore",
                "src",
                "src/lib.rs",
                "LICENSE-APACHE",
                "LICENSE-MIT",
            },
        )
        self.assertEqual((project / ".gitignore").read_text(), "/target/\n")
        for name in ("LICENSE-APACHE", "LICENSE-MIT"):
            self.assertEqual((project / name).read_bytes(), (ROOT / name).read_bytes())
        self.assertEqual(
            (project / "src/lib.rs").read_bytes(),
            (ROOT / "starter/src/lib.rs").read_bytes(),
        )

    def test_only_the_pinned_git_dependency_is_resolved(self):
        project = self.directory / "demo"
        result = self.create(project)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = tomllib.loads((project / "Cargo.toml").read_text())
        self.assertEqual(
            manifest,
            {
                "package": {
                    "name": "pam_session_demo",
                    "version": "0.1.0",
                    "edition": "2021",
                    "rust-version": "1.88",
                    "license": "MIT OR Apache-2.0",
                    "publish": False,
                },
                "workspace": {},
                "lib": {"crate-type": ["cdylib"]},
                "dependencies": {"pamlume": {"git": GIT, "rev": REV}},
            },
        )
        lock = tomllib.loads((project / "Cargo.lock").read_text())
        self.assertEqual(lock["version"], 4)
        self.assertCountEqual(
            lock["package"],
            [
                {
                    "name": "pam_session_demo",
                    "version": "0.1.0",
                    "dependencies": ["pamlume"],
                },
                {
                    "name": "pamlume",
                    "version": "0.2.0",
                    "source": f"git+{GIT}?rev={REV}#{REV}",
                },
            ],
        )

    def test_requires_one_nonempty_destination(self):
        for args in ((), ("",), ("first", "second")):
            with self.subTest(args=args):
                result = self.create(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage", result.stderr)
                self.assertEqual(list(self.directory.iterdir()), [])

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
                self.assertNotEqual(self.create(path).returncode, 0)
                self.assertEqual(list(folder.iterdir()), [file])
                self.assertEqual(file.read_text(), "keep me")
                self.assertEqual(list(empty.iterdir()), [])
                self.assertEqual(link.readlink(), folder)
                self.assertEqual(dangling.readlink(), missing)
                self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
