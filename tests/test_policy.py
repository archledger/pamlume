# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression checks for Pamlume's source distribution policy."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from policy import check_policy


MANIFEST = '''[package]
name = "pamlume"
version = "0.1.0"
edition = "2021"
publish = false
'''
LOCK = '''version = 4

[[package]]
name = "pamlume"
version = "0.1.0"
'''
WORKFLOW = '''name: CI
on: pull_request
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      # Release tooling must never run cargo publish here.
      - run: cargo package --locked --offline --no-verify
'''


def write(root: Path, name: str, contents: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def make_checkout(tmp: str) -> Path:
    root = Path(tmp) / "checkout"
    write(root, "Cargo.toml", MANIFEST)
    write(root, "Cargo.lock", LOCK)
    write(root, ".github/workflows/ci.yml", WORKFLOW)
    subprocess.run(["git", "init", "--quiet"], cwd=root, check=True)
    subprocess.run(["git", "add", "--all"], cwd=root, check=True)
    return root


class PolicyTests(unittest.TestCase):
    def test_rejects_policy_drift(self) -> None:
        cases = (
            ("optional", "Cargo.toml", MANIFEST +
             '\n[dependencies]\nextra = { version = "1", optional = true }\n',
             "Cargo.toml: dependencies"),
            ("build", "Cargo.toml", MANIFEST + '\n[build-dependencies]\nextra = "1"\n',
             "Cargo.toml: build-dependencies"),
            ("dev", "Cargo.toml", MANIFEST + '\n[dev-dependencies]\nextra = "1"\n',
             "Cargo.toml: dev-dependencies"),
            ("legacy dev", "Cargo.toml", MANIFEST + '\n[dev_dependencies]\nextra = "1"\n',
             "Cargo.toml: dev_dependencies"),
            ("path", "Cargo.toml", MANIFEST + '\n[dependencies]\nextra = { path = "../extra" }\n',
             "Cargo.toml: dependencies"),
            ("git", "Cargo.toml", MANIFEST +
             '\n[dependencies]\nextra = { git = "https://example.invalid/extra" }\n',
             "Cargo.toml: dependencies"),
            ("workspace", "Cargo.toml", MANIFEST + '\n[workspace.dependencies]\nextra = "1"\n',
             "Cargo.toml: workspace.dependencies"),
            ("workspace target", "Cargo.toml", MANIFEST +
             '\n[workspace.target.\'cfg(target_os = "none")\'.dependencies]\nextra = "1"\n',
             "Cargo.toml: workspace.target"),
            ("workspace members", "Cargo.toml", MANIFEST + '\n[workspace]\nmembers = ["../*"]\n',
             "Cargo.toml: workspace.members"),
            ("workspace inheritance", "Cargo.toml", MANIFEST + 'workspace = ".."\n',
             "Cargo.toml: package.workspace"),
            ("inactive target", "Cargo.toml", MANIFEST +
             '\n[target.\'cfg(target_os = "none")\'.dependencies]\nextra = "1"\n',
             "Cargo.toml: target.cfg(target_os = \"none\").dependencies"),
            ("inactive build dependency", "Cargo.toml", MANIFEST +
             '\n[target.\'cfg(target_os = "none")\'.build_dependencies]\nextra = "1"\n',
             "Cargo.toml: target.cfg(target_os = \"none\").build_dependencies"),
            ("patch", "Cargo.toml", MANIFEST + '\n[patch.crates-io]\nextra = { path = "../extra" }\n',
             "Cargo.toml: patch"),
            ("replace", "Cargo.toml", MANIFEST + '\n[replace]\n"extra:1.0.0" = { path = "../extra" }\n',
             "Cargo.toml: replace"),
            ("another manifest", "nested/Cargo.toml", MANIFEST,
             "nested/Cargo.toml: additional manifest"),
            ("nested dependencies", "nested/Cargo.toml", MANIFEST + '\n[dependencies]\nextra = "1"\n',
             "nested/Cargo.toml: dependencies"),
            ("build script", "build.rs", "fn main() {}\n", "Cargo.toml: implicit build script"),
            ("explicit build script", "Cargo.toml", MANIFEST + 'build = "custom.rs"\n',
             "Cargo.toml: package.build"),
            ("extra lock entry", "Cargo.lock", LOCK + '\n[[package]]\nname = "extra"\nversion = "1.0.0"\n',
             "Cargo.lock: expected only"),
            ("lock source", "Cargo.lock", LOCK + 'source = "registry+https://example.invalid"\n',
             "Cargo.lock: expected only"),
            ("unused lock patch", "Cargo.lock", LOCK + '\n[[patch.unused]]\nname = "extra"\nversion = "1.0.0"\n',
             "Cargo.lock: expected only"),
            ("malformed lock patch", "Cargo.lock", "patch = false\n" + LOCK,
             "Cargo.lock: expected only"),
            ("malformed lock version", "Cargo.lock", LOCK.replace("version = 4", 'version = "4"'),
             "Cargo.lock: expected only"),
            ("lost publish=false", "Cargo.toml", MANIFEST.replace("publish = false\n", ""),
             "Cargo.toml: package.publish"),
            ("publish allowlist", "Cargo.toml", MANIFEST.replace("publish = false", "publish = []"),
             "Cargo.toml: package.publish"),
            ("malformed TOML", "Cargo.toml", MANIFEST + "[\n", "Cargo.toml: cannot read TOML"),
            ("publish workflow", ".github/workflows/ci.yml", WORKFLOW + '      - run: cargo publish\n',
             ".github/workflows/ci.yml: registry publishing"),
            ("publish action", ".github/workflows/release.yaml", WORKFLOW +
             '      - uses: katyo/publish-crates@0000000000000000000000000000000000000000\n',
             ".github/workflows/release.yaml: registry publishing"),
        )
        for label, name, modified, reason in cases:
            with self.subTest(case=label), TemporaryDirectory() as tmp:
                root = make_checkout(tmp)
                write(Path(tmp), "downstream/Cargo.toml", MANIFEST +
                      '\n[dependencies]\npamlume = { path = "../checkout" }\n')
                self.assertEqual(check_policy(root), [])

                write(root, name, modified)
                subprocess.run(["git", "add", "--", name], cwd=root, check=True)
                errors = check_policy(root)
                self.assertTrue(any(error.startswith(reason) for error in errors), errors)

    def test_rejects_cargo_config_overrides(self) -> None:
        cases = (
            ("patch", '[patch.crates-io]\nextra = { path = "../extra" }\n'),
            ("paths", 'paths = ["../extra"]\n'),
            ("include", 'include = ["overrides.toml"]\n'),
        )
        for name in (".cargo/config.toml", ".cargo/config"):
            for key, modified in cases:
                with self.subTest(name=name, key=key), TemporaryDirectory() as tmp:
                    root = make_checkout(tmp)
                    write(root, name, '[build]\njobs = 1\n')
                    subprocess.run(["git", "add", "--", name], cwd=root, check=True)
                    self.assertEqual(check_policy(root), [])

                    write(root, name, modified)
                    errors = check_policy(root)
                    self.assertTrue(any(error.startswith(f"{name}: {key}") for error in errors), errors)

    def test_rejects_cyclic_policy_paths(self) -> None:
        for name in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml", ".cargo/config",
                     ".github/workflows/ci.yml", ".cargo"):
            with self.subTest(name=name), TemporaryDirectory() as tmp:
                root = make_checkout(tmp)
                self.assertEqual(check_policy(root), [])
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.unlink(missing_ok=True)
                path.symlink_to(path.name)
                subprocess.run(["git", "add", "--", name], cwd=root, check=True)

                errors = check_policy(root)
                self.assertIn(f"{name}: symbolic links are forbidden", errors)

    def test_rejects_cyclic_parent_directory(self) -> None:
        with TemporaryDirectory() as tmp:
            root = make_checkout(tmp)
            self.assertEqual(check_policy(root), [])
            parent = root / ".github"
            parent.rename(root / "previous-workflows")
            parent.symlink_to(parent.name, target_is_directory=True)

            errors = check_policy(root)
            self.assertTrue(any(error.startswith(".github/workflows/ci.yml: cannot resolve path")
                                for error in errors), errors)
