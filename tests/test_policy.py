# SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression checks for Pamlume's source distribution policy."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from tempfile import TemporaryDirectory
import unittest

from policy import check_policy
from run import toml_path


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
    def test_checker_arguments(self):
        for name, args, status in (
            ("policy.py", ["--help"], 0),
            ("policy.py", ["other-checkout"], 2),
            ("policy.py", ["--unknown"], 2),
            ("check_rustdoc.py", ["--help"], 0),
            ("check_rustdoc.py", [], 2),
            ("check_rustdoc.py", ["first.html", "second.html"], 2),
        ):
            with self.subTest(name=name, args=args):
                script = Path(__file__).with_name(name)
                result = subprocess.run([sys.executable, "-B", script, *args],
                                        text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertIn("usage:", result.stderr if status else result.stdout)

    def test_packaged_rustdoc_checker_does_not_need_the_starter_tree(self):
        checker = Path(__file__).with_name("check_rustdoc.py")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "tests/check_rustdoc.py"
            script.parent.mkdir()
            script.write_bytes(checker.read_bytes())
            page = root / "pamlume/index.html"
            page.parent.mkdir()

            def check_page():
                return subprocess.run([sys.executable, "-IB", script, page],
                                      text=True, capture_output=True, timeout=10)

            result = check_page()
            self.assertEqual(result.returncode, 1)
            self.assertIn("Cannot check", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            prefix = "https://github.com/archledger/pamlume/blob/" + "a" * 40 + "/"
            targets = ("docs/backends.md", "docs/releasing.md",
                       "starter/README.md#scripted-authentication-starter",
                       "starter/README.md#replay-a-pending-notice")
            for missing in (None, *targets):
                with self.subTest(missing=missing):
                    page.write_text("".join(f'<a href="{prefix}{link}">guide</a>'
                                            for link in targets if link != missing))
                    result = check_page()
                    self.assertEqual(result.returncode, int(missing is not None), result.stderr)
                    if missing:
                        self.assertIn(f"Missing pinned guides: {missing}", result.stderr)

            guides = "".join(f'<a href="{prefix}{link}">guide</a>' for link in targets)
            page.write_text(guides + '<a href="../pamlume/index.html#removed">same page</a>')
            result = check_page()
            self.assertEqual(result.returncode, 1)
            self.assertIn("#removed", result.stderr)

            links = ('<a href="#caf%C3%A9">forward</a><a href="index.html#impl%3CT%3E">literal</a>'
                     '<a href="https://example.org/#remote">external</a>')
            for anchor in ("café", "renamed"):
                page.write_text(guides + links + f'<h2 id="{anchor}"></h2><div id="impl%3CT%3E"></div>',
                                encoding="utf-8")
                result = check_page()
                self.assertEqual(result.returncode, int(anchor == "renamed"), result.stderr)
                if anchor == "renamed":
                    self.assertIn("#caf%C3%A9", result.stderr)

    def test_license_choice_and_included_texts(self):
        root = Path(__file__).resolve().parents[1]
        package = tomllib.loads((root / "Cargo.toml").read_text())["package"]
        self.assertEqual(package["license"], "MIT OR Apache-2.0")
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            self.assertIn("/" + name, package["include"])
            self.assertTrue((root / name).read_text().strip())

    def check_support(self, path, text):
        # Keep a single scoped statement wherever a reader first encounters support.
        target = "docs/support.md#v010"
        if path == "src/lib.rs":
            self.assertIn('#![doc = include_str!("../docs/support.md")]', text)
            target = "#v010"
            text = text.replace("//!", "")
        summary = (
            "Pamlume v0.1.0 has runtime evidence for four x86-64 glibc builds. "
            "Installation and hardware trials with Irlume cover only the Arch and Fedora families. "
            f"See the [support table]({target}) for exact versions and exclusions."
        )
        normalized = " ".join(text.replace("## Qualified and excluded environments", "").split())
        self.assertEqual(normalized.count(summary), 1, path)
        self.check_extra_claims(normalized.replace(summary, ""))

    def check_extra_claims(self, text):
        # Guard known forms of drift. Human review must still check the receipts.
        text = re.sub(r"\[([^\[\]\n]*)\]\(docs/qualification\.md\)", r"\1", text)
        self.assertNotRegex(" ".join(text.lower().split()),
                            r"\b(?:un)?qualifi\w*|\bproduction\b|\bisolated tests? only\b|"
                            r"\b(?:supports?|supported|tested|verified|validated|certified) "
                            r"(?:on |for )?(?:all |every |any |linux|musl|arm|aarch|debian|ubuntu)|"
                            r"\b(?:hardware|installation) (?:trials?|acceptance|support)\b|"
                            r"\b(?:debian|ubuntu)(?: testing| \d+(?:\.\d+)*)? "
                            r"(?:hardware|installation) passed\b")

    def check_table(self, text):
        self.assertIn("## v0.1.0", text)
        self.assertIn("Musl and Linux-PAM below 1.7.0 are outside this scope.", " ".join(text.split()))
        rows = [tuple(cell.strip(" `") for cell in line.strip("|").split("|"))
                for line in text.splitlines() if line.startswith("|")]
        self.assertEqual(rows[0], ("System", "Runtime PAM", "Runtime glibc",
                                   "Install PAM", "Hardware PAM"))
        self.assertCountEqual(rows[2:], [
            ("Arch Linux", "1.7.3-1", "2.44+r95+ga19add984c22-1", "1.7.3-1", "—"),
            ("CachyOS (Arch)", "—", "—", "—", "1.7.3-1.1"),
            ("Fedora 44", "1.7.2-2.fc44", "2.43-9.fc44.x86_64", "1.7.2-1.fc44", "1.7.2-2.fc44"),
            ("Debian testing", "1.7.0-8", "2.43-7", "—", "—"),
            ("Ubuntu 26.10", "1.7.0-5ubuntu4", "2.44-1ubuntu2.1", "—", "—"),
        ])
        self.check_extra_claims(text)

    def test_rejects_support_drift(self):
        root = Path(__file__).resolve().parents[1]
        readme = (root / "README.md").read_text()
        for claim in (
            "It has no production qualification.",
            "All Linux builds are qualified.",
            "Pamlume supports musl.",
            "Hardware trials passed on Debian.",
            "Debian installation passed.",
            "Ubuntu hardware passed.",
            "Debian testing installation passed.",
            "Ubuntu 26.10 hardware passed.",
        ):
            with self.subTest(claim=claim), self.assertRaises(AssertionError):
                self.check_support("README.md", readme + "\n" + claim)
        table = (root / "docs/support.md").read_text()
        with self.assertRaises(AssertionError):
            self.check_table(table.replace("2.43-7` | —", "2.43-7` | 1.7.0-8"))

    def test_accepts_scoped_support_wording(self):
        for claim in (
            "Debian testing and Ubuntu 26.10 contributed library sets only.",
            "Ubuntu 26.10 runtime checks passed.",
            "Fedora 44 installation passed.",
            "CachyOS hardware passed.",
        ):
            with self.subTest(claim=claim):
                self.check_extra_claims(claim)

    def test_guest_guide_link_keeps_its_label_under_review(self):
        self.check_extra_claims("See the [guest steps](docs/qualification.md).")
        with self.assertRaises(AssertionError):
            self.check_extra_claims("[All Linux builds are qualified](docs/qualification.md).")
        with self.assertRaises(AssertionError):
            self.check_extra_claims("Pamlume supports [musl](docs/qualification.md).")

    def test_support_claims_match(self):
        root = Path(__file__).resolve().parents[1]
        table = root / "docs/support.md"
        self.assertTrue(table.is_file())
        for path in ("README.md", "SECURITY.md", "src/lib.rs"):
            self.check_support(path, (root / path).read_text())
        self.check_table(table.read_text())

    def test_getting_started_pin(self):
        guide = Path(__file__).resolve().parents[1] / "docs/getting-started.md"
        self.assertTrue(guide.is_file())
        source, = re.findall(r"^```toml\n(.*?)^```$", guide.read_text(), re.M | re.S)
        manifest = tomllib.loads(source)
        self.assertEqual(set(manifest), {"package", "lib", "dependencies"})
        self.assertEqual(manifest["package"]["rust-version"], "1.88")
        self.assertIs(manifest["package"]["publish"], False)
        self.assertEqual(manifest["lib"], {"crate-type": ["cdylib"]})
        self.assertEqual(manifest["dependencies"], {"pamlume": {
            "git": "https://github.com/archledger/pamlume",
            "rev": "8982f74df8257ec09bfb69dad43fed0da1899627",
        }})

    def test_testing_guide_runs_as_a_downstream_test(self):
        root = Path(__file__).resolve().parents[1]
        guide = (root / "docs/testing.md").read_text()
        source, display, mixed = re.findall(r"^```rust,test_harness\n(.*?)^```$", guide, re.M | re.S)
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition), TemporaryDirectory() as tmp:
                project = Path(tmp)
                write(project, "Cargo.toml", f"""[workspace]
[package]
name = "consumer"
version = "0.1.0"
edition = "{edition}"
publish = false
[dependencies]
pamlume = {{ path = {toml_path(root)} }}
""")
                write(project, "tests/downstream.rs", "#![deny(warnings)]\n" + source)
                write(project, "tests/display.rs", "#![deny(warnings)]\n" + display)
                write(project, "tests/mixed.rs", "#![deny(warnings)]\n" + mixed)
                script = "tests/support/script.rs"
                write(project, script, (root / script).read_text())
                env = dict(os.environ, CARGO_HOME=str(project / "cargo-home"),
                           CARGO_TARGET_DIR=str(project / "target"), CARGO_TERM_COLOR="never")
                result = subprocess.run(
                    ["cargo", "test", "--offline", "--test", "downstream", "--test", "display", "--test", "mixed"],
                    cwd=project, env=env, text=True, capture_output=True, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertEqual(result.stdout.count("test result: ok. 1 passed; 0 failed; 0 ignored"), 3)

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
