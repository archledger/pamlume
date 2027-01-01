# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the starter modes without running Cargo or loading a module."""

import re
import subprocess
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import check_starter_pin as pin

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "starter/create.sh"
GIT = "https://github.com/archledger/pamlume"
MODES = ("--identity", "--scripted", "--client", "--password")
HELP = ("-h", "--help")
USAGE = f"Usage: sh {SCRIPT} [{'|'.join(MODES)}] NEW-DIRECTORY"


class StarterTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def create(self, *args):
        return subprocess.run(
            ["sh", SCRIPT, *args], cwd=self.directory, capture_output=True, text=True
        )


class ArgumentTests(StarterTestCase):
    def test_help_aliases_describe_starters_without_creating_a_project(self):
        short = self.create("-h")
        long = self.create("--help")
        for result in (short, long):
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(short.stdout, long.stdout)
        self.assertIn(USAGE, long.stdout)
        self.assertIn("starter/README.md", long.stdout)
        help_text = long.stdout.lower()
        self.assertRegex(help_text, r"(?<![\w-])-h\b")
        self.assertIn("--help", help_text)
        for mode, description in (
            ("default", "session"),
            ("--identity", "account.*session"),
            ("--scripted", "authentication"),
            ("--client", "binary"),
            ("--password", "phase"),
        ):
            self.assertRegex(help_text, rf"(?m)^ *{mode} +.*{description}")
        self.assertIn("example", help_text)
        self.assertIn("synthetic", help_text)
        self.assertRegex(help_text, r"never install.*load.*credentials")

    def test_requires_one_nonempty_destination(self):
        invalid = [(), ("",), ("first", "second"), ("--other", "demo")]
        for mode in MODES:
            invalid.extend([(mode,), (mode, ""), (mode, "demo", "extra"), ("demo", mode)])
            for other in MODES:
                invalid.extend([(mode, other), (mode, other, "demo")])

        for alias in HELP:
            for other in (*MODES, *HELP, "demo"):
                invalid.extend([(alias, other), (other, alias)])
            for mode in MODES:
                invalid.extend([(alias, mode, "demo"), (mode, alias, "demo")])

        for args in invalid:
            with self.subTest(args=args):
                result = self.create(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn(USAGE, result.stderr)
                self.assertEqual(result.stderr.count(str(SCRIPT)), 1)
                self.assertIn("--help", result.stderr)
                self.assertEqual(list(self.directory.iterdir()), [])

    def test_explicit_relative_mode_names_create_session_projects(self):
        for name in (*MODES, *HELP):
            with self.subTest(name=name):
                result = self.create(f"./{name}")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    (self.directory / name / "src/lib.rs").read_bytes(),
                    (ROOT / "starter/src/lib.rs").read_bytes(),
                )

    def test_unknown_flag_remains_a_destination(self):
        result = self.create("--other")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.directory / "--other/src/lib.rs").is_file())


class SessionStarterTests(StarterTestCase):
    edit_targets = ("decide", "maintenance")
    passed = 3
    flags = ()
    entry = "src/lib.rs"
    features = ()
    dev_features = ()
    package = "pam_session_demo"
    revision = pin.SHIPPED["session"]
    templates = ROOT / "starter"
    source = ROOT / "starter/src/lib.rs"

    def test_creates_standalone_project_from_another_directory(self):
        project = self.directory / "-starter demo"
        result = self.create(*self.flags, project.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            {str(path.relative_to(project)) for path in project.rglob("*")},
            {
                "README.md",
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
        for name in ("Cargo.toml", "Cargo.lock", "README.md"):
            self.assertEqual(
                (project / name).read_bytes(),
                (self.templates / f"{name}.in").read_bytes(),
            )

    def test_local_readme_guides_offline_checks(self):
        result = self.create(*self.flags, "demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        readme = (self.directory / "demo/README.md").read_text()
        self.assertIn("synthetic", readme.lower())
        if self.entry == "src/main.rs":
            commands = "cargo test --locked --offline && cargo run --quiet --locked --offline"
            guidance = (
                "Synthetic conversation passed.",
                "live PAM",
                "unexpected answers (first mismatch at answer 2, message 4)",
            )
        else:
            commands = "cargo test --lib --locked --offline && cargo build --locked --offline"
            guidance = ("Never install or load", "PAM policy")
        blocks = re.findall(r"^```sh\n(.*?)\n```$", readme, re.MULTILINE | re.DOTALL)
        self.assertEqual(blocks, ["cargo fetch --locked", commands])
        expected_result = f"`{self.passed} passed`"
        for item in (self.entry, *self.edit_targets, *guidance, "credentials", expected_result):
            with self.subTest(item=item):
                self.assertIn(item, readme)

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
        mode = self.flags[0][2:] if self.flags else "session"
        pin.check_files(project, mode, self.revision, "0.2.0")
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
    edit_targets = ("account_policy", "session_policy")
    flags = ("--identity",)
    package = "pam_identity_demo"
    revision = pin.SHIPPED["identity"]
    templates = ROOT / "starter/identity"
    source = ROOT / "tests/identity_policy.rs"


class ScriptedStarterTests(SessionStarterTests):
    edit_targets = (
        "authentication_status", "pending_notice_waits_for_each_resume",
        "`script.run`", "`script.run_step`", "source.info", "Expectation::Info",
    )
    passed = 7
    flags = ("--scripted",)
    package = "pam_scripted_demo"
    revision = pin.SHIPPED["scripted"]
    templates = ROOT / "starter/scripted"
    source = templates / "src/lib.rs"
    dev_features = ("test-support",)


class ClientStarterTests(SessionStarterTests):
    edit_targets = ("Demo::respond", "answers_only_prompts_in_order")
    passed = 17
    flags = ("--client",)
    package = "pam_client_demo"
    revision = pin.SHIPPED["client"]
    templates = ROOT / "starter/client"
    entry = "src/main.rs"
    source = templates / entry
    features = ("client",)
    dev_features = ("test-support",)


class PasswordStarterTests(SessionStarterTests):
    edit_targets = ("decide", "phase")
    passed = 4
    flags = ("--password",)
    package = "pam_password_demo"
    revision = pin.SHIPPED["password"]
    templates = ROOT / "starter/password"
    source = templates / "src/lib.rs"


class PinTests(StarterTestCase):
    def test_generated_and_repinned_files(self):
        project = self.directory / "demo"
        self.create("--scripted", project).check_returncode()
        manifest = project / "Cargo.toml"
        lock = project / "Cargo.lock"
        original = manifest.read_text()
        locked = lock.read_text()
        rev = ScriptedStarterTests.revision
        other = ClientStarterTests.revision
        repinned = original.replace(rev, other)
        updated = locked.replace(rev, other)
        alias = '\n[build-dependencies]\nx = { package = "pamlume", path = "." }'
        for case, toml, packages in (
            ("dev only", repinned.replace(other, rev, 1), locked),
            ("same version", repinned, updated),
            ("url", original.replace(GIT, GIT + ".git"), locked),
            ("missing dev", original.split("[dev-dependencies]")[0] + "[workspace]\n", locked),
            ("alias", original + alias, locked),
            ("target", original + '\n[target.unix.dependencies]\npamlume = "0.2"', locked),
            ("stale lock", original, updated),
            ("short", original.replace(rev, rev[:7]), locked),
            ("requested", original, locked.replace(rev, other, 1)),
            ("resolved", original, locked.replace("#" + rev, "#" + other)),
            ("version", original, locked.replace("0.2.0", "0.3.0")),
            ("duplicate", original, locked + '\n[[package]]\nname = "pamlume"'),
        ):
            with self.subTest(case=case):
                manifest.write_text(toml)
                lock.write_text(packages)
                with self.assertRaises(ValueError):
                    pin.check_files(project, "scripted", rev, "0.2.0")
        manifest.write_text(repinned)
        lock.write_text(updated)
        pin.check_files(project, "scripted", other, "0.2.0")
        with self.assertRaises(ValueError):
            pin.check_files(project, "scripted", other, "0.3.0")

    def test_metadata_identity(self):
        package = dict(name="pamlume", version="0.2.0", source="opaque", id="opaque id")
        pin.check_metadata([package], "opaque", "0.2.0")
        for packages in ([], [package, package], [dict(package, source="other")],
                         [dict(package, version="0.3.0")], [dict(package, source=None)]):
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                pin.check_metadata(packages, "opaque", "0.2.0")


class CompatibilityTableTests(unittest.TestCase):
    starters = (
        (SessionStarterTests, "Session", "session-starter", "session arguments"),
        (IdentityStarterTests, "Account and session", "account-and-session-starter", "requesting_user"),
        (ScriptedStarterTests, "Authentication", "scripted-authentication-starter", "Script::from_expectations"),
        (PasswordStarterTests, "Password", "password-phase-starter", "PasswordFlags::phase"),
        (ClientStarterTests, "Client", "client-starter", "client::assert_auth_reply"),
    )

    def compatibility_section(self, readme):
        section = re.search(r"^## Starter compatibility\n(.*?)(?=^## |\Z)", readme, re.M | re.S)
        self.assertIsNotNone(section, "missing starter compatibility section")
        return section

    def assert_compatibility_table(self, readme):
        section = self.compatibility_section(readme).group(1)
        blocks = re.findall(r"(?:^\|[^\n]*(?:\n|$))+", section, re.MULTILINE)
        self.assertEqual(len(blocks), 1, "expected one contiguous compatibility table")
        rows = blocks[0].splitlines()
        self.assertEqual(len(rows), 2 + len(self.starters))
        self.assertRegex(rows[1], r"^(?:\| *:?-{3,}:? *){6}\|$")

        def cells(row):
            return [cell.strip() for cell in row.removeprefix("|").removesuffix("|").split("|")]

        header = cells(rows[0])
        self.assertEqual(header, [
            "Generator mode", "Library revision", "Library license",
            "Normal build", "Tests", "Required capability",
        ])
        headings = {line.lower().replace(" ", "-") for line in re.findall(r"^## (.+)$", readme, re.M)}
        expected = []
        for starter, name, anchor, capability in self.starters:
            self.assertIn(anchor, headings)
            mode = f"`{starter.flags[0]}`" if starter.flags else "default"
            rev = starter.revision
            build = ", ".join(f"`{f}`" for f in starter.features) or "none"
            tests = ", ".join(f"`{f}`" for f in (*starter.features, *starter.dev_features)) or "none"
            expected.append([
                f"[{name} ({mode})](#{anchor})",
                f"[{rev[:7]}]({GIT}/tree/{rev})",
                "[MIT OR Apache-2.0](../README.md#license)",
                build, tests, f"`{capability}`" if starter.flags else capability,
            ])
        actual = [cells(row) for row in rows[2:]]
        self.assertCountEqual(actual, expected)

    def test_documented_compatibility(self):
        self.assert_compatibility_table((ROOT / "starter/README.md").read_text())

    def test_rustdoc_walkthrough_headings(self):
        headings = (ROOT / "starter/README.md").read_text(encoding="utf-8").splitlines()
        self.assertIn("## Scripted authentication starter", headings)
        self.assertIn("### Replay a pending notice", headings)

    def test_broken_table_fails(self):
        readme = (ROOT / "starter/README.md").read_text()
        section = self.compatibility_section(readme)
        delimiter = re.search(r"^\|[^\n]*\n(\|[^\n]*)$", section.group(1), re.M)
        self.assertIsNotNone(delimiter, "missing table header or delimiter")
        start = section.start(1) + delimiter.start(1)
        end = section.start(1) + delimiter.end(1)
        line = readme[start:end]
        for replacement in (line.rsplit("|", 2)[0] + "|", line + "\n"):
            with self.subTest(replacement=replacement):
                self.assertNotEqual(replacement, line)
                with self.assertRaises(AssertionError):
                    self.assert_compatibility_table(readme[:start] + replacement + readme[end:])

    def test_broken_walkthrough_fails(self):
        readme = (ROOT / "starter/README.md").read_text()
        changed, count = re.subn(r"^## Session starter$", "## Session example", readme, flags=re.M)
        self.assertEqual(count, 1, "expected one session walkthrough heading")
        with self.assertRaises(AssertionError):
            self.assert_compatibility_table(changed)

    def test_swapped_library_targets_fail(self):
        readme = (ROOT / "starter/README.md").read_text()
        section = self.compatibility_section(readme)
        body = section.group(1)
        first = f"[{SessionStarterTests.revision[:7]}]({GIT}/tree/{SessionStarterTests.revision})"
        second = f"[{IdentityStarterTests.revision[:7]}]({GIT}/tree/{IdentityStarterTests.revision})"
        self.assertEqual(body.count(first), 1, "expected one session pin")
        self.assertEqual(body.count(second), 1, "expected one identity pin")
        swapped = body.replace(first, "SWAP").replace(second, first).replace("SWAP", second)
        with self.assertRaises(AssertionError):
            self.assert_compatibility_table(readme[:section.start(1)] + swapped + readme[section.end(1):])


if __name__ == "__main__":
    unittest.main()
