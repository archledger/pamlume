# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline feature contracts for downstream consumers."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_starter_features
import check_starter_walkthrough as walkthrough
import run
from client import verify_features, workspace


ROOT = Path(__file__).resolve().parents[1]


class FeatureTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.project = Path(scratch.name)
        (self.project / "src").mkdir()
        self.lib = self.project / "src/lib.rs"
        self.lib.touch()

    def manifest(self, edition, options="", dev=False):
        dependency = f'package = "pamlume", path = {run.toml_path(ROOT)}'
        manifest = f"""[workspace]
[package]
name = "consumer"
version = "0.1.0"
edition = "{edition}"
publish = false
[dependencies]
fixture = {{ {dependency}{options} }}
"""
        if dev:
            manifest += f'[dev-dependencies]\nfixture = {{ {dependency}, features = ["test-support"] }}\n'
        (self.project / "Cargo.toml").write_text(manifest, encoding="utf-8")

    def cargo(self, *args, status=0):
        result = subprocess.run(
            ["cargo", *args, "--offline"], cwd=self.project, timeout=60, text=True,
            capture_output=True, env=dict(os.environ, CARGO_HOME=str(self.project / "cargo"),
                                          CARGO_TARGET_DIR=str(self.project / "target")),
        )
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        return result.stdout

    def test_dependency_path_round_trip(self):
        root = self.project / 'space "quote" \\ 🦊\x7f'
        with patch.object(sys.modules[__name__], "ROOT", root):
            self.manifest("2024", dev=True)
        with (self.project / "Cargo.toml").open("rb") as file:
            manifest = tomllib.load(file)
        for table in ("dependencies", "dev-dependencies"):
            self.assertEqual(manifest[table]["fixture"]["path"], str(root))

    def test_downstream_test_named_pamlume(self):
        self.manifest("2021")
        integration = self.project / "tests/pamlume.rs"
        integration.parent.mkdir()
        integration.touch()
        metadata = json.loads(self.cargo("metadata", "--format-version=1"))
        package, = [p for p in metadata["packages"] if p["name"] == "pamlume"]
        for flags in ([], ["--release"]):
            with self.subTest(flags=flags):
                output = self.cargo("check", "--tests", "--message-format=json", *flags)
                messages = [json.loads(line) for line in StringIO(output)]
                targets = [m["target"]["src_path"] for m in messages if m["reason"] == "compiler-artifact"]
                self.assertIn(str(integration.resolve()), targets)
                verify_features(messages, [], package)

    def test_standalone_checker(self):
        self.manifest("2021", dev=True)
        self.cargo("generate-lockfile")
        checker = shutil.copy(ROOT / "tests/check_starter_features.py", self.project)
        for mode, status, diagnostic in (
            ("scripted", 0, "rebuild: pamlume features: (none)"),
            ("session", 1, "test: expected pamlume features (none), found test-support"),
        ):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    [sys.executable, "-I", "-B", checker, mode], cwd=self.project,
                    timeout=60, text=True, capture_output=True,
                    env=dict(os.environ, CARGO_HOME=str(self.project / "cargo"),
                             CARGO_TARGET_DIR=str(self.project / "target")),
                )
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertIn(diagnostic, result.stderr if status else result.stdout)

    def test_dev_feature_in_both_editions(self):
        guide = (ROOT / "docs/testing.md").read_text()
        example, display, mixed = re.findall(r"^```rust,test_harness\n(.*?)^```$", guide, re.M | re.S)
        feature = guide.split("### Use the development feature\n", 1)[1].split("\n### ", 1)[0]
        imports, = re.findall(r"^```text\n(.*?)^```$", feature, re.M | re.S)
        sources = {}
        for target, source in (("downstream", example), ("display", display), ("mixed", mixed)):
            _, body = source.split("\n}\n", 1)
            sources[target] = imports + body
        self.check_dev_features(sources)

    def test_script_panics_point_to_consumer_calls(self):
        self.manifest("2021", dev=True)
        source = """
use fixture::{DisplaySink, UserSource, MessageOutcome::Accepted, test_support::{Script, Step}};
use fixture::{Message::{Info, Error}, test_support::assert_messages};
#[test] fn count() { assert_messages(&[], &[Info(c"a")]); } // count
#[test] fn message_style() { assert_messages(&[Error(c"a")], &[Info(c"a")]); } // message_style
#[test] fn message_text() { assert_messages(&[Info(c"a")], &[Info(c"b")]); } // message_text
fn notice() -> Step { Step::Info(Ok(Accepted)) }
fn one() -> Script { Script::new([notice()]).with_step_numbers() }

#[test] fn unfinished() { one().finish(); } // unfinished
#[test] fn returned() { one().run(|_| ()); } // returned
#[test] fn skipped() { one().run_step(|_| ()); } // skipped
#[test] fn extra() { let _ = Script::new([]).info(c"notice"); } // extra
#[test] fn user() { let _ = one().acquire_user(None); } // user
#[test] fn style() { let _ = one().error(c"notice"); } // style
#[test] fn text() {
    let mut script = Script::new_with_display_text([notice()], [c"expected"]);
    let _ = script.info(c"other"); // text
}
#[test] fn missing_text() {
    let _ = Script::new_with_display_text([notice()], []); // missing_text
}
#[test] fn extra_text() {
    let _ = Script::new_with_display_text([], [c"extra"]); // extra_text
}
fn policy(sink: &mut impl DisplaySink) {
    let _ = sink.error(c"notice"); // generic
}
#[test] fn generic() { one().run(policy); }
"""
        self.lib.write_text(source)
        with patch.dict(os.environ, RUST_TEST_NOCAPTURE="0"):
            output = self.cargo("test", "--lib", status=101)
        sites = {code.split(" // ")[1]: line for line, code in enumerate(source.splitlines(), 1)
                 if " // " in code}
        self.assertEqual(len(sites), 13)
        for name, line in sites.items():
            with self.subTest(case=name):
                self.assertRegex(output, rf"'{name}'.*panicked at src/lib\.rs:{line}:")

    def test_client_reply_in_both_editions(self):
        guide = (ROOT / "docs/client-consumer.md").read_text()
        examples = re.findall(r"^```rust,test_harness\n(.*?)^```$", guide, re.M | re.S)
        self.assertEqual(len(examples), 1)
        self.check_dev_features({"reply": examples[0]}, client=True)

    def check_dev_features(self, sources, client=False):
        tests = self.project / "tests"
        tests.mkdir()
        test = ["test"]
        for target, source in sources.items():
            renamed = source.replace("use pamlume::", "use fixture::")
            (tests / f"{target}.rs").write_text("#![deny(warnings)]\n" + renamed)
            test.extend(["--test", target])
        options = ', features = ["client"]' if client else ""
        normal = ["client"] if client else []
        for edition in ("2021", "2024"):
            with self.subTest(edition=edition):
                self.manifest(edition, options, dev=True)
                metadata = json.loads(self.cargo("metadata", "--format-version=1"))
                package, = [p for p in metadata["packages"] if p["name"] == "pamlume"]
                self.assertEqual(package["features"], {"client": [], "test-support": []})
                for command, expected in ((["build", "--lib"], normal),
                                          (test, normal + ["test-support"]),
                                          (["build", "--lib"], normal)):
                    output = self.cargo(*command, "--message-format=json")
                    messages = [json.loads(line) for line in StringIO(output) if line.startswith("{")]
                    verify_features(messages, expected, package)
                    if command == test:
                        self.assertEqual(output.count("test result: ok. 1 passed; 0 failed; 0 ignored"), len(sources))

    def test_import_requires_its_own_feature(self):
        for options, module in (("", "test_support"),
                                (", default-features = false", "test_support"),
                                (', features = ["client"]', "test_support"),
                                (', features = ["client"]', "client::assert_auth_reply"),
                                (', features = ["test-support"]', "client")):
            with self.subTest(options=options, module=module):
                self.manifest("2021", options)
                self.lib.write_text(f"pub use fixture::{module};\n")
                output = self.cargo("check", "--lib", "--message-format=json", status=101)
                messages = [json.loads(line) for line in StringIO(output)]
                error, = [m for m in messages if m["reason"] == "compiler-message"
                          and m["message"]["level"] == "error"]
                self.assertEqual(error["target"]["name"], "consumer")
                self.assertEqual(error["message"]["code"]["code"], "E0432")
                self.assertIn(f"fixture::{module}", error["message"]["message"])


class PortabilityTests(unittest.TestCase):
    def test_client_link_arguments(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            observer = project / 'a {"quoted"} \\ 🦊' / "observer.o"
            workspace(project, "a" * 40, "0.1.0", [str(observer), "-lpam"])
            for edition in ("2021", "2024"):
                with self.subTest(edition=edition):
                    app = project / f"app{edition}"
                    self.assertEqual((app / "link-args.txt").read_text(encoding="utf-8"),
                                     f"{observer}\n-lpam")
                    subprocess.run(
                        ["rustc", "--edition", edition, "--emit=metadata", "build.rs"],
                        cwd=app, check=True, timeout=60,
                    )

    def test_rejects_multiline_link_arguments(self):
        for separator in ("\r", "\n"):
            with self.subTest(separator=separator), TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    workspace(Path(tmp), "a" * 40, "0.1.0",
                              [f"observer.o{separator}cargo::rustc-link-arg=extra"])

    @patch.dict(os.environ, CARGO_TERM_COLOR="always", CARGO_TERM_VERBOSE="true", RUST_TEST_NOCAPTURE="1")
    def test_walkthrough_scans_test_output_but_allows_cargo_paths(self):
        for test, name, count, secret in (
            (walkthrough.CLIENT_TEST, "client", 17, "fox"),
            (walkthrough.SCRIPTED_TEST, "scripted", 1, walkthrough.NOTICE),
        ):
            project = Path("/scratch/den") / secret / "demo"
            progress = f"   Compiling pam_{name}_demo v0.1.0 ({project})\n"
            source = "main" if name == "client" else "lib"
            stderr = progress + f"     Running unittests src/{source}.rs ({project}/target/debug/deps/demo)\n"
            stdout = f"test {test} ... ok\ntest result: ok. {count} passed; 0 failed;\n"
            for out, err in (("", ""), (secret, ""), ("", secret), (progress, ""), ("", progress),
                             ("", str(project))):
                result = subprocess.CompletedProcess([], 0, stdout + out, stderr + err)
                with (self.subTest(test=test, out=out, err=err),
                      patch("subprocess.run", return_value=result) as cargo):
                    if out or err:
                        with self.assertRaisesRegex(SystemExit, "exposed"):
                            walkthrough.check(project, test, "baseline")
                    else:
                        with redirect_stdout(StringIO()):
                            walkthrough.check(project, test, "baseline")
                        command = cargo.call_args.args[0]
                        options = command[:command.index("--")] if "--" in command else command
                        self.assertIn("--color=never", options)
                        env = cargo.call_args.kwargs["env"]
                        self.assertEqual(env["CARGO_TERM_VERBOSE"], "false")
                        self.assertEqual(env["RUST_TEST_NOCAPTURE"], "0")

            result = subprocess.CompletedProcess([], 0, stdout, progress)
            with patch("subprocess.run", return_value=result), self.assertRaisesRegex(SystemExit, "exposed"):
                walkthrough.check(project, test, "missing Cargo boundary")


class StarterTests(unittest.TestCase):
    def setUp(self):
        metadata = {"packages": [{"name": "pamlume", "id": "pinned"}]}
        self.metadata = subprocess.CompletedProcess([], 0, json.dumps(metadata))
        self.normal = {"reason": "compiler-artifact", "target": {"name": "pamlume", "kind": ["lib"]},
                       "package_id": "pinned", "features": ["client"], "fresh": True}
        self.dev = dict(self.normal, features=["client", "test-support"])
        self.done = {"reason": "build-finished", "success": True}
        self.build = self.result(self.normal, self.done)
        self.test = self.result(self.dev, self.done, output="synthetic test output\n")

        self.no_features = self.result(dict(self.normal, features=[]), self.done)
        self.scripted_test = self.result(dict(self.normal, features=["test-support"]), self.done)

    def result(self, *messages, output="", status=0):
        stdout = "".join(json.dumps(message, ensure_ascii=False) + "\n" for message in messages) + output
        return subprocess.CompletedProcess([], status, stdout)

    def check(self, build, test, rebuild, mode="client", shipped=False):
        self.output = StringIO()
        argv = ["checker", mode] + (["--shipped"] if shipped else [])
        with patch("sys.argv", argv), patch(
            "subprocess.run", side_effect=[self.metadata, build, test, rebuild]
        ) as run:
            with redirect_stdout(self.output):
                check_starter_features.main()
        flags = ["--locked", "--offline"]
        output = "--message-format=json-render-diagnostics"
        test_command = ["cargo", "test", *flags, output]
        if mode in ("session", "identity", "scripted", "password"):
            test_command.append("--lib")
            if shipped:
                test_command.extend(["--", "--color=never"])
        self.assertEqual([call.args[0] for call in run.call_args_list], [
            ["cargo", "metadata", *flags, "--format-version=1"],
            ["cargo", "build", *flags, output],
            test_command,
            ["cargo", "build", *flags, output],
        ])

    def test_rejects_unknown_mode(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
            self.check(self.build, self.test, self.build, mode="unknown")
        self.assertEqual(error.exception.code, 2)

    def test_modules_without_features(self):
        for mode in ("session", "identity", "password"):
            with self.subTest(mode=mode):
                self.check(self.no_features, self.no_features, self.no_features, mode=mode)

    def test_modules_reject_extra_features_in_each_phase(self):
        for mode in ("session", "identity", "password"):
            for index, phase in enumerate(("initial build", "test", "rebuild")):
                phases = [self.no_features] * 3
                phases[index] = self.scripted_test
                with self.subTest(mode=mode, phase=phase), self.assertRaisesRegex(SystemExit, "^" + phase):
                    self.check(*phases, mode=mode)

    def test_scripted_features(self):
        self.check(self.no_features, self.scripted_test, self.no_features, mode="scripted")
        self.assertIn("initial build: pamlume features: (none)\n", self.output.getvalue())
        self.assertIn("test: pamlume features: test-support\n", self.output.getvalue())
        self.assertIn("rebuild: pamlume features: (none)\n", self.output.getvalue())

    def test_scripted_rejects_leaks_and_missing_test_support(self):
        for phase, build, test, rebuild in (
            ("initial build", self.scripted_test, self.scripted_test, self.no_features),
            ("initial build", self.build, self.scripted_test, self.no_features),
            ("test", self.no_features, self.no_features, self.no_features),
            ("test", self.no_features, self.test, self.no_features),
            ("rebuild", self.no_features, self.scripted_test, self.scripted_test),
            ("rebuild", self.no_features, self.scripted_test, self.build),
        ):
            with self.subTest(phase=phase), self.assertRaisesRegex(SystemExit, "^" + phase):
                self.check(build, test, rebuild, mode="scripted")

    def test_cached_rebuild_and_visible_output(self):
        self.check(self.build, self.test, self.build)
        self.assertIn("synthetic test output", self.output.getvalue())
        self.assertIn("initial build: pamlume features: client\n", self.output.getvalue())
        self.assertIn("test: pamlume features: client, test-support\n", self.output.getvalue())
        self.assertIn("rebuild: pamlume features: client\n", self.output.getvalue())

    def test_unicode_separators_inside_cargo_records_and_test_output(self):
        path = "line\u2028paragraph\u2029next\u0085end"
        build = self.result(dict(self.normal, filenames=[path]), self.done)
        self.check(build, self.result(self.dev, self.done, output=path + "\n"), build)
        self.assertIn(path + "\n", self.output.getvalue())

    def test_only_test_output_after_build_finished_is_opaque(self):
        output = '{"reason":"build-finished","success":false}\n{not JSON\n'
        test = self.result(self.dev, self.done, output=output)
        self.check(self.build, test, self.build)
        self.assertIn(output, self.output.getvalue())

    def test_feature_mismatch_preserves_test_output_before_summary_check(self):
        output = '{"reason":"build-finished","success":false}\n{not JSON\n'
        test = self.result(dict(self.normal, features=[]), self.done, output=output)
        with self.assertRaises(SystemExit) as error:
            self.check(self.no_features, test, self.no_features, "scripted", shipped=True)
        self.assertEqual(str(error.exception), "test: expected pamlume features test-support, found (none)")
        self.assertIn(output, self.output.getvalue())

    def test_malformed_compiler_output_is_rejected(self):
        for index, phase in enumerate(("initial build", "test", "rebuild")):
            phases = [self.build, self.test, self.build]
            phases[index] = self.result(self.normal, self.done, output="{broken\n")
            if phase == "test":
                phases[index].stdout = "{broken\n" + self.test.stdout
            with self.subTest(phase=phase), self.assertRaisesRegex(SystemExit, "^" + phase):
                self.check(*phases)

    def test_shipped_module_counts(self):
        for mode, count in (("session", 3), ("identity", 3), ("scripted", 7), ("password", 4)):
            with self.subTest(mode=mode):
                features = ["test-support"] if mode == "scripted" else []
                summary = (f"test result: ok. {count} passed; 0 failed; 0 ignored; "
                           "0 measured; 0 filtered out; finished in 0.00s\n")
                test = self.result(dict(self.normal, features=features), self.done, output=summary)
                self.check(self.no_features, test, self.no_features, mode, shipped=True)
                self.assertIn(summary, self.output.getvalue())

    def test_only_shipped_modules_require_one_matching_summary(self):
        summary = "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        for output in ("", summary * 2, summary.replace("3 passed", "13 passed"),
                       summary.replace("0 ignored", "1 ignored")):
            with self.subTest(output=output):
                test = self.result(dict(self.normal, features=[]), self.done, output=output)
                self.check(self.no_features, test, self.no_features, "session")
                with self.assertRaisesRegex(SystemExit, "^test: expected.*3 passed"):
                    self.check(self.no_features, test, self.no_features, "session", shipped=True)

    def test_features_in_each_phase(self):
        for phase, build, test, rebuild in (
            ("initial build", self.test, self.test, self.build),
            ("test", self.build, self.build, self.build),
            ("rebuild", self.build, self.test, self.test),
        ):
            with self.subTest(phase=phase), self.assertRaisesRegex(SystemExit, phase):
                self.check(build, test, rebuild)

    def test_feature_difference_shows_empty_and_sorted_lists(self):
        for features, found in (([], "(none)"), (["test-support", "client", "client"],
                                                 "client, client, test-support")):
            with self.subTest(features=features), self.assertRaises(SystemExit) as error:
                self.check(self.build, self.result(dict(self.dev, features=features), self.done), self.build)
            self.assertEqual(str(error.exception), f"test: expected pamlume features client, test-support, found {found}")

    def test_artifact_count_in_each_phase(self):
        for index, phase in enumerate(("initial build", "test", "rebuild")):
            for count in (0, 2):
                phases = [self.build, self.test, self.build]
                phases[index] = self.result(*([self.normal] * count), self.done)
                with self.subTest(phase=phase, count=count), self.assertRaises(SystemExit) as error:
                    self.check(*phases)
                self.assertEqual(str(error.exception), f"{phase}: expected one pamlume artifact, found {count}")

    def test_only_a_library_can_satisfy_the_dependency(self):
        test = dict(self.normal, target={"name": "pamlume", "kind": ["test"]})
        other = dict(self.normal, package_id="other")
        for artifacts in ([test], [self.normal, other], [other, dict(test, package_id="consumer")]):
            with self.subTest(artifacts=artifacts), self.assertRaises(ValueError):
                verify_features([*artifacts, self.done], ["client"], {"id": "pinned"})

    def test_wrong_revision_precedes_feature_mismatch(self):
        artifact = dict(self.normal, package_id="other", features=[])
        with self.assertRaises(SystemExit) as error:
            self.check(self.result(artifact, self.done), self.test, self.build)
        self.assertEqual(str(error.exception), "initial build: wrong package revision")

    def test_rejects_malformed_features(self):
        for features in ("", {}, {"client": 1}, None, [1], [""], ["bad\nname"]):
            with self.subTest(features=features), self.assertRaisesRegex(ValueError, "^invalid pamlume features$"):
                verify_features([dict(self.normal, features=features), self.done],
                                ["client"] if features == {"client": 1} else [], {"id": "pinned"})

    def test_requires_unique_package(self):
        package = {"name": "pamlume", "id": "pinned"}
        for packages in ([], [package, dict(package, id="other")]):
            self.metadata.stdout = json.dumps({"packages": packages})
            with self.subTest(packages=packages), self.assertRaisesRegex(SystemExit, "metadata"):
                self.check(self.build, self.test, self.build)

    def test_requires_one_matching_artifact_and_completed_build(self):
        for messages in ((self.done,), (self.normal, self.normal, self.done),
                         (dict(self.normal, package_id="other"), self.done),
                         (self.normal,), (self.normal, dict(self.done, success=False)),
                         (self.done, self.normal)):
            with self.subTest(messages=messages), self.assertRaisesRegex(SystemExit, "initial build"):
                self.check(self.result(*messages), self.test, self.build)

    def test_failed_test_process_even_after_successful_compile(self):
        for messages in ((), (self.dev, self.done)):
            failure = self.result(*messages, status=101, output="failed assertion\n")
            with self.subTest(messages=messages), self.assertRaisesRegex(SystemExit, "test.*101"):
                self.check(self.build, failure, self.build)
            self.assertIn("failed assertion", self.output.getvalue())
