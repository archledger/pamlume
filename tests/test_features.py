# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline feature contracts for downstream consumers."""

import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest

from client import verify_features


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
        dependency = f'package = "pamlume", path = {json.dumps(str(ROOT))}'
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
        (self.project / "Cargo.toml").write_text(manifest)

    def cargo(self, *args, status=0):
        result = subprocess.run(
            ["cargo", *args, "--offline"], cwd=self.project, timeout=60, text=True,
            capture_output=True, env=dict(os.environ, CARGO_HOME=str(self.project / "cargo"),
                                          CARGO_TARGET_DIR=str(self.project / "target")),
        )
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        return result.stdout

    def test_dev_feature_in_both_editions(self):
        guide = (ROOT / "docs/testing.md").read_text()
        example, display = re.findall(r"^```rust,test_harness\n(.*?)^```$", guide, re.M | re.S)
        feature = guide.split("### Use the development feature\n", 1)[1].split("\n### ", 1)[0]
        imports, = re.findall(r"^```text\n(.*?)^```$", feature, re.M | re.S)
        sources = {}
        for target, source in (("downstream", example), ("display", display)):
            _, body = source.split("\n}\n", 1)
            sources[target] = imports + body
        self.check_dev_features(sources)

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
                    messages = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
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
                messages = [json.loads(line) for line in output.splitlines()]
                error, = [m for m in messages if m["reason"] == "compiler-message"
                          and m["message"]["level"] == "error"]
                self.assertEqual(error["target"]["name"], "consumer")
                self.assertEqual(error["message"]["code"]["code"], "E0432")
                self.assertIn(f"fixture::{module}", error["message"]["message"])
