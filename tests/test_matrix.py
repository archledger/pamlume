# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the qualification commands without building or loading guest fixtures."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import client
import run


class MatrixTests(unittest.TestCase):
    def test_client_builds_and_rejections_share_the_profile(self):
        for profile in ("debug", "release"):
            with (self.subTest(profile=profile), TemporaryDirectory() as tmp,
                  patch("subprocess.run") as process):
                root = Path(tmp)
                cargo = client.cargo_runner("cargo", profile, root, {})

                def compiler(argv, **kwargs):
                    if argv[1] != "check":
                        return SimpleNamespace(returncode=0)
                    code, text = next(diagnostics)
                    message = {"level": "error", "code": {"code": code}, "rendered": f"dir\u2028name: {text}"}
                    error = {"reason": "compiler-message", "target": {"name": app}, "message": message}
                    done = {"reason": "build-finished", "success": False}
                    stdout = json.dumps(error, ensure_ascii=False) + "\n" + json.dumps(done)
                    return SimpleNamespace(returncode=101, stdout=stdout)

                process.side_effect = compiler
                for edition in ("2021", "2024"):
                    app = "app" + edition
                    source = root / app / "src/main.rs"
                    source.parent.mkdir(parents=True)
                    source.write_text("fn main() {}")
                    diagnostics = iter([("E0432", "client"), ("E0277", "Send"),
                                        ("E0277", "Sync"), ("E0382", "tx")])
                    client.confinement(cargo, root, app)
                cargo("build")
                cargo("fetch")
                cargo("metadata")
                calls = [call.args[0] for call in process.call_args_list]
                self.assertEqual([argv[1] for argv in calls], ["check"] * 8 + ["build", "fetch", "metadata"])
                for command in calls[:9]:
                    self.assertEqual(command.count("--release"), int(profile == "release"))
                    self.assertIn("--locked", command)
                    self.assertIn("--offline", command)
                self.assertEqual(calls[-2], ["cargo", "fetch", "--locked"])
                self.assertEqual(calls[-1], ["cargo", "metadata", "--locked", "--offline"])

    def test_compile_suite_resolves_tools_once_per_invocation(self):
        cases = [(name, "", None, {}) for name in ("first", "second")]
        runtime = SimpleNamespace(rustflags=())
        tools = [("cargo-min", "rustc-min"), ("cargo-stable", "rustc-stable")]
        with (patch.object(run, "compile_cases", return_value=cases),
              patch.object(run, "rust_tools", side_effect=tools) as lookup,
              patch.object(run, "build_cdylib") as build,
              redirect_stdout(StringIO())):
            for toolchain in ("1.88.0", "stable"):
                run.compile_suite(toolchain, "debug", runtime)
        self.assertEqual([c.args for c in lookup.call_args_list], [("1.88.0",), ("stable",)])
        self.assertEqual([c.args[2] for c in build.call_args_list],
                         [pair for pair in tools for _ in cases])
