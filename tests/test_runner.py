# SPDX-License-Identifier: MIT OR Apache-2.0

import errno
import io
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path
from string import Template
from tempfile import TemporaryDirectory
from unittest.mock import patch

import run
from native import isolate, policies
from run import parse_args, require_rejection, select_cdylib


# The matrix uses the default Rustup home for the minimum and a separate one for stable.
TEST_TOOLCHAIN = "stable" if os.environ.get("RUSTUP_HOME") else "1.88.0"

# Only this test suite reads the selector. The runner itself always needs --profile-id
# to request a non-default guest.
GUEST = run.profiles.load_profile(os.environ.get("PAMLUME_TEST_PROFILE_ID", run.profiles.DEFAULT))


class RunnerTests(unittest.TestCase):
    def test_explicit_build_options(self):
        valid = ["compile", "--toolchain", "1.88.0", "--profile", "debug"]
        self.assertEqual(parse_args(valid).profile, "debug")
        for lane in ("all", "stack"):
            self.assertEqual(parse_args([lane, *valid[1:]]).command, lane)
        self.assertEqual(parse_args([*valid[:-1], "release"]).profile, "release")
        for invalid in [
            valid[:3],
            ["compile", "--profile", "debug"],
            ["compile", "--toolchain", "", "--profile", "debug"],
            [*valid[:-1], "dev"],
            valid[1:],
        ]:
            with self.subTest(argv=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args(invalid)

    def test_profile_rejects_drift(self):
        valid = ["all", "--toolchain", "stable", "--profile", "release", "--profile-id"]
        name = "arch-x86_64-gnu"
        self.assertEqual(parse_args([*valid, name]).profile, "release")
        for bad in ("", "../" + name, "other", name + ".json", "/" + name):
            with self.subTest(bad=bad), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*valid, bad])
            with self.assertRaises(ValueError):
                run.profiles.load_profile(bad)

        original = (run.profiles.DIRECTORY / f"{name}.json").read_text()
        with TemporaryDirectory() as scratch, patch.object(run.profiles, "DIRECTORY", Path(scratch)):
            path = Path(scratch) / f"{name}.json"
            with self.assertRaises(FileNotFoundError):
                run.profiles.load_profile(name)
            path.write_text(original)
            self.assertEqual(run.profiles.load_profile(name).target, "x86_64-unknown-linux-gnu")
            for field, value in [
                ("extra", True), ("target", "aarch64-unknown-linux-gnu"), ("machine", 183),
                ("endian", "big"), ("elf_class", True), ("loader", "/lib64/../tmp/ld.so"),
                ("packages", {}), ("headers", {}), ("runtime", {"/": "0" * 64}),
                ("tools", {}), ("policies", {}), ("libc", "musl"),
            ]:
                path.write_text(json.dumps({**json.loads(original), field: value}))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    run.profiles.load_profile(name)
            path.write_text(original.replace("{", '{"machine":62,', 1))
            with self.assertRaises(ValueError):
                run.profiles.load_profile(name)

    def test_profile_inventory(self):
        guests = {
            "arch-x86_64-gnu": ("pam", "1.7.3-1", "x86_64", "/usr/lib"),
            "arch-1.7.4-x86_64-gnu": ("pam", "1.7.4-1", "x86_64", "/usr/lib"),
            "debian-forky-aarch64-gnu": ("libpam0g", "1.7.0-8", "aarch64", "/usr/lib/aarch64-linux-gnu"),
            "debian-forky-x86_64-gnu": ("libpam0g", "1.7.0-8", "x86_64", "/usr/lib/x86_64-linux-gnu"),
            "ubuntu-26.10-x86_64-gnu": ("libpam0g", "1.7.0-5ubuntu4", "x86_64", "/usr/lib/x86_64-linux-gnu"),
            "fedora-44-x86_64-gnu": ("pam-libs", "1.7.2-1.fc44", "x86_64", "/usr/lib64"),
        }
        self.assertEqual(run.profiles.APPROVED.keys(), guests.keys() | {"alpine-x86_64-musl"})
        for name, (package, version, arch, directory) in guests.items():
            with self.subTest(name=name):
                profile = run.profiles.load_profile(name)
                self.assertEqual(profile.packages[package], version)
                self.assertEqual(profile.target, f"{arch}-unknown-linux-gnu")
                self.assertEqual(profile.machine, {"x86_64": 62, "aarch64": 183}[arch])
                loader = {"x86_64": "/lib64/ld-linux-x86-64.so.2",
                          "aarch64": "/lib/ld-linux-aarch64.so.1"}[arch]
                self.assertEqual(profile.loader, loader)
                if package == "libpam0g":
                    self.assertEqual(profile.loader_source, f"{directory}/{Path(loader).name}")
                libraries = ["libc.so.6", "libgcc_s.so.1", "libpam.so.0", "libaudit.so.1",
                             "libcap-ng.so.0", "libmd.so.0"]
                if package == "pam-libs":
                    libraries.append("libeconf.so.0")
                self.assertCountEqual(profile.runtime, [loader, *(f"{directory}/{lib}" for lib in libraries)])

    def test_profile_inventory_alpine(self):
        profile = run.profiles.load_profile("alpine-x86_64-musl")
        self.assertEqual(profile.packages["linux-pam"], "1.7.3-r0")
        self.assertEqual(profile.packages["musl"], "1.2.6-r7")
        self.assertEqual(profile.target, "x86_64-unknown-linux-musl")
        self.assertEqual(profile.machine, 62)
        self.assertEqual(profile.loader, "/lib/ld-musl-x86_64.so.1")
        self.assertCountEqual(profile.runtime, [
            profile.loader, "/lib/libc.musl-x86_64.so.1", "/usr/lib/libgcc_s.so.1",
            "/usr/lib/libpam.so.0", "/usr/lib/libmd.so.0",
        ])
        self.assertEqual(profile.runtime[profile.loader], profile.runtime["/lib/libc.musl-x86_64.so.1"])
        self.assertEqual(profile.link_inputs["/usr/lib/libc.so"], profile.runtime[profile.loader])

    def test_alpine_rejects_gnu_version(self):
        profile = run.profiles.load_profile("alpine-x86_64-musl")
        with patch.object(os, "confstr", return_value="glibc 2.44"):
            with self.assertRaisesRegex(ValueError, "C runtime mismatch"):
                profile.validate(run.version)

    def test_profile_inventory_dpkg_architecture(self):
        for name, arch, other in (
            ("debian-forky-aarch64-gnu", "arm64", "amd64"),
            ("debian-forky-x86_64-gnu", "amd64", "arm64"),
            ("ubuntu-26.10-x86_64-gnu", "amd64", "arm64"),
        ):
            profile = run.profiles.load_profile(name)

            def query(tool, option, *args):
                if tool == profile.pkg_config:
                    return profile.pam_version
                template = Template(args[0].removeprefix("-f="))
                return "".join(template.substitute(Package=p, Version=profile.packages[p],
                                                   Architecture=pam_arch if p == "libpam0g" else arch)
                               for p in args[1:])

            with self.subTest(name=name):
                pam_arch = arch
                self.assertEqual(profile.validate_packages(query),
                                 [f"{p} {v}" for p, v in profile.packages.items()])
                pam_arch = other
                with self.assertRaisesRegex(ValueError, "package set"):
                    profile.validate_packages(query)

    def test_fedora_requires_enforcing(self):
        fedora = run.profiles.load_profile("fedora-44-x86_64-gnu")
        with patch.object(Path, "read_text", return_value="0"), self.assertRaisesRegex(ValueError, "SELinux"):
            fedora.validate(run.version)

    def test_glibc_profile_requires_gnu_version(self):
        profile = run.profiles.load_profile("arch-x86_64-gnu")
        for failure in (ValueError(), OSError(errno.EINVAL, "unsupported")):
            with patch.object(os, "confstr", side_effect=failure):
                with self.assertRaisesRegex(ValueError, "C runtime mismatch"):
                    profile.validate(run.version)

    def test_shared_object_requires_dynamic_libc(self):
        with TemporaryDirectory() as scratch:
            library = Path(scratch) / "empty.so"
            subprocess.run(["cc", "-nostdlib", "-shared", "-x", "c", "/dev/null", "-o", library],
                           check=True, timeout=30, env=run.BUILD_ENV)
            with self.assertRaisesRegex(ValueError, "dependencies"):
                GUEST.check_elf(library)

    def test_default_profile_preserves_isolation(self):
        args = parse_args(["direct", "--toolchain", "stable", "--profile", "debug"])
        self.assertEqual(args.profile_id, "arch-x86_64-gnu")
        command = isolate.sandbox(GUEST)
        mounts = [command[i + 2] for i, arg in enumerate(command) if arg == "--ro-bind"]
        self.assertCountEqual(mounts, GUEST.runtime)
        for option in ("--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-net",
                       "--cap-drop", "--clearenv", "--new-session", "--die-with-parent"):
            self.assertIn(option, command)
        self.assertNotIn("--bind", command)

    def test_runtime_drift_before_launch(self):
        with self.assertRaisesRegex(ValueError, "dependencies"):
            GUEST.check_elf(Path("/usr/bin/cc"), executable=True, required=("libpam.so.0",))
        with self.assertRaisesRegex(ValueError, "interpreter"):
            wrong = replace(GUEST, loader="/wrong", runtime={**GUEST.runtime, "/wrong": "0" * 64})
            wrong.check_elf(Path("/usr/bin/cc"), executable=True)

    def test_wrong_elf_machine(self):
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "wrong-machine"
            data = bytearray(Path("/usr/bin/cc").read_bytes())
            data[18:20] = (183 if GUEST.machine == 62 else 62).to_bytes(2, "little")
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "ELF identity"):
                GUEST.check_elf(path, executable=True)

    def test_missing_loader(self):
        without_loader = dict(GUEST.runtime)
        del without_loader[GUEST.loader]
        with self.assertRaisesRegex(ValueError, "loader"):
            replace(GUEST, runtime=without_loader)

        with self.assertRaisesRegex(ValueError, "loader source"):
            replace(GUEST, loader_source="/wrong").runtime_file(GUEST.loader)

        resolve = Path.resolve

        def missing(path, *args, **kwargs):
            if path == Path(GUEST.loader):
                raise FileNotFoundError(GUEST.loader)
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", missing), self.assertRaisesRegex(FileNotFoundError, GUEST.loader):
            isolate.sandbox(GUEST)

    def test_runtime_digest_mismatch(self):
        library = next(Path(p) for p in GUEST.runtime if p.endswith("/libpam.so.0")).resolve(strict=True)
        read = Path.read_bytes

        def changed(path):
            return read(path) + (b"changed" if path == library else b"")

        with patch.object(Path, "read_bytes", changed), self.assertRaisesRegex(ValueError, "digest"):
            isolate.sandbox(GUEST)

    def test_observed_guest_drift(self):
        def different_headers(*args):
            result = run.version(*args)
            return result + " /other/security/header.h" if "-M" in args else result

        def different_packages(*args):
            result = run.version(*args)
            return result + "-changed" if args[0] in ("pacman", "dpkg-query") else result

        with self.assertRaisesRegex(ValueError, "headers"):
            GUEST.validate(different_headers)
        if GUEST.inventory_sha256:
            read = Path.read_bytes

            def changed_inventory(path):
                return b"{}" if path == Path("/usr/share/guest-packages.json") else read(path)

            with patch.object(Path, "read_bytes", changed_inventory), self.assertRaisesRegex(ValueError, "digest"):
                GUEST.validate(run.version)
            packages = dict(GUEST.packages)
            packages[next(iter(packages))] += "-changed"
            with self.assertRaisesRegex(ValueError, "package set"):
                replace(GUEST, packages=packages).validate_packages(run.version)
        else:
            with self.assertRaisesRegex(ValueError, "package set"):
                GUEST.validate(different_packages)

    def test_abi_rejects_drift(self):
        c = "int 4 4\n"
        for rust in ("", "int 8 8\n", c + c):
            with self.assertRaisesRegex(ValueError, "ABI"):
                run.compare_abi(c, rust)

    def test_rejects_substituted_direct_policy(self):
        path = Path(__file__)
        module = isolate.Module(path, isolate.digest(path))
        with self.assertRaisesRegex(ValueError, "policy"):
            isolate.run_case(path, module, "session required /other.so\n", "pam_sm_open_session", GUEST)

    def test_examples_are_standalone(self):
        examples = {
            "account": run.ENTRIES["Account"],
            "authentication": run.ENTRIES["Authentication"],
            "session": run.ENTRIES["Session"],
            "password": run.ENTRIES["Password"],
            "maintenance": ("pam_sm_acct_mgmt", "pam_sm_open_session", "pam_sm_close_session"),
        }
        files = {p.stem: p for p in (run.ROOT / "examples").glob("*.rs")}
        self.assertEqual(files.keys(), examples.keys())
        manifest = tomllib.loads((run.ROOT / "Cargo.toml").read_text())
        self.assertCountEqual([(item["name"], item["crate-type"]) for item in manifest["example"]],
                              [(name, ["cdylib"]) for name in examples])
        cases = run.compile_cases()
        for name, path in files.items():
            example = path.read_text()
            builds = [(opts["edition"], opts["with_fixture"], symbols)
                      for _, source, symbols, opts in cases if source == example]
            self.assertCountEqual(builds, [(edition, False, examples[name])
                                           for edition in ("2021", "2024")])

    def test_exact_exports_for_every_group_set(self):
        groups = {
            "Authentication": ("pam_sm_authenticate", "pam_sm_setcred"),
            "Account": ("pam_sm_acct_mgmt",),
            "Session": ("pam_sm_open_session", "pam_sm_close_session"),
            "Password": ("pam_sm_chauthtok",),
        }
        cases = run.compile_cases()
        self.assertEqual(len(cases), 135)
        self.assertEqual(sum("rejection" in opts for *_, opts in cases), 90)
        names = [name for name, *_ in cases]
        for required in ("README Session", "rejected missing close_session",
                         "rejected missing set_credentials", "renamed Session 2021",
                         "renamed Session 2024"):
            self.assertIn(required, names)
        for edition in ("2021", "2024"):
            for name in ("Clone", "Copy", "Send", "Sync", "Debug", "Display",
                         "escape", "bytes", "overlap"):
                self.assertIn(f"rejected prompt {name} {edition}", names)
            for name in ("escape", "get", "bytes", "overlap", "Send", "Sync"):
                self.assertIn(f"rejected batch {name} {edition}", names)
            for role in ("old", "new"):
                for name in ("Clone", "Copy", "Debug", "Display", "Send", "Sync",
                             "escape", "bytes", "overlap", "substitute"):
                    self.assertIn(f"rejected password {role} {name} {edition}", names)
            seen = []
            for _, source, symbols, opts in cases:
                if opts.get("edition", "2021") != edition:
                    continue
                selection = re.search(r"^pamlume::export_module!\(Probe: (.+)\);$", source, re.M)
                if selection:
                    chosen = selection[1].split(", ")
                    self.assertCountEqual(symbols, [s for g in chosen for s in groups[g]])
                    seen.append(frozenset(chosen))
            self.assertEqual(len(seen), 15)
            self.assertEqual(len(set(seen)), 15)

    def test_missing_compile_case(self):
        with patch.object(run, "negative_cases", return_value=list(run.negative_cases())[1:]):
            with self.assertRaisesRegex(ValueError, "incomplete consumer selection"):
                run.compile_cases()

    def test_case_coverage(self):
        expected = ["stack-repeat", "stack-session"]
        for want, actual in [
            ([], []), (expected, []), (expected, expected[1:]), (expected, expected + ["stale"]),
            (expected, [expected[0]] * 2), (["stale"] * 2, ["stale"] * 2),
        ]:
            with self.subTest(want=want, actual=actual), self.assertRaises(ValueError):
                run.require_cases(want, actual)
        run.require_cases(expected, expected.copy())

    def test_build_ignores_compiler_and_flag_overrides(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            marker = root / "invoked"
            fake = root / "fake-compiler"
            fake.write_text(f"#!/bin/sh\necho called > '{marker}'\nexit 73\n")
            fake.chmod(0o700)
            home = root / "cargo-home"
            home.mkdir()
            (home / "config.toml").write_text('[profile.dev]\ndebug-assertions = false\n')
            source = '#[cfg(not(debug_assertions))] compile_error!("expected debug profile");\n'
            source += '#[cfg(target_feature = "crt-static")] compile_error!("expected dynamic libc");\n'
            for name, overrides in [
                ("compiler", {"RUSTC": str(fake)}),
                ("wrappers", {"RUSTC_WRAPPER": str(fake), "RUSTC_WORKSPACE_WRAPPER": str(fake),
                              "CARGO_BUILD_RUSTC": str(fake), "CARGO_BUILD_RUSTC_WRAPPER": str(fake)}),
                ("flags", {"RUSTFLAGS": "--bad-flag", "CARGO_ENCODED_RUSTFLAGS": "--bad-flag"}),
                ("profile", {"CARGO_PROFILE_DEV_DEBUG_ASSERTIONS": "false"}),
                ("home", {"CARGO_HOME": str(home)}),
                ("target", {"CARGO_BUILD_TARGET": "invalid-target",
                            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": str(fake),
                            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER": str(fake)}),
            ]:
                with self.subTest(name=name), patch.dict(os.environ, overrides):
                    path = run.build_cdylib(root / name, source, run.rust_tools(TEST_TOOLCHAIN), "debug",
                                            rustflags=GUEST.rustflags)
                    self.assertTrue(path.is_file())
                    self.assertFalse(marker.exists())

    def test_cargo_parent_config_rejected(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            parent = root / ".cargo"
            parent.mkdir()
            nested = root / "nested"
            nested.mkdir()
            for name in ("config", "config.toml"):
                config = parent / name
                config.write_text("[profile.dev]\ndebug-assertions = false\n")
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Cargo config"):
                    run.build_cdylib(nested / name, "", run.rust_tools(TEST_TOOLCHAIN), "debug")
                config.unlink()

    def test_driver_and_queries_ignore_overrides(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "sha2.h").write_text('#error "unexpected header override"\n')
            with patch.dict(os.environ, {"CPATH": scratch, "C_INCLUDE_PATH": scratch}):
                self.assertTrue(run.build_driver(root, GUEST).is_file())
            for name in ("cc", "git", "pkg-config", "pkgconf"):
                fake = root / name
                fake.write_text("#!/bin/sh\necho wrong-tool\n")
                fake.chmod(0o700)
            with patch.dict(os.environ, {"PATH": scratch, "PKG_CONFIG_LIBDIR": scratch}):
                self.assertNotEqual(run.version("cc", "--version"), "wrong-tool")
                self.assertEqual(run.version(GUEST.pkg_config, "--modversion", "pam"), GUEST.pam_version)
                self.assertRegex(run.revision()["revision"], r"^[a-f0-9]{40}$")
                fresh = root / "fresh"
                fresh.mkdir()
                self.assertTrue(run.build_driver(fresh, GUEST).is_file())

    def test_artifact_identity(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve() / "debug"
            root.mkdir()
            package_id = "path+file:///fixture#0.1.0"
            target = "fixture"
            expected = root / "libfixture.so"
            expected.touch()
            decoy = root / "libstale.so"
            decoy.touch()
            outside = root.parent / expected.name
            outside.touch()
            link = root / "liblink.so"
            link.symlink_to(outside)
            identity = {"name": target, "kind": ["cdylib"], "crate_types": ["cdylib"]}
            artifact = {
                "reason": "compiler-artifact",
                "package_id": package_id,
                "target": identity,
                "filenames": [str(expected)],
                "fresh": False,
            }
            dependency = dict(artifact, package_id="other", filenames=[str(decoy)])
            finished = {"reason": "build-finished", "success": True}
            messages = [dependency, artifact, finished]
            ambiguous = [artifact, artifact, finished]
            wrong_target = [dict(artifact, target=dict(identity, name="other")), finished]
            self.assertEqual(select_cdylib(messages, package_id, target, root), expected)
            with self.assertRaises(ValueError):
                select_cdylib(ambiguous, package_id, target, root)
            with self.assertRaises(ValueError):
                select_cdylib(wrong_target, package_id, target, root)

            for invalid in [
                [],
                [artifact],
                [finished],
                [dependency, finished],
                [artifact, dict(finished, success=False)],
                [artifact, finished, finished],
                [finished, artifact],
                [dict(artifact, fresh=True), finished],
                [dict(artifact, fresh=True), artifact, finished],
                [dict(artifact, package_id="other"), finished],
                [dict(artifact, reason="compiler-message"), finished],
                [dict(artifact, target=dict(identity, crate_types=["lib"])), finished],
                [dict(artifact, target=dict(identity, kind=["example"])), finished],
                [dict(artifact, filenames=[str(expected), str(decoy)]), finished],
                [dict(artifact, filenames=[str(decoy)]), finished],
                [dict(artifact, filenames=[str(outside)]), finished],
                [dict(artifact, filenames=[str(link)]), finished],
                [dict(artifact, filenames=[]), finished],
            ]:
                with self.subTest(messages=invalid), self.assertRaises(ValueError):
                    select_cdylib(invalid, package_id, target, root)

            expected.unlink()
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)
            expected.symlink_to(outside)
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)
            expected.unlink()
            expected.mkdir()
            with self.assertRaises(ValueError):
                select_cdylib(messages, package_id, target, root)

    def test_unrelated_failure_is_not_a_rejection(self):
        diagnostic = {
            "reason": "compiler-message",
            "package_id": "fixture",
            "target": {"name": "fixture"},
            "message": {
                "level": "error",
                "code": {"code": "E0046"},
                "message": "not all trait items implemented, missing: `close_session`",
                "children": [],
                "spans": [],
            },
        }
        failed = {"reason": "build-finished", "success": False}
        messages = [diagnostic, failed]
        expected = ("E0046", ("close_session",))
        require_rejection(messages, 101, "", "fixture", expected)
        wrong = dict(diagnostic, message=dict(diagnostic["message"], message="other error"))
        crash = dict(diagnostic, message=dict(diagnostic["message"], level="error: internal compiler error"))
        wrong_code = dict(diagnostic, message=dict(diagnostic["message"], code={"code": "E0277"}))
        artifact = {"reason": "compiler-artifact", "package_id": "fixture"}
        for events, code, stderr in [
            (messages, 0, ""),
            (messages, -11, ""),
            (messages, 101, "error: internal compiler error"),
            (messages, 101, "error: could not compile `fixture` (lib) due to 2 previous errors"),
            ([diagnostic], 101, ""),
            ([diagnostic, dict(failed, success=True)], 101, ""),
            ([dict(diagnostic, package_id="other"), failed], 101, ""),
            ([dict(diagnostic, target={"name": "other"}), failed], 101, ""),
            ([wrong_code, failed], 101, ""),
            ([diagnostic, artifact, failed], 101, ""),
            ([diagnostic, crash, failed], 101, ""),
            ([wrong, failed], 101, ""),
            ([diagnostic, wrong, failed], 101, ""),
            ([diagnostic, dict(wrong, package_id="other"), failed], 101, ""),
        ]:
            with self.subTest(events=events, code=code, stderr=stderr), self.assertRaises(ValueError):
                require_rejection(events, code, stderr, "fixture", expected)

    def test_every_unsafe_bridge_requires_its_own_error(self):
        def unsafe_call(name):
            return {
                "reason": "compiler-message",
                "package_id": "fixture",
                "target": {"name": "fixture"},
                "message": {
                    "level": "error",
                    "code": {"code": "E0133"},
                    "message": f"call to unsafe function `pamlume::__private::{name}` is unsafe",
                },
            }

        first = unsafe_call("open_session")
        second = unsafe_call("close_session")
        failed = {"reason": "build-finished", "success": False}
        expected = ("E0133", ("open_session", "close_session"))
        require_rejection([second, first, failed], 101, "", "fixture", expected)
        for invalid in [
            [first],
            [first, first],
            [first, second, unsafe_call("other")],
            [unsafe_call("open_session::close_session"), unsafe_call("other")],
        ]:
            with self.subTest(errors=invalid), self.assertRaises(ValueError):
                require_rejection([*invalid, failed], 101, "", "fixture", expected)

    def test_mixed_diagnostic_cannot_supply_primary_relationship(self):
        failed = {"reason": "build-finished", "success": False}

        def check(expected, message, help_text="", spans=()):
            code, _ = expected
            diag = {
                "level": "error", "code": {"code": code} if code else None, "message": message,
                "children": [{"level": "help", "message": help_text}], "spans": spans,
            }
            error = {"reason": "compiler-message", "package_id": "fixture",
                     "target": {"name": "fixture"}, "message": diag}
            require_rejection([error, failed], 101, "", "fixture", expected)

        trait = ("E0277", ("Unimplemented", "Account"))
        check(trait, "the trait bound `Unimplemented: Account` is not satisfied")
        for expected, message, help_text in [
            (trait, "the trait bound `Other: Account` is not satisfied", "consider `Unimplemented`"),
            (trait, "the trait bound `Unimplemented: Other` is not satisfied", "consider `Account`"),
            (trait, "the trait bound `Account: Unimplemented` is not satisfied", ""),
            (("E0277", ("Clone", "Context", "`require_clone`")),
             "the trait bound `Other: Clone` is not satisfied", "Context `require_clone`"),
            (("E0277", ("Send", "Context", "`require_send`")),
             "`Other` cannot be sent between threads safely", "Context Send `require_send`"),
            ((None, ("at least one PAM service group",)), "unrelated", "at least one PAM service group"),
            ((None, ("unknown PAM service group: Unknown",)), "unknown PAM service group: Other",
             "unknown PAM service group: Unknown"),
        ]:
            with self.subTest(message=message), self.assertRaises(ValueError):
                check(expected, message, help_text)
        escape = ("E0521", ("borrowed data escapes", "`ctx` escapes", "'static"))
        with self.assertRaises(ValueError):
            check(escape, "borrowed data escapes outside of associated function",
                  "`ctx` escapes: 'static", [{"is_primary": True, "label": "`other` escapes"}])

    def test_rejection_requires_whole_identifiers(self):
        for code, name, message in [
            ("E0046", "close_session", "missing: `{}`"),
            (None, "pamlume_module_registration", "symbol `{}` is already defined"),
        ]:
            expected = (code, (name,) if code else (name, "already defined"))

            def check(actual, children=(), spans=()):
                diagnostic = {
                    "reason": "compiler-message", "package_id": "fixture",
                    "target": {"name": "fixture"},
                    "message": {
                        "level": "error", "code": {"code": code} if code else None,
                        "message": message.format(actual), "children": children, "spans": spans,
                    },
                }
                failed = {"reason": "build-finished", "success": False}
                require_rejection([diagnostic, failed], 101, "", "fixture", expected)

            check(name)
            for near in (name + "_extra", name + "_v2", "other_" + name):
                with self.subTest(near=near), self.assertRaises(ValueError):
                    check(near)
                with self.subTest(help=near), self.assertRaises(ValueError):
                    check(near, children=[{"message": f"help: consider `{name}`"}])
                with self.subTest(label=near), self.assertRaises(ValueError):
                    check(near, spans=[{"label": f"unrelated `{name}`"}])

    def test_native_output_limits(self):
        # Exercise the launcher with a harmless writer, without loading a fixture.
        def writer(size, timeout=5):
            code = f"import sys; sys.stdout.write('a'*{size}); sys.stderr.write('b'*{size})"
            return isolate.bounded_run([sys.executable, "-I", "-c", code], (), timeout=timeout)

        limit = 16384
        result = writer(limit)
        self.assertEqual((result.stdout, result.stderr), ("a" * limit, "b" * limit))
        for stream in ("stdout", "stderr"):
            code = f"import sys; sys.{stream}.write('x'*{limit + 1})"
            with self.subTest(stream=stream), self.assertRaisesRegex(ValueError, stream):
                isolate.bounded_run([sys.executable, "-I", "-c", code], (), timeout=5)
        with self.assertRaises(subprocess.TimeoutExpired):
            isolate.bounded_run([sys.executable, "-I", "-c", "import time; time.sleep(5)"],
                                (), timeout=0.1)

    def test_timeout_after_pipe_eof_kills_and_reaps(self):
        with TemporaryDirectory() as scratch:
            pid_file = Path(scratch) / "pid"
            code = """\
import os, sys, time
os.close(1)
os.close(2)
with open(sys.argv[1], 'w') as output:
    output.write(str(os.getpid()))
time.sleep(6)
"""
            start = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                isolate.bounded_run([sys.executable, "-I", "-c", code, pid_file], (), timeout=1)
            self.assertLess(time.monotonic() - start, 4)
            with self.assertRaises(ChildProcessError):
                os.waitpid(int(pid_file.read_text()), os.WNOHANG)

    def test_no_host_fallback(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            starts = root / "starts"
            driver = root / "sentinel"
            driver.write_text(f"#!/bin/sh\necho started >> '{starts}'\n")
            driver.chmod(0o700)
            failed = root / "failed-launcher"
            failed.write_text("#!/bin/sh\nexit 41\n")
            failed.chmod(0o700)
            module = isolate.Module(driver, isolate.digest(driver))
            args = (driver, module, run.DIRECT_POLICY, "pam_sm_open_session", GUEST)
            with patch.object(isolate, "BWRAP", failed), self.assertRaises(subprocess.CalledProcessError) as error:
                isolate.run_case(*args)
            self.assertEqual(error.exception.returncode, 41)
            with patch.object(isolate, "BWRAP", root / "absent"), self.assertRaises(FileNotFoundError):
                isolate.run_case(*args)
            with patch("os.geteuid", return_value=0), self.assertRaises(PermissionError):
                isolate.run_case(*args)
            with patch.object(isolate, "bounded_run") as launch:
                for policy, case in [("", "panic"), (run.DIRECT_POLICY, ""), (run.DIRECT_POLICY, "../other")]:
                    with self.assertRaises(ValueError):
                        isolate.run_case(driver, module, policy, case, GUEST)
                with self.assertRaises(FileNotFoundError):
                    isolate.run_case(root / "missing-driver", *args[1:])
                launch.assert_not_called()
            timeout = subprocess.TimeoutExpired("bwrap", 30)
            with patch.object(isolate, "bounded_run", side_effect=timeout) as launch:
                with self.assertRaises(subprocess.TimeoutExpired):
                    isolate.run_case(*args)
                self.assertEqual(launch.call_count, 1)
                self.assertEqual(launch.call_args.kwargs["timeout"], 30)
            self.assertFalse(starts.exists())

    def test_wrong_object(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            selected = root / "libfixture.so"
            decoy = root / "libstale.so"
            session = ("pam_sm_open_session", "pam_sm_close_session")
            with patch.dict(os.environ, {"PATH": scratch}):
                for path, names in [(selected, session), (decoy, (*session, "pam_sm_other"))]:
                    source = "".join(f"void {name}(void) {{}}\n" for name in names)
                    subprocess.run(["cc", "-shared", "-x", "c", "-", "-o", path],
                                   env=run.BUILD_ENV, input=source, text=True, check=True, timeout=30)
            module = isolate.inspect_module(selected, session)
            self.assertEqual(module.path, selected)
            for path, expected in [(selected, (*session, "pam_sm_acct_mgmt")),
                                   (selected, session[:1]), (decoy, session), (selected, ())]:
                with self.subTest(expected=expected), self.assertRaises(ValueError):
                    isolate.inspect_module(path, expected)
            for bad in [replace(module, path=decoy), replace(module, digest="0" * 64)]:
                with (patch.object(isolate, "bounded_run") as launch,
                      self.assertRaisesRegex(ValueError, "digest")):
                    isolate.run_case(selected, bad, run.DIRECT_POLICY, "pam_sm_open_session", GUEST)
                launch.assert_not_called()
            case = "pam_sm_open_session"
            with patch("time.monotonic_ns", return_value=99):
                for identity in [
                    "", f"{case} {module.digest} 12:1", f"{case} {module.digest} 12:1 98",
                    f"{case} {module.digest} 12:0 99", f"{case} {isolate.digest(decoy)} 12:1 99",
                    f"pam_sm_close_session {module.digest} 12:1 99",
                ]:
                    fake = subprocess.CompletedProcess([], 0, f"identity {identity}\n", "")
                    with (self.subTest(identity=identity),
                          patch.object(isolate, "bounded_run", return_value=fake),
                          self.assertRaisesRegex(ValueError, "identity")):
                        isolate.run_case(selected, module, run.DIRECT_POLICY, case, GUEST)

    def test_direct_matrix(self):
        entries = ("pam_sm_authenticate", "pam_sm_setcred", "pam_sm_acct_mgmt",
                   "pam_sm_open_session", "pam_sm_close_session", "pam_sm_chauthtok")
        self.assertCountEqual(run.direct_cases(False), (*entries, "panic", "panic-drop"))
        self.assertCountEqual(run.direct_cases(True),
                              ("session-pam_sm_open_session", "session-pam_sm_close_session"))
        case = "session-pam_sm_open_session"
        good = ("pam_sm_open_session 25 1\n" * 2 + "pam_sm_open_session 3 0\n" * 4
                + "pam_sm_open_session 14 1\n" + "pam_sm_open_session 25 1\n" * 2)
        run.check_direct(case, good, "")
        for bad in ["", good + good, good.replace("25 1", "25 0"), good.replace("3 0", "3 1"),
                    good.replace("open", "close"), good.replace("25 1", "0 1"), good + "extra\n"]:
            with self.subTest(output=bad), self.assertRaises(ValueError):
                run.check_direct(case, bad, "")
        with self.assertRaises(ValueError):
            run.check_direct(case, good, "unexpected output")
        with self.assertRaises(ValueError):
            run.check_direct("session-pam_sm_acct_mgmt", good.replace("open_session", "acct_mgmt"), "")

    def test_non_auth_return_substitution(self):
        for entry, status, tail in [
            ("pam_sm_setcred", 17, [(17, 0)] * 4 + [(3, 0)] + [(25, 1)] * 8),
            ("pam_sm_acct_mgmt", 6, []),
            ("pam_sm_open_session", 14, []),
            ("pam_sm_close_session", 14, []),
            ("pam_sm_chauthtok", 20, [(3, 0)] * 5 + [(25, 1)] * 4),
        ]:
            rows = [(25, 1)] * 2 + [(3, 0)] * 4 + [(status, 1)] + [(25, 1)] * 2 + tail
            output = "".join(f"{entry} {s} {n}\n" for s, n in rows)
            with self.subTest(entry=entry):
                with self.assertRaises(ValueError):
                    run.check_direct(entry, output.replace(f" {status} 1", " 25 1"), "")
                run.check_direct(entry, output, "")

    def test_stack_matrix(self):
        self.assertEqual(set(policies.CASES), {
            "stack-full", "stack-session", "stack-repeat", "stack-missing", "stack-empty",
            "stack-parallel", "stack-required", "stack-sufficient", "stack-optional",
            "stack-prelim-stop", "stack-user", "stack-message", "stack-env", "stack-data",
            "stack-password", "stack-authtok",
            "stack-token", "stack-first", "stack-reply", "stack-prompt", "stack-conversation",
        })
        selected_digest = "a" * 64
        for control, expected_entries, expected_result in [
            ("required", ["A", "B"], 6), ("sufficient", ["A"], 0), ("optional", ["A", "B"], 0),
        ]:
            case = f"stack-{control}"
            head = f"identity {case} {selected_digest} 12:1 99\n"
            first = {"required": 6, "sufficient": 0, "optional": 25}[control]
            rows = f"1 event pam_sm_acct_mgmt A 0 0 1 {first}\n"
            if control != "sufficient":
                rows += "1 event pam_sm_acct_mgmt B 0 0 1 0\n"
            rows += f"1 result pam_acct_mgmt 0 {expected_result}\n1 prompts 0\n"
            loaded_digest, handles = policies.check_stack(case, selected_digest, head + rows, "")
            actual_entries = [row.split()[2] for row in handles["1"] if row.startswith("event ")]
            prompt_count = int(handles["1"][-1].split()[-1])
            actual_result = int(handles["1"][-2].split()[-1])
            assert actual_entries == expected_entries
            assert prompt_count == 0
            assert actual_result == expected_result
            assert loaded_digest == selected_digest
            for bad in [
                rows.replace("prompts 0", "prompts 1"), rows.replace(" A ", " B "),
                rows.replace(" 0 0 1 ", " 0 0 2 "), rows.replace(" 0 0 1 ", " 1 0 1 "),
                rows.replace(f"mgmt 0 {expected_result}", "mgmt 0 3"), rows.replace("1 event", "2 event"),
                rows + rows, rows[:-1], "", rows + "\n",
            ]:
                with self.subTest(case=case, bad=bad), self.assertRaises(ValueError):
                    policies.check_stack(case, selected_digest, head + bad, "")
            with self.assertRaises(ValueError):
                policies.check_stack(case, "b" * 64, head + rows, "")
            with self.assertRaises(ValueError):
                policies.check_stack(case, selected_digest, head + rows, "unexpected")

    def test_user_acquisition_transcript(self):
        case = "stack-user"
        digest = "e" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        rows = """\
1 event pam_sm_authenticate A 0 0 1 6
1 result pam_authenticate 0 6
1 event pam_sm_authenticate A 32768 0 2 6
1 result pam_authenticate 32768 6
1 event pam_sm_authenticate A 0 0 2 6
1 result pam_authenticate 0 6
1 visible 0
1 prompts 0
2 event pam_sm_authenticate A 32768 0 0 9
2 result pam_authenticate 32768 9
2 event pam_sm_authenticate A 0 0 0 6
2 result pam_authenticate 0 6
2 event pam_sm_authenticate A 32768 0 4 6
2 result pam_authenticate 32768 6
2 visible 1
2 prompts 1
3 event pam_sm_authenticate A 0 0 0 6
3 result pam_authenticate 0 6
3 visible 1
3 prompts 1
4 event pam_sm_authenticate A 0 0 0 6
4 result pam_authenticate 0 6
4 visible 1
4 prompts 1
5 event pam_sm_authenticate A 0 0 0 19
5 result pam_authenticate 0 19
5 visible 1
5 prompts 1
6 event pam_sm_authenticate A 0 0 0 31
6 result pam_authenticate 0 31
10 event pam_sm_authenticate A 0 0 0 19
10 result pam_authenticate 0 19
10 visible 1
10 prompts 1
6 event pam_sm_authenticate A 0 0 0 6
6 result pam_authenticate 0 6
6 visible 1
6 prompts 2
7 event pam_sm_authenticate A 0 0 0 31
7 result pam_authenticate 0 31
7 visible 1
7 prompts 1
8 event pam_sm_authenticate A 0 0 0 31
8 result pam_authenticate 0 31
8 event pam_sm_authenticate A 0 0 0 26
8 result pam_authenticate 0 26
8 visible 1
8 prompts 1
9 event pam_sm_chauthtok A 16384 1 0 0
9 event pam_sm_chauthtok A 8192 2 0 31
9 result pam_chauthtok 0 31
9 event pam_sm_chauthtok A 8192 2 0 6
9 result pam_chauthtok 0 6
9 visible 1
9 prompts 2
"""
        loaded, handles = policies.check_stack(case, digest, head + rows, "")
        self.assertEqual(loaded, digest)
        self.assertEqual(len(handles), 10)
        self.assertEqual(handles["6"][-2:], ["visible 1", "prompts 2"])
        with self.assertRaises(ValueError) as error:
            policies.check_stack(case, digest, head + rows + "9 unexpected-data\n", "")
        self.assertNotIn("unexpected-data", str(error.exception))
        lines = rows.splitlines(keepends=True)
        for index, row in enumerate(lines):
            for replacement in ("", row + row):
                bad = "".join(lines[:index] + [replacement] + lines[index + 1:])
                with self.subTest(index=index, replacement=replacement), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, head + bad, "")
        for before, after in [
            ("1 prompts 0", "1 prompts 1"), ("2 visible 1", "2 visible 2"),
            ("6 prompts 2", "6 prompts 1"), ("6 visible 1", "6 visible 2"),
            ("8 prompts 1", "8 prompts 2"),
            ("10 result pam_authenticate 0 19", "10 result pam_authenticate 0 99"),
            ("5 result pam_authenticate 0 19", "5 result pam_authenticate 0 6"),
            ("6 result pam_authenticate 0 31\n10 event pam_sm_authenticate A 0 0 0 19",
             "10 event pam_sm_authenticate A 0 0 0 19\n6 result pam_authenticate 0 31"),
            ("6 event pam_sm_authenticate A 0 0 0 6\n6 result pam_authenticate 0 6",
             "6 result pam_authenticate 0 6\n6 event pam_sm_authenticate A 0 0 0 6"),
            ("9 event pam_sm_chauthtok A 8192 2 0 6", "9 event pam_sm_chauthtok A 16384 1 0 6"),
            ("9 result pam_chauthtok 0 31",
             "9 result pam_chauthtok 0 31\n9 event pam_sm_chauthtok A 16384 1 0 0"),
        ]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + rows.replace(before, after), "")

    def test_display_message_transcript(self):
        case = "stack-message"
        digest = "d" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        lines = []
        for handle, calls, visible, prompts in [
            (1, [(32768, 9), (0, 6), (32769, 9), (0, 6), (0, 6), (0, 6), (0, 6)], 5, 5),
            (2, [(1, 31), (1, 6)], 1, 2),
            (3, [(0, 31)], 1, 1),
            (4, [(0, 19), (0, 6), (0, 5), (0, 7), (0, 6), (0, 26)], 2, 6),
        ]:
            for flags, status in calls:
                lines.append(f"{handle} event pam_sm_authenticate A {flags} {flags & 1} 1 {status}\n")
                lines.append(f"{handle} result pam_authenticate {flags} {status}\n")
            if handle == 1:
                for receiver in (1, 0):
                    for selector in (204, 205, 206):
                        lines.append(f"1 diagnostic {selector} receiver {receiver}\n")
                        for flags in (0, 32768):
                            lines.append(f"1 event pam_sm_authenticate A {flags} 0 1 6\n")
                            lines.append(f"1 result pam_authenticate {flags} 6\n")
            lines.extend([f"{handle} visible {visible}\n", f"{handle} prompts {prompts}\n"])
        report = head + "".join(lines)
        loaded, handles = policies.check_stack(case, digest, report, "")
        self.assertEqual(loaded, digest)
        self.assertEqual(handles["2"][-2:], ["visible 1", "prompts 2"])
        for i, line in enumerate(lines):
            changed = line.rsplit(" ", 1)[0] + (" 1\n" if line.endswith(" 0\n") else " 0\n")
            for replacement in ("", line + line, changed):
                bad = "".join(lines[:i] + [replacement] + lines[i + 1:])
                with self.subTest(index=i), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, head + bad, "")
            if i:
                swapped = lines.copy()
                swapped[i - 1], swapped[i] = swapped[i], swapped[i - 1]
                with self.subTest(swap=i), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, head + "".join(swapped), "")
        for stdout, stderr in [(report + "4 unexpected-data\n", ""), (report, "unexpected-data")]:
            with self.assertRaises(ValueError) as error:
                policies.check_stack(case, digest, stdout, stderr)
            self.assertNotIn("unexpected-data", str(error.exception))

    def test_environment_transcript(self):
        case = "stack-env"
        digest = "b" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        rows = """\
1 event 2 65 0 0 1 6
2 event 2 65 0 0 3 6
2 result 2 0 6
1 result 2 0 6
1 event 2 65 32768 0 1 6
1 result 2 32768 6
2 event 2 65 32768 0 3 6
2 result 2 32768 6
2 event 2 65 32769 1 3 6
1 event 2 65 32769 1 1 6
1 result 2 32769 6
2 result 2 32769 6
2 prompts 0
1 prompts 0
"""
        loaded, handles = policies.check_stack(case, digest, head + rows, "")
        self.assertEqual(loaded, digest)
        self.assertEqual(set(handles), {"1", "2"})
        lines = rows.splitlines(keepends=True)
        for i, line in enumerate(lines):
            for replacement in ("", line + line, "3" + line[1:]):
                bad = "".join(lines[:i] + [replacement] + lines[i + 1:])
                with self.subTest(index=i), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, head + bad, "")
        for before, after in [
            ("2 prompts 0", "2 prompts 1"), ("2 event", "1 event"),
            ("65 0 0 3 6", "65 0 0 1 6"), ("65 32768", "66 32768"),
            ("32769 1", "32768 1"), ("32769 1", "32769 0"),
            ("result 2 0 6", "result 2 0 0"), ("result 2 32768", "result 2 0"),
            ("0 1 6", "0 1 3"), (lines[4] + lines[5], lines[5] + lines[4]),
        ]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + rows.replace(before, after), "")
        for extra, stderr in [("1 unexpected-data\n", ""), ("", "unexpected-data")]:
            with self.assertRaises(ValueError) as error:
                policies.check_stack(case, digest, head + rows + extra, stderr)
            self.assertNotIn("unexpected-data", str(error.exception))

    def test_module_data_transcript(self):
        case = "stack-data"
        digest = "c" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        one = ["1 event 2 65 0 0 1 6\n", "1 result 2 0 6\n", "1 drops 0 0 0\n",
               "1 event 2 65 32768 0 1 6\n", "1 result 2 32768 6\n", "1 drops 1 0 0\n",
               "1 event 2 65 32769 1 3 6\n", "1 result 2 32769 6\n", "1 drops 1 1 0\n",
               "1 drops 1 1 1\n", "1 prompts 0\n"]
        two = ["2 event 2 65 0 0 3 6\n", "2 result 2 0 6\n", "2 drops 0 0 0\n",
               "2 event 2 65 32768 0 3 6\n", "2 result 2 32768 6\n", "2 drops 1 0 0\n",
               "2 event 2 65 32769 1 1 6\n", "2 result 2 32769 6\n", "2 drops 1 1 0\n",
               "2 drops 1 1 1\n", "2 prompts 0\n"]
        # Reuse the identity at which the first handle ended.
        three = ["3" + row[1:] for row in two]
        concurrent = "".join(b + a for a, b in zip(one, two))
        rows = concurrent + "".join(three)
        loaded, handles = policies.check_stack(case, digest, head + rows, "")
        self.assertEqual(loaded, digest)
        self.assertEqual(set(handles), {"1", "2", "3"})
        middle = "resident after pair\n"
        end = "resident after fresh\n"
        fresh = "".join(three)
        resident = concurrent + middle + fresh + end
        policies.check_stack(case, digest, head + resident, "", musl=True)
        with self.assertRaises(ValueError):
            policies.check_stack(case, digest, head + resident, "")
        for bad in (rows, rows + middle + end, middle + rows + end,
                    resident.replace(end, ""), resident.replace(middle, middle * 2),
                    resident.replace("3 drops 1 1 1", "3 drops 1 1 0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + bad, "", musl=True)
        for line in one + two + three:
            for replacement in ("", line + line, "4" + line[1:]):
                with self.subTest(line=line, replacement=replacement), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, head + rows.replace(line, replacement), "")
        for bad in [
            "".join(one + three), "".join(two + three), rows.replace("2 event", "1 event"),
            rows.replace("32769 1 3", "32769 1 1"), rows.replace("65 0 0 3", "65 0 0 1"),
            rows.replace("65 32768", "66 32768"), rows.replace("32769 1", "32768 1"),
            rows.replace("32769 1", "32769 0"), rows.replace("result 2 32768", "result 2 0"),
            rows.replace(" 6\n", " 0\n"), rows.replace("prompts 0", "prompts 1"),
            "".join([one[1], one[0], *one[2:], *two, *three]),
            concurrent, "".join(three) + concurrent,
            rows.replace("3 drops 0 0 0", "3 drops 1 0 0"),
            rows.replace("drops 1 0 0", "drops 0 1 0"),
            rows.replace("drops 1 1 0", "drops 1 1 1"),
            rows.replace("drops 1 1 1", "drops 1 1 0"),
            rows.replace("drops 1 1 1", "drops 1 1 2"),
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + bad, "")

    def test_batch_transcript(self):
        case, digest = "stack-conversation", "a" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        rows = []
        for bits, status in [(32768, 9), (0, 6), (0, 19), (0, 4), (0, 4), (0, 4),
                             (0, 4), (0, 7), (0, 5), (1, 31), (1, 6), (0, 6)]:
            rows.append(f"1 event pam_sm_authenticate A {bits} {bits & 1} 1 {status}\n")
            rows.append(f"1 result pam_authenticate {bits} {status}\n")
        rows.append("1 batches 11 reference 11 reads 3\n")
        report = head + "".join(rows)
        policies.check_stack(case, digest, report, "")
        for i, line in enumerate(rows):
            for replacement in ("", line + line, line.rsplit(" ", 1)[0] + " 99\n"):
                with self.subTest(index=i), self.assertRaises(ValueError):
                    altered = rows[:i] + [replacement] + rows[i + 1:]
                    policies.check_stack(case, digest, head + "".join(altered), "")
        for bad in (report + "1 extra\n", report.replace("batches 11", "batches 12"),
                    report.replace("reference 11", "reference 10")):
            with self.assertRaises(ValueError):
                policies.check_stack(case, digest, bad, "")
        with self.assertRaises(ValueError):
            policies.check_stack(case, digest, report, "extra")

    def test_prompt_transcript(self):
        case, digest = "stack-prompt", "a" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        rows = []
        for handle, bits, status in [
            (1, 32768, 9), (1, 1, 31), (2, 32768, 9), (2, 0, 6), (2, 0, 6),
            (2, 0, 4), (2, 0, 19), (2, 0, 7), (2, 0, 5), (2, 0, 31), (1, 1, 6),
        ]:
            rows.append(f"{handle} event pam_sm_authenticate A {bits} {bits & 1} 1 {status}\n")
            rows.append(f"{handle} result pam_authenticate {bits} {status}\n")
            if handle == 2 and status == 31:
                rows.append("2 prompts 7 reference 7\n")
        rows.append("1 prompts 2 reference 2\n")
        report = head + "".join(rows)
        policies.check_stack(case, digest, report, "")
        for i, line in enumerate(rows):
            for replacement in ("", line + line, line.rsplit(" ", 1)[0] + " 99\n"):
                with self.subTest(index=i), self.assertRaises(ValueError):
                    altered = rows[:i] + [replacement] + rows[i + 1:]
                    policies.check_stack(case, digest, head + "".join(altered), "")
        for bad in (head + "".join(rows[:4] + rows[-3:] + rows[4:-3]), report + "2 extra\n"):
            with self.assertRaises(ValueError):
                policies.check_stack(case, digest, bad, "")
        with self.assertRaises(ValueError):
            policies.check_stack(case, digest, report, "extra")

    def test_reply_transcript(self):
        case, digest = "stack-reply", "a" * 64
        head = f"identity {case} {digest} 12:1 55\n"
        rows = [
            "1 event pam_sm_authenticate A 0 0 1 6\n", "1 result pam_authenticate 0 6\n",
            "1 reply 0 0\n", "1 reply 1 0\n", "1 reply 2 19\n", "1 reply 3 30\n",
            "1 transferred 2 discarded 2\n", "1 prompts 4\n",
        ]
        self.assertEqual(policies.policy(case), "auth required /fixture.so A stack-reply\n")
        policies.check_stack(case, digest, head + "".join(rows), "")
        for i, line in enumerate(rows):
            for replacement in ("", line + line, line.rsplit(" ", 1)[0] + " 9\n"):
                with self.subTest(index=i), self.assertRaises(ValueError):
                    altered = rows[:i] + [replacement] + rows[i + 1:]
                    policies.check_stack(case, digest, head + "".join(altered), "")

    def test_password_transcripts(self):
        digest = "d" * 64
        for name in ("stack-password", "stack-authtok"):
            head = f"identity {name} {digest} 12:1 99\n"
            rows = "".join(f"1 {line}\n" for line in policies.EXPECTED[name]["1"])
            policies.check_stack(name, digest, head + rows, "")
            for bad in (rows.replace(" B ", " A "), rows.replace(" 20\n", " 31\n"),
                        rows.replace("prompts ", "prompts 9"), rows + "1 extra\n"):
                with self.assertRaises(ValueError):
                    policies.check_stack(name, digest, head + bad, "")
            with self.assertRaises(ValueError):
                policies.check_stack(name, digest, head + rows, "diagnostic")
        events = policies.EXPECTED["stack-password"]["1"]
        resume = events.index("result pam_chauthtok 32 31")
        self.assertEqual(events[resume + 1:resume + 3],
                         ["prompts 3", "event pam_sm_chauthtok B 8224 6 1 6"])
        self.assertIn("result pam_chauthtok 0 24", events)
        self.assertIn("result pam_chauthtok 0 7", events)

    def test_token_transcripts(self):
        digest = "a" * 64
        for case, flags, prompts in [
            ("stack-token", [32768, 0, 1, 1048576, 1048577], 4),
            ("stack-first", [0], 0),
        ]:
            head = f"identity {case} {digest} 12:1 55\n"
            lines = []
            for bits in flags:
                lines.append(f"1 event pam_sm_authenticate A {bits} {bits & 1} 1 6\n")
                lines.append(f"1 result pam_authenticate {bits} 6\n")
            lines.append(f"1 prompts {prompts}\n")
            report = head + "".join(lines)
            loaded, handles = policies.check_stack(case, digest, report, "")
            self.assertEqual(loaded, digest)
            self.assertEqual(handles, {"1": [line.removeprefix("1 ").rstrip() for line in lines]})
            for i, line in enumerate(lines):
                changed = line.rsplit(" ", 1)[0] + " 3\n"
                for replacement in ("", line + line, changed, "2" + line[1:]):
                    bad = "".join(lines[:i] + [replacement] + lines[i + 1:])
                    with self.subTest(case=case, index=i), self.assertRaises(ValueError):
                        policies.check_stack(case, digest, head + bad, "")
                if i:
                    swapped = lines.copy()
                    swapped[i - 1], swapped[i] = swapped[i], swapped[i - 1]
                    with self.subTest(case=case, swap=i), self.assertRaises(ValueError):
                        policies.check_stack(case, digest, head + "".join(swapped), "")
            for bad in [
                report.replace(case, "stack-full"), report.replace(digest, "b" * 64),
                report.replace("12:1", "12:0"), report.replace(" A ", " B "),
                report.replace(" A 0 0 1 ", " A 0 0 3 "), report.replace(" A 0 0 ", " A 0 1 "),
                report.replace("authenticate 0 6", "authenticate 1 6"),
                report.replace(" 6\n", " 0\n"), report.replace("authenticate", "setcred"),
                report.replace(f"prompts {prompts}", f"prompts {prompts + 1}"), report[:-1],
            ]:
                with self.subTest(case=case), self.assertRaises(ValueError):
                    policies.check_stack(case, digest, bad, "")
            for extra, stderr in [("1 unexpected-data\n", ""), ("", "unexpected-data")]:
                with self.assertRaises(ValueError) as error:
                    policies.check_stack(case, digest, report + extra, stderr)
                self.assertNotIn("unexpected-data", str(error.exception))

    def test_skipped_callback_is_not_coverage(self):
        case = "stack-optional"
        digest = "f" * 64
        head = f"identity {case} {digest} 12:1 88\n"
        first = "1 event pam_sm_acct_mgmt A 0 0 1 25\n"
        second = "1 event pam_sm_acct_mgmt B 0 0 1 0\n"
        success = "1 result pam_acct_mgmt 0 0\n1 prompts 0\n"
        for events in [first, second, "", second + first, first + second + second]:
            with self.subTest(events=events), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + events + success, "")

    def test_stack_policy_is_exact_before_launch(self):
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "sentinel"
            path.touch()
            module = isolate.Module(path, isolate.digest(path))
            case = "stack-required"
            good = ("account required /fixture.so A stack-required\n"
                    "account required /fixture.so B stack-required\n")
            user = ("auth required /fixture.so A stack-user\n"
                    "password required /fixture.so A stack-user\n")
            message = "auth required /fixture.so A stack-message\n"
            prompt = "auth required /fixture.so A stack-prompt\n"
            batch = "auth required /fixture.so A stack-conversation\n"
            environment = "account required /fixture.so A stack-env\n"
            data = "account required /fixture.so A stack-data\n"
            token = "auth required /fixture.so A stack-token\n"
            first = "auth required /fixture.so A stack-first use_first_pass\n"
            with patch.object(isolate, "bounded_run") as launch:
                for name, content in [
                    ("stack-unknown", good), ("stack-optional", good),
                    ("stack-user", user.replace(" A ", " B ")), ("stack-user", user + good),
                    ("stack-message", message.replace("auth", "account")),
                    ("stack-message", message.replace(" A ", " B ")), ("stack-message", message * 2),
                    ("stack-env", environment.replace("account", "auth")),
                    ("stack-env", environment.replace("required", "optional")),
                    ("stack-env", environment.replace(" A ", " B ")), ("stack-env", environment * 2),
                    ("stack-data", data.replace("account", "auth")),
                    ("stack-data", data.replace("required", "optional")),
                    ("stack-data", data.replace(" A ", " B ")), ("stack-data", data * 2),
                    ("stack-data", data + "account include other\n"), ("stack-data", environment),
                    ("stack-token", first), ("stack-first", token),
                    ("stack-token", token.replace("\n", " use_first_pass\n")),
                    ("stack-first", first.replace(" use_first_pass", "")),
                    ("stack-first", first.replace("use_first_pass", "try_first_pass")),
                    ("stack-message", message.replace("\n", " use_first_pass\n")),
                    (case, good + "account include other\n"),
                    (case, good.replace("/fixture.so", "fixture.so")), (case, good.replace(" B ", " A ")),
                    (case, good + "\0"), (case, run.DIRECT_POLICY),
                ]:
                    with self.subTest(case=name, content=content), self.assertRaises(ValueError):
                        isolate.run_case(path, module, content, name, GUEST)
                for name, exact in [("stack-token", token), ("stack-first", first),
                                    ("stack-prompt", prompt), ("stack-conversation", batch)]:
                    for content in [
                        exact * 2, exact.rstrip(), exact + "auth include other\n",
                        exact.replace(" A ", " B "), exact.replace("auth", "password"),
                        exact.replace("required", "optional"), exact.replace("/fixture", "fixture"),
                        exact.replace("\n", " extra\n"),
                    ]:
                        with self.subTest(case=name, content=content), self.assertRaises(ValueError):
                            isolate.run_case(path, module, content, name, GUEST)
                launch.assert_not_called()
            self.assertEqual(policies.policy(case), good)
            self.assertEqual(policies.policy("stack-user"), user)
            self.assertEqual(policies.policy("stack-message"), message)
            self.assertEqual(policies.policy("stack-prompt"), prompt)
            self.assertEqual(policies.policy("stack-conversation"), batch)
            self.assertEqual(policies.policy("stack-env"), environment)
            self.assertEqual(policies.policy("stack-data"), data)
            self.assertEqual(policies.policy("stack-token"), token)
            self.assertEqual(policies.policy("stack-first"), first)

    def test_stack_phases_and_application_flags(self):
        case = "stack-full"
        digest = "d" * 64
        header = f"identity {case} {digest} 12:1 42\n"
        rows = [
            "1 event pam_sm_authenticate A 32768 0 1 0", "1 result pam_authenticate 32768 0",
            "1 event pam_sm_setcred A 2 1 1 0", "1 result pam_setcred 0 0",
            "1 event pam_sm_acct_mgmt A 0 0 1 0", "1 result pam_acct_mgmt 0 0",
            "1 event pam_sm_open_session A 0 0 1 0", "1 result pam_open_session 0 0",
            "1 event pam_sm_close_session A 32768 0 1 0", "1 result pam_close_session 32768 0",
            "1 event pam_sm_setcred A 4 2 1 0", "1 result pam_setcred 4 0",
            "1 event pam_sm_chauthtok A 16416 5 1 0", "1 event pam_sm_chauthtok A 8224 6 1 0",
            "1 result pam_chauthtok 32 0", "1 prompts 0",
        ]
        report = header + "\n".join(rows) + "\n"
        policies.check_stack(case, digest, report, "")
        for row in rows:
            with self.subTest(row=row), self.assertRaises(ValueError):
                policies.check_stack(case, digest, report.replace(row + "\n", ""), "")
        for bad in [
            report.replace("setcred 0", "setcred 2"), report.replace("A 2 1", "A 0 1"),
            report.replace("A 2 1", "A 2 2"), report.replace(rows[12], rows[13]),
            report.replace(rows[13], rows[13] + "\n" + rows[13]),
            report.replace("stack-full", "stack-repeat"),
            header + "\n".join(rows[:12] + [rows[13], rows[12]] + rows[14:]) + "\n",
        ]:
            with self.subTest(report=bad), self.assertRaises(ValueError):
                policies.check_stack(case, digest, bad, "")

    def test_concurrent_handle_coverage(self):
        case = "stack-parallel"
        digest = "c" * 64
        head = f"identity {case} {digest} 12:1 2\n"
        one = ["1 event pam_sm_acct_mgmt A 0 0 1 0\n", "1 result pam_acct_mgmt 0 0\n",
               "1 event pam_sm_acct_mgmt A 32768 0 1 0\n", "1 result pam_acct_mgmt 32768 0\n",
               "1 prompts 0\n"]
        two = ["2 event pam_sm_acct_mgmt A 0 0 3 0\n", "2 result pam_acct_mgmt 0 0\n",
               "2 event pam_sm_acct_mgmt A 32768 0 3 6\n", "2 result pam_acct_mgmt 32768 6\n",
               "2 prompts 0\n"]
        interleaved = "".join(b + a for a, b in zip(one, two))
        policies.check_stack(case, digest, head + interleaved, "")
        for bad in ["".join(one), "".join(two), interleaved.replace(" 0 3 ", " 0 1 "),
                    interleaved.replace("2 result", "1 result"),
                    interleaved.replace("2 prompts", "1 prompts")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + bad, "")
        for row in one + two:
            with self.subTest(row=row), self.assertRaises(ValueError):
                policies.check_stack(case, digest, head + interleaved.replace(row, ""), "")

    def test_panic_hook_and_independent_next_call(self):
        results = "pam_sm_authenticate 4 1\npam_sm_authenticate 25 1\n"
        location = "\nthread '<unnamed>' panicked at fixture.rs:10:2:\n"
        note = "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
        ordinary = location + "fixture unwind\n" + note
        disposal = location + "Box<dyn Any>\n" + note + location + "fixture disposal\n"
        run.check_direct("panic", results, ordinary)
        run.check_direct("panic-drop", results, disposal)
        for bad in ["", ordinary, disposal + "probe-first", disposal + "probe-user-42",
                    disposal.replace("fixture disposal", "pamlume-test")]:
            with self.subTest(stderr=bad), self.assertRaises(ValueError):
                run.check_direct("panic-drop", results, bad)
        for bad in [results.splitlines()[0] + "\n", results.replace("25 1", "4 1"),
                    results.replace("4 1", "4 0")]:
            with self.subTest(output=bad), self.assertRaises(ValueError):
                run.check_direct("panic", bad, ordinary)
