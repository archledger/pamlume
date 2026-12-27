# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build Linux-PAM test consumers and run native cases only inside Bubblewrap."""

import argparse
import json
import os
import re
import subprocess
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory

from native import isolate, policies, profiles


ROOT = Path(__file__).resolve().parents[1]
CONSUMERS = ROOT / "tests" / "consumers"
TARGET = "fixture"
ENTRIES = {
    "Authentication": ("pam_sm_authenticate", "pam_sm_setcred"),
    "Account": ("pam_sm_acct_mgmt",),
    "Session": ("pam_sm_open_session", "pam_sm_close_session"),
    "Password": ("pam_sm_chauthtok",),
}
ALL_ENTRIES = tuple(name for group in ENTRIES.values() for name in group)
MARKER = "pamlume_module_registration"
BRIDGES = (
    "authenticate", "set_credentials", "check_account",
    "open_session", "close_session", "change_token",
)
SELECTION = "Probe: Authentication, Session"
DIRECT_POLICY = "session required /fixture.so\n"
BUILD_ENV = {"PATH": "/usr/bin", "LC_ALL": "C"}
DRIVER_FLAGS = (
    "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wshadow", "-UNDEBUG", "-pthread",
    "-Wl,--export-dynamic-symbol=pamlume_test_event", "-Wl,--export-dynamic-symbol=pamlume_test_return",
    "-Wl,--export-dynamic-symbol=pamlume_test_drop",
)


def driver_flags(runtime):
    return (*DRIVER_FLAGS, "-DPAMLUME_MUSL") if runtime.musl else DRIVER_FLAGS


def require_cases(expected, observed):
    if not expected or len(set(expected)) != len(expected) or sorted(expected) != sorted(observed):
        raise ValueError(f"expected {expected}, observed {observed}")


def version(*command, env=BUILD_ENV):
    output = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True,
                            check=True, timeout=30).stdout.strip()
    if not output:
        raise ValueError(f"no version evidence for {command[0]}")
    return output


def rust_tools(toolchain):
    home = Path.home()
    env = dict(BUILD_ENV, HOME=str(home), RUSTUP_AUTO_INSTALL="0")
    if "RUSTUP_HOME" in os.environ:
        env["RUSTUP_HOME"] = os.environ["RUSTUP_HOME"]
    rustup = home / ".cargo/bin/rustup"
    return tuple(version(rustup, "which", "--toolchain", toolchain, tool, env=env)
                 for tool in ("cargo", "rustc"))


def cargo_environment(project, rustc):
    # Cargo searches from its working directory to / even with an empty CARGO_HOME.
    project = project.resolve(strict=True)
    for directory in (project, *project.parents):
        for name in ("config", "config.toml"):
            try:
                (directory / ".cargo" / name).lstat()
            except FileNotFoundError:
                continue
            raise ValueError("unexpected Cargo config in consumer build hierarchy")
    home = project / "cargo-home"
    home.mkdir()
    return dict(BUILD_ENV, RUSTC=rustc, CARGO_HOME=str(home),
                CARGO_TARGET_DIR=str(project / "target"), CARGO_TERM_COLOR="never")


def revision():
    head = version("git", "rev-parse", "--verify", "HEAD")
    status = subprocess.run(["git", "status", "--porcelain=v1", "--untracked-files=all"],
                            cwd=ROOT, env=BUILD_ENV, capture_output=True, check=True, timeout=30)
    return {"revision": head, "state": "dirty" if status.stdout else "clean"}


def environment(args):
    runtime = profiles.load_profile(getattr(args, "profile_id", profiles.DEFAULT))
    if args.command != "compile":
        packages = runtime.validate(version)
    cargo, rustc = rust_tools(args.toolchain)
    rust = version(rustc, "-vV").splitlines()
    if [line for line in rust if line.startswith("host:")] != [f"host: {runtime.target}"]:
        raise ValueError("unsupported Rust target")
    info = {**revision(), "rustc": rust, "cargo": version(cargo, "-V"),
            "build_environment": BUILD_ENV, "target": runtime.target,
            "profile_id": runtime.name,
            "rustflags": list(runtime.rustflags), "cargo_config": "private home, no ancestor config",
            "profile": args.profile, "features": [], "command": args.command,
            "toolchain": args.toolchain, "build": "--locked --offline --message-format=json --quiet"}
    if args.profile == "release":
        info["build"] += " --release"
    if args.command != "compile":
        info.update(packages=packages, cc=version("cc", "--version").splitlines()[0],
                    cflags=driver_flags(runtime), libraries=["pam", "dl", "md"],
                    profile_sha256=profiles.APPROVED[runtime.name],
                    headers={Path(p).name: value for p, value in runtime.headers.items()},
                    runtime=dict(runtime.runtime), tools=dict(runtime.tools))
    return info


def require_finished(messages, success):
    finished = [m for m in messages if m["reason"] == "build-finished"]
    if (len(finished) != 1 or finished[0] is not messages[-1]
            or finished[0]["success"] is not success):
        raise ValueError(f"expected a single terminal build-finished (success={success})")


def select_cdylib(messages, package_id, target, root) -> Path:
    """Require the newly linked Linux library in this build's profile directory."""
    require_finished(messages, True)
    matches = [
        m for m in messages
        if m["reason"] == "compiler-artifact" and m["package_id"] == package_id
        and m["target"]["name"] == target
        and m["target"]["kind"] == ["cdylib"]
        and m["target"]["crate_types"] == ["cdylib"]
    ]
    if len(matches) != 1 or matches[0].get("fresh") is not False:
        raise ValueError(f"expected one new cdylib for {package_id} / {target}")
    libraries = [Path(f) for f in matches[0]["filenames"] if f.endswith(".so")]
    expected = root.resolve() / f"lib{target}.so"
    if libraries != [expected] or expected.resolve() != expected or not expected.is_file():
        raise ValueError(f"expected only {expected}, got {libraries}")
    return libraries[0]


def require_rejection(messages, returncode, stderr, package_id, expected):
    """Allow only the intended consumer diagnostics, even on a failed build."""
    require_finished(messages, False)
    code, items = expected
    errors = []
    for event in messages:
        if event["reason"] == "compiler-artifact" and event["package_id"] == package_id:
            raise ValueError("unexpected consumer artifact from rejected build")
        if event["reason"] != "compiler-message":
            continue
        diag = event["message"]
        if diag["level"] == "failure-note":
            continue
        if (event["package_id"] != package_id or event["target"]["name"] != TARGET
                or diag["level"] != "error" or (code != "prompt" and (diag["code"] or {}).get("code") != code)):
            raise ValueError(f"unexpected diagnostic: {diag['message']}")
        errors.append(diag)

    summary = f"error: could not compile `{TARGET}` (lib) due to {len(errors)} previous error"
    if len(errors) != 1:
        summary += "s"
    if returncode != 101 or stderr.strip() not in ("", summary):
        raise ValueError(f"unexpected Cargo failure ({returncode}): {stderr}")

    if code == "prompt":
        site, expected_errors = items
        remaining = expected_errors.copy()
        for error in errors:
            actual = ((error["code"] or {}).get("code"), error["message"])
            if (actual not in remaining or not any(
                    line["text"].strip().endswith(site) for span in error["spans"]
                    if span.get("is_primary") and span.get("file_name") == "lib.rs"
                    for line in span["text"])):
                raise ValueError(f"unexpected prompt diagnostic: {actual}")
            remaining.remove(actual)
        if remaining:
            raise ValueError(f"missing prompt diagnostics: {remaining}")
        return

    if code in ("E0133", "E0428"):
        # Each affected function must have its own diagnostic.
        pattern = (r"call to unsafe function `pamlume::__private::(\w+)` is unsafe"
                   r"(?: and requires unsafe block)?" if code == "E0133"
                   else r"the name `(\w+)` is defined multiple times")
        actual = []
        for error in errors:
            name = re.fullmatch(pattern, error["message"])
            if not name:
                raise ValueError(f"unexpected {code}: {error['message']}")
            actual.append(name[1])
        if sorted(actual) != sorted(items):
            raise ValueError(f"expected {code} for {items}, got {actual}")
        return

    if code == "E0521":
        if not errors:
            raise ValueError(f"missing diagnostic: {expected}")
        for error in errors:
            labels = [s["label"] or "" for s in error["spans"] if s.get("is_primary")]
            if (error["message"] != "borrowed data escapes outside of associated function"
                    or f"{items[1]} the associated function body here" not in labels
                    or not any(label.endswith("must outlive `'static`") for label in labels)):
                raise ValueError(f"expected {expected} in primary escape diagnostic")
        return

    if len(errors) != 1:
        raise ValueError(f"expected one diagnostic for {expected}")
    error, = errors
    primary = error["message"]
    if code == "E0046":
        missing = f"missing: `{items[0]}`"
        valid = primary in (missing, f"not all trait items implemented, {missing}")
    elif code is None:
        message = {
            (MARKER, "already defined"): f"symbol `{MARKER}` is already defined",
            ("at least one PAM service group",): "select at least one PAM service group",
            ("unknown PAM service group: Unknown",): "unknown PAM service group: Unknown",
        }[items]
        valid = primary == message
    elif code == "E0277" and items == ("Unimplemented", "Account"):
        valid = primary == "the trait bound `Unimplemented: Account` is not satisfied"
    elif code == "E0277":
        # Send/Sync name the inner pointer. The primary source identifies the tested bound.
        trait, _, bound = items
        message = {
            "Clone": "the trait bound `pamlume::Context<'_>: Clone` is not satisfied",
            "Send": "`NonNull<c_void>` cannot be sent between threads safely",
            "Sync": "`NonNull<c_void>` cannot be shared between threads safely",
        }[trait]
        site = f"{bound.strip('`')}::<Context<'_>>();"
        valid = (primary == message
                 and any(line["text"].strip() == site for span in error["spans"]
                         if span.get("is_primary") and span.get("file_name") == "lib.rs"
                         for line in span["text"])
                 and any(c["level"] == "note" and c["message"] == f"required by a bound in {bound}"
                         for c in error["children"]))
    else:
        raise ValueError(f"unknown rejection: {expected}")
    if not valid:
        raise ValueError(f"expected {expected}, got {primary}")


def build_cdylib(project, source, toolchain, profile, *, edition="2021",
                 dependency="pamlume", rejection=None, with_fixture=True,
                 dependency_root=ROOT, rustflags=()):
    """Create a fresh consumer. The caller owns the directory and artifact lifetime."""
    project.mkdir()
    (project / "Cargo.toml").write_text(f"""\
[workspace]

[package]
name = "{TARGET}"
version = "0.1.0"
edition = "{edition}"
publish = false

[lib]
path = "lib.rs"
crate-type = ["cdylib"]

[dependencies]
{dependency} = {{ package = "pamlume", path = {json.dumps(str(dependency_root))} }}
""")
    (project / "lib.rs").write_text("#![deny(warnings, unsafe_op_in_unsafe_fn)]\n" + source)
    if with_fixture:
        for name in ("fixture.rs", "decision.rs"):
            (project / name).write_bytes((CONSUMERS / name).read_bytes())
    target_dir = project.resolve() / "target"
    cargo_bin, rustc = rust_tools(toolchain)
    env = cargo_environment(project, rustc)
    if rustflags:
        env["RUSTFLAGS"] = " ".join(rustflags)

    def cargo(*args, check=True):
        return subprocess.run(
            [cargo_bin, *args], cwd=project, env=env,
            capture_output=True, text=True, timeout=60, check=check,
        )

    cargo("generate-lockfile", "--offline")
    metadata = cargo("metadata", "--locked", "--offline", "--format-version=1", "--no-deps")
    package, = json.loads(metadata.stdout)["packages"]
    flags = ["--release"] if profile == "release" else []
    result = cargo("build", "--locked", "--offline", "--message-format=json", "--quiet",
                   *flags, check=False)
    messages = [json.loads(line) for line in result.stdout.splitlines()]
    try:
        if rejection:
            require_rejection(messages, result.returncode, result.stderr, package["id"], rejection)
            return None
        if result.returncode:
            raise ValueError(f"Cargo build exited {result.returncode}")
        return select_cdylib(messages, package["id"], TARGET, target_dir / profile)
    except ValueError as error:
        diagnostics = "".join(m["message"]["rendered"] for m in messages
                              if m["reason"] == "compiler-message")
        raise ValueError(f"{error}\n{diagnostics}{result.stderr}") from error


def module_source(groups):
    source = (CONSUMERS / "module.rs").read_text()
    return source + f"\npamlume::export_module!(Probe: {', '.join(groups)});\n"


def negative_cases():
    # Each tuple names a single edit to the common passing control, followed
    # by the expected diagnostic code and the items it must identify.
    for method in ("close_session", "set_credentials"):
        item = f"fn {method}"
        yield f"missing {method}", item, f"#[cfg(any())] {item}", "E0046", (method,)
    yield "missing trait", SELECTION, "Unimplemented: Account", "E0277", ("Unimplemented", "Account")
    yield "empty", SELECTION, "Probe:", None, ("at least one PAM service group",)
    yield "no arguments", f"super::{SELECTION}", "", None, ("at least one PAM service group",)
    for groups in ("Unknown", "Account, Unknown"):
        yield groups, SELECTION, f"Probe: {groups}", None, ("unknown PAM service group: Unknown",)
    for group, symbols in ENTRIES.items():
        other = "Session" if group == "Account" else "Account"
        repeated = f"Probe: {group}, {other}, {group},"
        yield f"repeat {group}", SELECTION, repeated, "E0428", symbols
    duplicate = (MARKER, "already defined")
    second = "mod second { pamlume::export_module!(super::BorrowCheck: Account); }\n"
    yield "duplicate across modules", "mod first", second + "mod first", None, duplicate
    same_scope = "pamlume::export_module!(super::Probe: Password);"
    yield "duplicate in same module", "mod first {", "mod first { " + same_scope, None, duplicate
    for arg in ("ctx", "args", "args.as_slice().first().copied()"):
        expected = ("borrowed data escapes", f"`{arg.split('.')[0]}` escapes", "'static")
        yield f"escape {arg}", f"scoped({arg})", f"retain({arg})", "E0521", expected
    for trait in ("Clone", "Send", "Sync"):
        bound = f"require_{trait.lower()}"
        expected = (trait, "Context", f"`{bound}`")
        yield trait, f"{bound}::<Status>", f"{bound}::<Context<'_>>", "E0277", expected
    yield "safe raw calls", "unsafe {", "{", "E0133", BRIDGES


def view_rejections(role, view):
    site = f"check_{role}::<pamlume::{view}<'_>>();"
    # Reply and Replies require qualification in the compiler diagnostic.
    label = "pamlume::Reply" if view == "Reply" else view
    for trait, message in {
        "Clone": f"the trait bound `{label}<'_>: Clone` is not satisfied",
        "Copy": f"the trait bound `{label}<'_>: Copy` is not satisfied",
        "Send": "`*const ()` cannot be sent between threads safely",
        "Sync": "`*const ()` cannot be shared between threads safely",
        "Debug": f"`{label}<'_>` doesn't implement `Debug`",
        "Display": f"`{label}<'_>` doesn't implement `std::fmt::Display`",
    }.items():
        bound = f"std::fmt::{trait}" if trait in ("Debug", "Display") else trait
        check = f"check_{role}<T: "
        yield trait, check + "Sized", check + bound, site, [("E0277", message)]


def prompt_rejections():
    yield from view_rejections("reply", "Reply")
    reader = "|reply| reply.expose_bytes().len()"
    lifetime = (None, "lifetime may not live long enough")
    yield "escape", reader, "|reply| reply", "|reply| reply);", [lifetime]
    yield "bytes", reader, "|reply| reply.expose_bytes()", "|reply| reply.expose_bytes());", [
        lifetime, ("E0515", "cannot return value referencing function parameter `reply`")]
    yield "overlap", reader, "|_| ctx.service()", "|_| ctx.service());", [
        ("E0501", "cannot borrow `*ctx` as mutable because previous closure requires unique access"),
        ("E0500", "closure requires unique access to `*ctx` but it is already borrowed")]


def batch_rejections():
    site = "check_batch::<pamlume::Replies<'static>>();"
    for trait in ("Send", "Sync"):
        yield trait, "'static + Sized", "'static + " + trait, site, [
            ("E0277", "`NonNull<pamlume::native::Response>` cannot be shared between threads safely")]
    reader = "|batch| batch.get(0).is_some()"
    lifetime = (None, "lifetime may not live long enough")
    borrow = ("E0515", "cannot return value referencing function parameter `batch`")
    yield "escape", reader, "|batch| batch", "|batch| batch);", [lifetime]
    yield "get", reader, "|batch| batch.get(0)", "|batch| batch.get(0));", [lifetime, borrow]
    bytes_reader = "|batch| batch.get(0).unwrap().expose_bytes()"
    yield "bytes", reader, bytes_reader, bytes_reader + ");", [
        lifetime, borrow, ("E0515", "cannot return value referencing temporary value")]
    yield "overlap", reader, "|_| ctx.service()", "|_| ctx.service());", [
        ("E0501", "cannot borrow `*ctx` as mutable because previous closure requires unique access"),
        ("E0500", "closure requires unique access to `*ctx` but it is already borrowed")]


def password_rejections():
    for role, other in (("old", "new"), ("new", "old")):
        for name, *edit in view_rejections(role, f"{role.title()}Password"):
            yield f"{role} {name}", *edit
        reader = f"|{role}| {role}.expose_bytes().len()"
        lifetime = (None, "lifetime may not live long enough")
        yield f"{role} escape", reader, f"|{role}| {role}", f"|{role}| {role});", [lifetime]
        borrow = f"|{role}| {role}.expose_bytes()"
        yield f"{role} bytes", reader, borrow, borrow + ");", [
            lifetime, ("E0515", f"cannot return value referencing function parameter `{role}`")]
        yield f"{role} overlap", reader, "|_| ctx.service()", "|_| ctx.service());", [
            ("E0500", "closure requires unique access to `*ctx` but it is already borrowed")]
        substitute = f"|{role}| {{ let _: pamlume::{other.title()}Password<'_> = {role}; }}"
        yield f"{role} substitute", reader, substitute, substitute + ");", [
            ("E0308", "mismatched types")]


def compile_cases():
    cases = []
    examples = {**ENTRIES, "Maintenance": ENTRIES["Account"] + ENTRIES["Session"]}

    def add(name, source, symbols, **options):
        cases.append((name, source, symbols, options))

    for edition in ("2021", "2024"):
        for size in range(1, len(ENTRIES) + 1):
            for groups in combinations(ENTRIES, size):
                if edition == "2024" and groups == ("Authentication", "Password"):
                    groups = tuple(reversed(groups))
                    name = "reordered subset"
                elif size == len(ENTRIES):
                    name = "all groups" if edition == "2021" else "all groups 2024"
                elif size == 1 and edition == "2021":
                    name = f"only {groups[0]} with extra traits"
                else:
                    name = f"{', '.join(groups)} {edition}"
                symbols = tuple(s for group in groups for s in ENTRIES[group])
                add(name, module_source(groups), symbols, edition=edition)
        for name, symbols in examples.items():
            source = (ROOT / "examples" / f"{name.lower()}.rs").read_text()
            add(f"example {name} {edition}", source, symbols, edition=edition, with_fixture=False)
        add(f"renamed Session {edition}", (CONSUMERS / "session.rs").read_text(), ENTRIES["Session"],
            dependency="renamed", edition=edition)

    example, = re.findall(r"^```rust\n(.*?)^```$", (ROOT / "README.md").read_text(), re.M | re.S)
    add("README Session", example, ENTRIES["Session"], with_fixture=False)
    control = (CONSUMERS / "module.rs").read_text() + (CONSUMERS / "negative.rs").read_text()
    control += f"\nmod first {{ pamlume::export_module!(super::{SELECTION}); }}\n"
    add("negative control", control, ENTRIES["Authentication"] + ENTRIES["Session"])
    for name, before, after, code, items in negative_cases():
        if control.count(before) != 1:
            raise ValueError(f"{name}: expected one edit site for {before!r}")
        add(f"rejected {name}", control.replace(before, after), None, rejection=(code, items))

    add("negative control 2024", control, ENTRIES["Authentication"] + ENTRIES["Session"],
        edition="2024")
    for edition in ("2021", "2024"):
        for kind, rejected in (("prompt", prompt_rejections), ("batch", batch_rejections),
                               ("password", password_rejections)):
            for name, before, after, site, errors in rejected():
                if control.count(before) != 1:
                    raise ValueError(f"{name}: expected one edit site for {before!r}")
                add(f"rejected {kind} {name} {edition}", control.replace(before, after), None,
                    edition=edition, rejection=("prompt", (site, errors)))

    # 30 group sets, 10 examples, 2 renamed, README, 2 controls and 90 rejections.
    if len(cases) != 135:
        raise ValueError("incomplete consumer selection")
    return cases


def compile_suite(toolchain, profile, runtime):
    cases = compile_cases()
    expected = [name for name, *_ in cases]
    print(f"compile expected {len(expected)}: {json.dumps(expected)}", flush=True)
    observed = []
    for name, source, symbols, options in cases:
        with TemporaryDirectory(prefix="pamlume-") as scratch:
            path = build_cdylib(Path(scratch) / TARGET, source, toolchain, profile,
                                rustflags=runtime.rustflags, **options)
            if symbols:
                module = isolate.inspect_module(path, symbols)
                print(f"artifact: {name} sha256={module.digest}")
        observed.append(name)
        print(f"ok: {name}", flush=True)
    require_cases(expected, observed)
    print(f"compile observed {len(observed)}: {json.dumps(observed)}")


def direct_cases(session):
    if session:
        return tuple("session-" + name for name in ENTRIES["Session"])
    return (*ALL_ENTRIES, "panic", "panic-drop")


def check_direct(case, output, stderr):
    if case not in direct_cases(case.startswith("session-")):
        raise ValueError(f"unknown direct case: {case}")
    entry = case.removeprefix("session-")
    diagnostics = ""
    if case in ("panic", "panic-drop"):
        entry = "pam_sm_authenticate"
        expected = [(4, 1), (25, 1)]
        # The two supported compilers differ on the thread ID in the default hook.
        location = r"\nthread '<unnamed>'(?: \(2\))? panicked at fixture\.rs:\d+:\d+:\n"
        note = "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
        diagnostics = location + ("fixture unwind\n" if case == "panic" else "Box<dyn Any>\n") + note
        if case == "panic-drop":
            diagnostics += location + "fixture disposal\n"
    else:
        status = {"pam_sm_authenticate": 25, "pam_sm_setcred": 17, "pam_sm_acct_mgmt": 6,
                  "pam_sm_open_session": 14, "pam_sm_close_session": 14, "pam_sm_chauthtok": 20}
        expected = [(25, 1)] * 2 + [(3, 0)] * 4 + [(status[entry], 1)] + [(25, 1)] * 2
        if entry == "pam_sm_authenticate":
            expected += [(3, 1)]  # No active driver script.
            expected += [(code, 1) for code in range(32)]
        elif entry == "pam_sm_setcred":
            expected += [(17, 0)] * 4 + [(3, 0)] + [(25, 1)] * 8
        elif entry == "pam_sm_chauthtok":
            expected += [(3, 0)] * 5 + [(25, 1)] * 4
    if output != "".join(f"{entry} {status} {calls}\n" for status, calls in expected):
        raise ValueError(f"{case}: unexpected direct results")
    if not re.fullmatch(diagnostics, stderr):
        raise ValueError(f"{case}: unexpected diagnostics")


def build_driver(root, runtime):
    driver = root / "driver"
    source = ROOT / "tests" / "native" / "driver.c"
    subprocess.run(["cc", *driver_flags(runtime), source.name,
                    "-o", driver.resolve(), "-lpam", "-ldl", "-lmd"],
                   cwd=source.parent, env=BUILD_ENV, check=True, timeout=30)
    return driver


def password_reference(root, runtime):
    source = ROOT / "tests" / "native" / "password.h"
    module = root / "reference.so"
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wshadow",
                    "-UNDEBUG", "-fPIC", "-shared", "-DPASSWORD_REFERENCE", "-x", "c",
                    source, "-o", module, "-lpam"], env=BUILD_ENV, check=True, timeout=30)
    runtime.check_elf(module, required=("libpam.so.0",))
    reference = isolate.inspect_module(module, ENTRIES["Password"])
    print(f"artifact: password reference sha256={reference.digest}", flush=True)
    return reference


def native_module(root, toolchain, profile, session, runtime):
    if session:
        path = build_cdylib(root / "session", (CONSUMERS / "session.rs").read_text(),
                            toolchain, profile, edition="2024", dependency="renamed",
                            rustflags=runtime.rustflags)
        return isolate.inspect_module(path, ENTRIES["Session"])
    path = build_cdylib(root / "all", module_source(ENTRIES), toolchain, profile,
                        rustflags=runtime.rustflags)
    return isolate.inspect_module(path, ALL_ENTRIES)


def compare_abi(c_output, rust_output):
    if not c_output or c_output != rust_output:
        raise ValueError("C and Rust ABI observations disagree")


def check_abi(root, toolchain, runtime):
    source = ROOT / "tests" / "native"
    c = root / "abi-c"
    rust = root / "abi-rust"
    _, rustc = rust_tools(toolchain)
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    source / "abi.c", "-o", c], env=BUILD_ENV, check=True, timeout=30)
    subprocess.run([rustc, *runtime.rustflags, "--edition=2021", "-Dwarnings", source / "abi.rs", "-o", rust],
                   env=BUILD_ENV, check=True, timeout=60)
    runtime.check_elf(c, executable=True)
    runtime.check_elf(rust, executable=True, required=("libpam.so.0",))
    output = isolate.run_probe(c, runtime)
    compare_abi(output, isolate.run_probe(rust, runtime))
    print("ABI: " + json.dumps(output.splitlines()), flush=True)


def native_suite(toolchain, profile, command, runtime):
    direct = command in ("all", "direct")
    stack = command in ("all", "stack")
    expected = []
    if direct:
        expected.extend((*ALL_ENTRIES, "panic", "panic-drop", "session-pam_sm_open_session",
                         "session-pam_sm_close_session"))
    if stack:
        require_cases(policies.EXPECTED, policies.CASES)
        expected.extend(policies.CASES)
    print(f"native expected {len(expected)}: {json.dumps(expected)}", flush=True)
    observed = []
    with TemporaryDirectory(prefix="pamlume-") as scratch:
        root = Path(scratch)
        check_abi(root, toolchain, runtime)
        driver = build_driver(root, runtime)
        runtime.check_elf(driver, executable=True, required=("libpam.so.0", "libmd.so.0"))
        print(f"artifact: driver sha256={isolate.digest(driver)}")
        reference = password_reference(root, runtime) if stack else None
        for session in (False, True):
            module = native_module(root, toolchain, profile, session, runtime)
            runtime.check_elf(module.path, required=("libpam.so.0",))
            label = "renamed Session 2024" if session else "all groups 2021"
            print(f"artifact: native {label} sha256={module.digest}", flush=True)
            cases = direct_cases(session) if direct else ()
            if stack:
                cases += tuple(c for c in policies.CASES if (c == "stack-session") == session)
            if not cases:
                raise ValueError("empty native selection")
            for case in cases:
                is_stack = case in policies.CASES
                policy = policies.policy(case) if is_stack else DIRECT_POLICY
                result = isolate.run_case(driver, module, policy, case, runtime)
                identity, _, output = result.stdout.partition("\n")
                if is_stack:
                    policies.check_stack(case, module.digest, result.stdout, result.stderr,
                                         musl=runtime.musl)
                    if case in ("stack-password", "stack-authtok"):
                        control = isolate.run_case(driver, reference, policy, case, runtime)
                        policies.check_stack(case, reference.digest, control.stdout, control.stderr)
                        if control.stdout.partition("\n")[2] != output:
                            raise ValueError("password reference transcript mismatch")
                    print(f"ok: {identity} ({output.count(' event ')} events, "
                          f"{output.count(' result ')} operations)")
                else:
                    check_direct(case, output, result.stderr)
                    print(f"ok: {identity} ({len(output.splitlines())} calls)")
                print(output, end="", flush=True)
                observed.append(identity.split()[1])
    require_cases(expected, observed)
    print(f"native observed {len(observed)}: {json.dumps(observed)}")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("command", choices=["compile", "direct", "stack", "all"])
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--profile", required=True, choices=["debug", "release"])
    parser.add_argument("--profile-id", choices=profiles.APPROVED, default=profiles.DEFAULT)
    args = parser.parse_args(argv)
    if not args.toolchain.strip():
        parser.error("--toolchain cannot be empty")
    return args


if __name__ == "__main__":
    args = parse_args()
    info = environment(args)
    print("environment: " + json.dumps(info, sort_keys=True), flush=True)
    runtime = profiles.load_profile(args.profile_id)
    if args.command in ("compile", "all"):
        compile_suite(args.toolchain, args.profile, runtime)
    if args.command != "compile":
        native_suite(args.toolchain, args.profile, args.command, runtime)
    if environment(args) != info:
        raise ValueError("environment or revision changed during the run")
