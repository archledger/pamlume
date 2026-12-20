# SPDX-License-Identifier: GPL-3.0-or-later
"""Build isolated Linux-PAM test consumers without loading their libraries."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
CONSUMERS = ROOT / "tests" / "consumers"
TARGET = "fixture"
ENTRIES = {
    "Authentication": ("pam_sm_authenticate", "pam_sm_setcred"),
    "Account": ("pam_sm_acct_mgmt",),
    "Session": ("pam_sm_open_session", "pam_sm_close_session"),
    "Password": ("pam_sm_chauthtok",),
}
MARKER = "pamlume_module_registration"
BRIDGES = (
    "authenticate", "set_credentials", "check_account",
    "open_session", "close_session", "change_token",
)
SELECTION = "Probe: Authentication, Session"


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
                or diag["level"] != "error" or (diag["code"] or {}).get("code") != code):
            raise ValueError(f"unexpected diagnostic: {diag['message']}")
        errors.append(diag)

    summary = f"error: could not compile `{TARGET}` (lib) due to {len(errors)} previous error"
    if len(errors) != 1:
        summary += "s"
    if returncode != 101 or stderr.strip() not in ("", summary):
        raise ValueError(f"unexpected Cargo failure ({returncode}): {stderr}")

    if code in ("E0133", "E0428"):
        # Each affected function must have its own diagnostic.
        pattern = (r"unsafe function `pamlume::__private::(\w+)`" if code == "E0133"
                   else r"the name `(\w+)` is defined multiple times")
        actual = []
        for error in errors:
            name = re.search(pattern, error["message"])
            if not name:
                raise ValueError(f"unexpected {code}: {error['message']}")
            actual.append(name[1])
        if sorted(actual) != sorted(items):
            raise ValueError(f"expected {code} for {items}, got {actual}")
    elif not errors:
        raise ValueError(f"missing diagnostic: {expected}")
    else:
        for error in errors:
            details = [error["message"], *(c["message"] for c in error["children"])]
            details.extend(s["label"] or "" for s in error["spans"])
            text = "\n".join(details)
            if not all(item in text for item in items):
                raise ValueError(f"expected {expected}, got {details}")


def build_cdylib(project, source, toolchain, profile, *, edition="2021",
                 dependency="pamlume", rejection=None):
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
{dependency} = {{ package = "pamlume", path = {json.dumps(str(ROOT))} }}
""")
    (project / "lib.rs").write_text("#![deny(warnings, unsafe_op_in_unsafe_fn)]\n" + source)
    target_dir = project.resolve() / "target"

    def cargo(*args, check=True):
        return subprocess.run(
            ["cargo", f"+{toolchain}", *args], cwd=project,
            env=dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_TERM_COLOR="never"),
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


def compile_suite(toolchain, profile):
    def check(name, source, **options):
        with TemporaryDirectory(prefix="pamlume-") as scratch:
            build_cdylib(Path(scratch) / TARGET, source, toolchain, profile, **options)
        print(f"ok: {name}", flush=True)

    check("all groups", module_source(ENTRIES))
    for group in ENTRIES:
        check(f"only {group} with extra traits", module_source([group]))
    check("reordered subset", module_source(["Password", "Authentication"]), edition="2024")
    for edition in ("2021", "2024"):
        check(f"renamed Session {edition}", (CONSUMERS / "session.rs").read_text(),
              dependency="renamed", edition=edition)

    control = (CONSUMERS / "module.rs").read_text() + (CONSUMERS / "negative.rs").read_text()
    control += f"\nmod first {{ pamlume::export_module!(super::{SELECTION}); }}\n"
    check("negative control", control)
    for name, before, after, code, items in negative_cases():
        if control.count(before) != 1:
            raise ValueError(f"{name}: expected one edit site for {before!r}")
        check(f"rejected {name}", control.replace(before, after), rejection=(code, items))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("command", choices=["compile"])
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--profile", required=True, choices=["debug", "release"])
    args = parser.parse_args(argv)
    if not args.toolchain.strip():
        parser.error("--toolchain cannot be empty")
    return args


if __name__ == "__main__":
    args = parse_args()
    compile_suite(args.toolchain, args.profile)
