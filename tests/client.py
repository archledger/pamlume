# SPDX-License-Identifier: MIT OR Apache-2.0
"""Compare single-use workers in the disconnected Arch 1.7.3 guest only."""

import argparse
import json
import os
import re
import subprocess
from contextlib import ExitStack
from io import StringIO
from itertools import combinations, zip_longest
from pathlib import Path
from tempfile import TemporaryDirectory

import run
from check_exports import require_exports
from check_starter_features import verify_features
from native import isolate, profiles


POLICY = "".join(f"{group} required /fixture.so\n"
                 for group in ("auth", "account", "password", "session"))
NATIVE = run.ROOT / "tests/native"


# Literal Linux-PAM 1.7.3 traces. The module reports its own result before
# the wrapper reports what actually reached the application.
def call(name, flags=0, code=0):
    return f"module {name} {flags} {code}\n{name} {flags} {code}\n"


def end(status=0, credentials=0, *, ready=False):
    cleanup = "" if ready else f"cleanup {status} {credentials} 0\n"
    return f"{cleanup}end {status} 0\ndispose\n"


START = "start 0\n"
REPLY = "callback 0\ntransfer 3\nrelease 3\n"
ASK = START + "request\n" + REPLY
PENDING = START + "request\ncallback 30\n" + call("auth", code=31)
AUTH = ASK + call("auth")
CHANGE = AUTH + call("account", code=12)
PRELIM = CHANGE + "module prelim 16416 0\n"
RECHECK = PRELIM + "module update 8224 0\nchange 32 0\n"
APPROVED = AUTH + call("account")
ESTABLISH = call("setcred", 2)
HELD = APPROVED + ESTABLISH
OPEN = HELD + call("open")
CLOSED = OPEN + call("close")
DELETE = call("setcred", 4)
DONE = ESTABLISH + call("open") + call("close") + DELETE + end()
CASES = {
    "normal": APPROVED + DONE,
    "explicit": APPROVED + DONE,
    "expired": RECHECK + call("account") + DONE,
    "auth-abort": ASK + call("auth", code=26) + end(26),
    "auth": ASK + call("auth", code=7) + end(7),
    "account": AUTH + call("account", code=6) + end(6),
    "prelim": CHANGE + "module prelim 16416 20\nchange 32 20\n" + end(20),
    "update": PRELIM + "module update 8224 20\nchange 32 20\n" + end(20),
    "repeat": RECHECK + call("account", code=12) + end(12),
    "decline": CHANGE + end(12),
    "establish": APPROVED + call("setcred", 2, 17) + end(17),
    "open": HELD + call("open", code=14) + DELETE + end(),
    "open-system": HELD + call("open", code=4) + end(4, 1),
    "open-incomplete": HELD + call("open", code=31) + end(31, 1),
    "double": HELD + call("open", code=14) + call("setcred", 4, 17) + end(17, 1),
    "close": OPEN + call("close", code=14) + DELETE + end(),
    "close-auto": OPEN + call("close", code=14) + DELETE + end(),
    "masked-establish": APPROVED + "request\ncallback 19\n" + ESTABLISH + DELETE + end(),
    "masked-open": HELD + "request\ncallback 19\n" + call("open") + call("close") + DELETE + end(),
    "close-incomplete": OPEN + call("close", code=31) + end(31, 1),
    "delete-abort": CLOSED + call("setcred", 4, 26) + end(26, 1),
    "delete": CLOSED + call("setcred", 4, 17) + end(17, 1),
    "resume": PENDING + REPLY + call("auth") + call("account") + DONE,
    "cancel": PENDING + end(31),
    "refuse": START + "request\ncallback 19\n" + call("auth", code=19) + end(19),
    "changed": PENDING + "callback 19\n" + call("auth", code=19) + end(19),
    "missing": PENDING + call("auth") + end(),
    "drop-ready": START + end(ready=True),
    "drop-pending": PENDING + end(31),
    "drop-auth": AUTH + end(),
    "drop-change": CHANGE + end(12),
    "drop-recheck": RECHECK + end(),
    "drop-approved": APPROVED + end(),
    "drop-held": HELD + DELETE + end(),
    "drop-open": APPROVED + DONE,
    "drop-closed": CLOSED + DELETE + end(),
    "drop-stopped": HELD + call("open", code=14) + DELETE + end(),
    "drop-abort": OPEN + call("close", code=26) + end(26, 1),
}


def compare(case, expected, observed):
    # Never echo unchecked worker output, even in a failure diagnostic.
    lines = zip_longest(expected.splitlines(keepends=True), observed.splitlines(keepends=True))
    for index, (wanted, actual) in enumerate(lines, 1):
        if wanted != actual:
            raise ValueError(f"{case}: different trace at line {index}")


def native_build(root, runtime):
    fixture = root / "fixture.so"
    observer = root / "observer.o"
    reference = root / "reference"
    flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wshadow", "-O2", "-UNDEBUG"]

    def compile_c(*options):
        subprocess.run(["cc", *flags, *options], env=run.BUILD_ENV, timeout=60, check=True)

    compile_c("-shared", "-fPIC", NATIVE / "client_fixture.c", "-lpam", "-o", fixture)
    compile_c("-c", "-fPIC", NATIVE / "client_observe.c", "-o", observer)
    wrapped = ("start", "authenticate", "acct_mgmt", "chauthtok", "setcred", "open_session",
               "close_session", "end")
    link = [str(observer), *(f"-Wl,--wrap=pam_{symbol}" for symbol in wrapped),
            "-Wl,--export-dynamic-symbol=client_scenario", "-lpam", "-lmd"]
    compile_c(NATIVE / "client_reference.c", *link, "-o", reference)
    runtime.check_elf(fixture, required=["libpam.so.0"])
    return isolate.inspect_module(fixture, run.ALL_ENTRIES), worker(runtime, reference), link


def worker(runtime, path):
    runtime.check_elf(path, executable=True, required=["libpam.so.0", "libmd.so.0"])
    symbols = run.version("readelf", "--wide", "--dyn-syms", path)
    if "pam_sm_" in symbols or not re.search(r"\bclient_scenario$", symbols, re.M):
        raise ValueError("unexpected worker exports")
    return isolate.Module(path, isolate.digest(path))


def execute(runtime, case, driver, fixture):
    if case not in CASES:
        raise ValueError("unknown private case")
    with TemporaryDirectory(prefix="pamlume-attempt-") as temp, ExitStack() as files:
        root = Path(temp)
        staged = root / "driver"
        staged.write_bytes(driver.path.read_bytes())
        if isolate.digest(staged) != driver.digest:
            raise ValueError("substituted executable")
        policy = root / "policy"
        policy.write_bytes(POLICY.encode("ascii"))
        ids = " ".join(str(os.stat(f"/proc/self/ns/{name}").st_ino)
                       for name in ("user", "pid", "ipc", "net", "mnt"))
        proof = root / "proof"
        proof.write_text(f"{ids}\n{driver.digest}\n{fixture.digest}\n{isolate.digest(policy)}\n")
        command = isolate.sandbox(runtime)
        fds = []
        for path, dest in ((staged, "/driver"), (fixture.path, "/fixture.so"),
                           (policy, "/etc/pam.d/pamlume-probe"), (proof, "/proof")):
            fd = files.enter_context(path.open("rb")).fileno()
            fds.append(fd)
            mode = "0500" if dest == "/driver" else "0400"
            command.extend(["--perms", mode, "--ro-bind-data", str(fd), dest])
        command.extend(["--remount-ro", "/", "--", "/driver", case])
        result = isolate.bounded_run(command, fds, timeout=30)
        if result.stderr:
            raise ValueError(f"{case}: unexpected worker diagnostics")
        return result.stdout


def differential(runtime, fixture, reference, applications):
    # Exercise the identity check with the right module but the wrong pin.
    wrong = isolate.Module(fixture.path, "0" * 64)
    try:
        execute(runtime, "normal", reference, wrong)
    except subprocess.CalledProcessError as failure:
        if failure.returncode != 76 or failure.stdout or failure.stderr:
            raise
    else:
        raise ValueError("worker accepted substituted fixture")
    for name, expected in CASES.items():
        baseline = execute(runtime, name, reference, fixture)
        compare(f"{name} C", expected, baseline)
        for edition, application in applications.items():
            observed = execute(runtime, name, application, fixture)
            compare(f"{name} Rust {edition}", baseline, observed)
        if name == "normal":
            for altered in (expected.replace("end 0 0", "end 0 4"),
                            expected.removesuffix("dispose\n")):
                try:
                    compare(name, altered, baseline)
                except ValueError:
                    continue
                raise ValueError("accepted corrupt end or disposal trace")
    print(f"ok: {len(CASES)} private cases in both editions, "
          "rejected changed digest, end result and disposal", flush=True)


def workspace(project, revision, version, link):
    """Use a local mirror of the exact guest revision. No registry inputs."""
    if any("\n" in arg or "\r" in arg for arg in link):
        raise ValueError("link arguments must be single lines")
    uri = run.ROOT.as_uri()
    source = f"git+{uri}?rev={revision}#{revision}"
    lock = [f'version = 4\n\n[[package]]\nname = "pamlume"\nversion = "{version}"\n'
            f'source = "{source}"\n']
    modules = {}
    members = []

    def package(name, edition, kind):
        path = project / name
        path.mkdir()
        members.append(name)
        lock.append(f'\n[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
                    'dependencies = ["pamlume"]\n')
        (path / "Cargo.toml").write_text(f"""[package]
name = "{name}"
version = "0.1.0"
edition = "{edition}"
publish = false
{kind}
[dependencies.pamlume]
git = "{uri}"
rev = "{revision}"
default-features = {"true" if edition == "2021" else "false"}
""")
        return path

    for edition in ("2021", "2024"):
        app = package(f"app{edition}", edition, """
[features]
client = ["pamlume/client"]
""")
        (app / "src").mkdir()
        (app / "src/main.rs").write_bytes((run.CONSUMERS / "client.rs").read_bytes())
        # Only the application links the observer. Module builds are unchanged.
        (app / "link-args.txt").write_text("\n".join(link), encoding="utf-8")
        (app / "build.rs").write_text("""fn main() {
    for arg in include_str!("link-args.txt").lines() {
        println!("cargo::rustc-link-arg={arg}");
    }
}
""", encoding="utf-8")
        selected = {}
        for size in range(1, 5):
            for groups in combinations(run.ENTRIES, size):
                name = f"probe{edition}_{len(selected)}"
                directory = package(name, edition, """
[lib]
path = "lib.rs"
crate-type = ["cdylib"]
""")
                (directory / "lib.rs").write_text(run.module_source(groups))
                for helper in ("fixture.rs", "decision.rs"):
                    (directory / helper).write_bytes((run.CONSUMERS / helper).read_bytes())
                selected[name] = [s for group in groups for s in run.ENTRIES[group]]
        if len(selected) != 15:
            raise ValueError("expected 15 module selections")
        modules[edition] = selected

    (project / "Cargo.toml").write_text(f'[workspace]\nresolver = "2"\nmembers = {json.dumps(members)}\n')
    (project / "Cargo.lock").write_text("".join(lock))
    return modules, source


def reject(cargo, app, code, needle, *, client=True):
    args = ["check", "-p", app, "--message-format=json"]
    if client:
        args.extend(["--features", "client"])
    result = cargo(*args, check=False)
    messages = [json.loads(line) for line in StringIO(result.stdout)]
    run.require_finished(messages, False)
    errors = [m for m in messages if m["reason"] == "compiler-message"
              and m["message"]["level"] == "error"]
    if (result.returncode != 101 or not errors
            or any(m["target"]["name"] != app or m["message"]["code"]["code"] != code
                   or needle not in m["message"]["rendered"] for m in errors)):
        raise ValueError(f"unexpected diagnostics for {app}: {errors}")


def confinement(cargo, project, app):
    path = project / app / "src/main.rs"
    original = path.read_text()
    reject(cargo, app, "E0432", "client", client=False)
    for bound in ("Send", "Sync"):
        path.write_text(original + f"""
fn confinement() {{
    fn require<T: {bound}>() {{}}
    require::<Transaction<Handler>>();
}}
""")
        reject(cargo, app, "E0277", bound)
    path.write_text(original + """
fn consumed(tx: Transaction<Handler>) {
    let _ = tx.finish();
    let _ = tx.finish();
}
""")
    reject(cargo, app, "E0382", "tx")
    path.write_text(original)


def select_application(messages, package_id, app, root, *, unified):
    """Only the unified build may reuse the already checked standalone binary."""
    run.require_finished(messages, True)
    matches = [m for m in messages if m["reason"] == "compiler-artifact"
               and m["package_id"] == package_id and m["target"]["name"] == app
               and m["target"]["kind"] == ["bin"] and m["target"]["crate_types"] == ["bin"]]
    if len(matches) != 1:
        raise ValueError(f"expected one application artifact for {app}")
    artifact = matches[0]
    if type(artifact.get("fresh")) is not bool or (artifact["fresh"] and not unified):
        raise ValueError(f"unexpected application cache state for {app}")
    expected = root.resolve() / app
    if (artifact["executable"] != str(expected) or artifact["filenames"] != [str(expected)]
            or expected.resolve() != expected or not expected.is_file()):
        raise ValueError(f"unexpected application path for {app}")
    return expected


def cargo_runner(executable, profile, project, env):
    def cargo(command, *options, check=True):
        flags = ["--locked"]
        if command != "fetch":
            flags.append("--offline")
        if profile == "release" and command in ("build", "check"):
            flags.append("--release")
        result = subprocess.run([executable, command, *flags, *options], cwd=project, env=env,
                                timeout=180, text=True, capture_output=True)
        if check and result.returncode:
            raise ValueError(f"cargo {command} failed: {result.stderr}\n{result.stdout[-5000:]}")
        return result

    return cargo


def matrix(root, args, runtime, revision, link):
    project = root / "consumers"
    project.mkdir()
    cargo_bin, rustc = run.rust_tools(args.toolchain)
    env = run.cargo_environment(project, rustc)
    env.update(CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2", RUSTFLAGS="-Dwarnings")
    target = Path(env["CARGO_TARGET_DIR"]) / args.profile
    cargo = cargo_runner(cargo_bin, args.profile, project, env)

    def build(*flags):
        result = cargo("build", "--message-format=json", *flags)
        return [json.loads(line) for line in StringIO(result.stdout)]

    manifest = ["--manifest-path", str(run.ROOT / "Cargo.toml")]
    metadata = json.loads(cargo("metadata", *manifest, "--format-version=1", "--all-features").stdout)
    package, = metadata["packages"]
    if (package["name"] != "pamlume" or package["dependencies"]
            or package["features"] != {"client": [], "test-support": []} or package["publish"] != []):
        raise ValueError("unexpected package contract")
    for options, expected in (([], []), (["--no-default-features"], []),
                              (["--features", "client"], ["client"]),
                              (["--features", "test-support"], ["test-support"]),
                              (["--all-features"], ["client", "test-support"])):
        verify_features(build(*manifest, *options), expected, package)
    print("ok: locked single package, default/no-default/client/test-support/all", flush=True)

    modules, source = workspace(project, revision, package["version"], link)
    # Cargo refuses a cold file:// cache with --offline. In this disconnected
    # VM only, prime the locked local mirror once before all consumer builds.
    cargo("fetch")
    graph = json.loads(cargo("metadata", "--format-version=1", "--all-features").stdout)
    dependency, = [p for p in graph["packages"] if p["source"]]
    if dependency["source"] != source or dependency["dependencies"]:
        raise ValueError("expected a single locked Git dependency")

    applications = {}
    for edition, other in (("2021", "2024"), ("2024", "2021")):
        app = "app" + edition
        confinement(cargo, project, app)
        application = ["-p", app, "--features", f"{app}/client"]
        standalone = build(*application)
        verify_features(standalone, ["client"], dependency)
        consumer, = [p for p in graph["packages"] if p["name"] == app]
        executable = select_application(standalone, consumer["id"], app, target, unified=False)
        worker(runtime, executable)
        try:
            select_application(standalone, dependency["id"], app, target, unified=False)
        except ValueError:
            pass
        else:
            raise ValueError("accepted the dependency as the application")
        group = modules[other]
        selection = [flag for name in group for flag in ("-p", name)]
        for enabled in (False, True):
            messages = build(*selection, *(application if enabled else ()))
            verify_features(messages, ["client"] if enabled else [], dependency)
            for name, expected in group.items():
                crate, = [p for p in graph["packages"] if p["name"] == name]
                library = run.select_cdylib(messages, crate["id"], name, target)
                require_exports(library, expected)
            if enabled:
                binary = select_application(messages, consumer["id"], app, target, unified=True)
                applications[edition] = worker(runtime, binary)
        print(f"ok: {app}, confinement, 15 {other} standalone and 15 unified modules", flush=True)
    return applications


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--toolchain", required=True, choices=("1.88.0", "stable"))
    parser.add_argument("--profile", required=True, choices=("debug", "release"))
    args = parser.parse_args()
    args.command = "client"
    if not os.getuid() or not os.geteuid():
        raise PermissionError("private tests require an unprivileged guest user")
    runtime = profiles.load_profile(profiles.DEFAULT)
    info = run.environment(args)
    if (runtime.name != "arch-x86_64-gnu" or runtime.pam_version != "1.7.3"
            or info["state"] != "clean" or not re.fullmatch("[0-9a-f]{40}", info["revision"])):
        raise ValueError("requires a clean Arch 1.7.3 guest checkout")
    print(json.dumps({k: info[k] for k in ("revision", "rustc", "cargo", "profile",
                                         "profile_id", "profile_sha256")}), flush=True)
    with TemporaryDirectory(prefix="pamlume-client-") as scratch:
        root = Path(scratch)
        fixture, reference, link = native_build(root, runtime)
        applications = matrix(root, args, runtime, info["revision"], link)
        differential(runtime, fixture, reference, applications)
    if run.environment(args) != info:
        raise ValueError("environment changed during run")


if __name__ == "__main__":
    main()
