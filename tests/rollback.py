# SPDX-License-Identifier: MIT OR Apache-2.0
"""Rehearse a default-feature rollback in a disposable offline Arch VM only.

Use a trusted, clean checkout with full history. Verify both signatures
separately. The local path stands in for the exact GitHub revision, so
retain the pin and package alongside the synthetic consumer lockfile.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from check_release import (
    ROOT, CheckoutError, check_checkout, check_predecessor, checkout_identity, git, unique_fields,
)
from native import profiles
import run


PREDECESSOR = "8982f74df8257ec09bfb69dad43fed0da1899627"
MANIFEST = """[package]
name = "rollback_probe"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
pamlume = { path = "../pamlume" }
"""
PROBE = """use pamlume::{Error, Status};

fn main() {
    assert_eq!(Status::try_from(0), Ok(Status::SUCCESS));
    assert_eq!(Status::try_from(7), Ok(Status::AUTH_ERR));
    assert_eq!(Status::IGNORE.code(), 25);
    assert_eq!(Status::try_from(32), Err(Error::UnknownStatus(32)));
    println!("ok");
}
"""


class RollbackError(ValueError):
    """Only fixed messages and stage labels may appear in guest diagnostics."""


@contextmanager
def stage_error(label):
    try:
        yield
    except (OSError, EOFError, RuntimeError, ValueError, KeyError,
            tarfile.TarError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, (RollbackError, CheckoutError)) else type(error).__name__
        raise RollbackError(f"{label}: {detail}") from error


def check_guest(uid, cpuinfo, interfaces):
    devices = [line.split(":")[0].strip() for line in interfaces.splitlines()[2:]]
    if uid == 0 or "hypervisor" not in cpuinfo.split() or devices != ["lo"]:
        raise RollbackError("expected an unprivileged, offline virtual machine")


@dataclass(frozen=True)
class Snapshot:
    pin: str
    package: bytes
    lock: bytes

    def retain(self, output):
        output.mkdir(mode=0o700)
        (output / "predecessor.crate").write_bytes(self.package)
        (output / "predecessor.lock").write_bytes(self.lock)

    def check_restored(self, other):
        if self != other:
            raise RollbackError("restored pin, package or lock differs")


def checkout(repo, pin, source):
    git("clone", "--local", "--no-hardlinks", "--no-checkout", repo, source, cwd=repo)
    git("checkout", "--detach", pin, cwd=source)
    if checkout_identity(source)[0] != pin:
        raise RollbackError("wrong checkout")


def verify_package(source, pin, data):
    if checkout_identity(source)[0] != pin:
        raise RollbackError("wrong package source")
    original = (source / "Cargo.toml").read_bytes()
    manifest = tomllib.loads(original.decode())
    package = manifest.get("package")
    if (not isinstance(package, dict) or package.get("name") != "pamlume"
            or not isinstance(package.get("license"), str)):
        raise RollbackError("wrong source package")
    prefix = f"pamlume-{package['version']}/"
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix(prefix)
            if not member.isfile() or name == member.name or name in files:
                raise RollbackError("invalid archive member")
            files[name] = archive.extractfile(member).read()
    vcs = json.loads(files.pop(".cargo_vcs_info.json", b"{}"), object_pairs_hook=unique_fields)
    if vcs != {"git": {"sha1": pin}, "path_in_vcs": ""}:
        raise RollbackError("wrong package revision")
    normalized = tomllib.loads(files.pop("Cargo.toml", b"").decode())
    metadata = normalized.get("package")
    # Both pins are dependency-free. Only accept the sections Cargo emits
    # for these packages, excluding even platform-specific dependencies.
    if (normalized.keys() - {"package", "lib", "features", "example", "test", "lints"}
            or not isinstance(metadata, dict)
            or any(metadata.get(key) != package[key]
                   for key in ("name", "version", "edition", "rust-version", "license"))
            or metadata.get("build") is not False
            or metadata.get("publish") is not False
            or normalized.get("lib") != {"name": "pamlume", "path": "src/lib.rs"}
            or normalized.get("features", {}) != manifest.get("features", {})):
        raise RollbackError("unexpected normalized manifest")
    # Cargo normalizes the manifest. Compare the original and every other
    # included file with this clean checkout, independently of the VCS marker.
    # The two original tags ship COPYING. Later checkouts ship both license texts.
    paths = git("ls-files", "-z", "--", "CHANGELOG.md", "COPYING", "LICENSE-MIT",
                "LICENSE-APACHE", "Cargo.lock",
                "README.md", "SECURITY.md", "docs", "examples", "src", "tests", cwd=source)
    expected = {name: (source / name).read_bytes() for name in paths.decode().split("\0") if name}
    expected["Cargo.toml.orig"] = original
    if files != expected:
        raise RollbackError("package contents differ from checkout")


def check_resolution(stage, packages):
    actual = sorted((p["name"], Path(p["manifest_path"])) for p in packages)
    if actual != [("pamlume", stage / "pamlume/Cargo.toml"),
                  ("rollback_probe", stage / "consumer/Cargo.toml")]:
        raise RollbackError("unexpected dependency resolution")


def exercise(stage, pin, cargo, rustc, saved=None):
    stage.mkdir()
    source = stage / "pamlume"
    with stage_error("Git checkout"):
        checkout(ROOT, pin, source)
    env = run.cargo_environment(stage, rustc)

    def invoke(command, manifest, *flags):
        with stage_error(f"cargo {command}"):
            return subprocess.run(
                [cargo, command, "--offline", "--manifest-path", manifest, *flags],
                cwd=stage, env=env, check=True, capture_output=True, timeout=120,
            ).stdout

    invoke("package", source / "Cargo.toml", "--locked", "--no-verify")
    with stage_error("package verification"):
        archive, = (stage / "target/package").glob("pamlume-*.crate")
        package = archive.read_bytes()
        verify_package(source, pin, package)
    consumer = stage / "consumer"
    (consumer / "src").mkdir(parents=True)
    manifest = consumer / "Cargo.toml"
    manifest.write_text(MANIFEST)
    (consumer / "src/main.rs").write_text(PROBE)
    lock = consumer / "Cargo.lock"
    if saved is None:
        invoke("generate-lockfile", manifest)
    else:
        lock.write_bytes(saved.lock)
    snapshot = Snapshot(pin, package, lock.read_bytes())
    if saved is not None:
        saved.check_restored(snapshot)
    metadata = invoke("metadata", manifest, "--locked", "--format-version", "1")
    check_resolution(stage, json.loads(metadata)["packages"])
    if invoke("run", manifest, "--locked", "--quiet") != b"ok\n":
        raise RollbackError("consumer probe failed")
    if checkout_identity(source)[0] != pin or lock.read_bytes() != snapshot.lock:
        raise RollbackError("consumer inputs changed during build")
    return snapshot


def rehearse(toolchain, output):
    if ROOT in output.parents or output.exists():
        raise RollbackError("use a new output directory outside the checkout")
    with stage_error("candidate and ancestry"):
        commit, tree = checkout_identity()
        check_predecessor(commit, PREDECESSOR)
        scope = {"commit": commit, "tree": tree, "predecessor": PREDECESSOR}
    with stage_error("runtime profile"):
        profile = profiles.load_profile(profiles.DEFAULT)
        profile.validate(run.version)
    with stage_error("toolchain lookup"):
        cargo, rustc = run.rust_tools(toolchain)
        compiler = run.version(rustc, "-vV")
    release = re.search(r"^release: ([0-9]+\.[0-9]+\.[0-9]+)$", compiler, re.MULTILINE)
    if (not release or f"host: {profile.target}" not in compiler.splitlines()
            or (toolchain != "stable" and release[1] != toolchain)
            or tuple(map(int, release[1].split("."))) < (1, 88, 0)):
        raise RollbackError("unsupported compiler")
    with TemporaryDirectory() as tmp:
        lab = Path(tmp).resolve()
        with stage_error("previous"):
            previous = exercise(lab / "previous", PREDECESSOR, cargo, rustc)
        with stage_error("candidate"):
            candidate = exercise(lab / "candidate", commit, cargo, rustc)
        with stage_error("restored"):
            exercise(lab / "restored", PREDECESSOR, cargo, rustc, previous)
    with stage_error("final checkout and output"):
        check_checkout(scope)
        previous.retain(output)
    return {
        **scope, "profile_id": profile.name, "profile_sha256": profiles.APPROVED[profile.name],
        "features": [], "rustc": release[1], "result": "pass",
        "package_sha256": hashlib.sha256(previous.package).hexdigest(),
        "lock_sha256": hashlib.sha256(previous.lock).hexdigest(),
        "candidate_package_sha256": hashlib.sha256(candidate.package).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("1.88.0", "stable"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        with stage_error("rollback"):
            check_guest(os.geteuid(), Path("/proc/cpuinfo").read_text(), Path("/proc/net/dev").read_text())
            result = rehearse(args.toolchain, args.output.resolve())
    except RollbackError as error:
        print(error, file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
