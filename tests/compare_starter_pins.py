# SPDX-License-Identifier: MIT OR Apache-2.0
"""Compare shipped starters with a reviewed GitHub revision before scope freeze."""

import argparse
import os
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from check_starter_pin import SHIPPED, check_files, check_pin

TESTS = Path(__file__).resolve().parent
SHIPPED_VERSION = "0.2.0"
EXPORTS = {
    "session": ["Session"],
    "identity": ["Account", "Session"],
    "scripted": ["Authentication"],
    "password": ["Password"],
}


@contextmanager
def projects(root, revision):
    pairs = {}
    saved = []
    try:
        for mode, shipped in SHIPPED.items():
            original, copy = root / mode, root / f"common-{mode}"
            flags = [] if mode == "session" else [f"--{mode}"]
            subprocess.run(["sh", TESTS.parent / "starter/create.sh", *flags, original], check=True)
            check_files(original, mode, shipped, SHIPPED_VERSION)
            shutil.copytree(original, copy)
            pairs[mode] = original, copy
            for name in ("Cargo.toml", "Cargo.lock"):
                saved.append((original / name, copy / name, (original / name).read_bytes()))
            manifest = copy / "Cargo.toml"
            manifest.write_bytes(manifest.read_bytes().replace(
                f'rev = "{shipped}"'.encode(), f'rev = "{revision}"'.encode()
            ))
        yield pairs
    finally:
        for _, copy, data in saved:
            copy.write_bytes(data)
        for path, copy, data in saved:
            if path.read_bytes() != data or copy.read_bytes() != data:
                raise ValueError(f"{path.parent.name}: {path.name} restoration failed")


def check_update(original, copy, mode, revision, version):
    check_files(copy, mode, revision, version)
    expected = (original / "Cargo.lock").read_bytes().replace(
        SHIPPED[mode].encode(), revision.encode()
    ).replace(
        f'name = "pamlume"\nversion = "{SHIPPED_VERSION}"'.encode(),
        f'name = "pamlume"\nversion = "{version}"'.encode(),
    )
    if (copy / "Cargo.lock").read_bytes() != expected:
        raise ValueError(f"{mode}: unrelated Cargo.lock changes")


def check_demo(stdout, stderr):
    if stdout != b"Synthetic conversation passed.\n" or stderr:
        raise ValueError("unexpected synthetic client output")


def exercise(project, mode):
    def helper(name, *args):
        subprocess.run([sys.executable, "-I", "-B", TESTS / name, *args], cwd=project, check=True)

    helper("check_starter_features.py", "--shipped", mode)
    debug = project / "target/debug"
    if mode == "client":
        demo = subprocess.run([debug / "pam_client_demo"], cwd=project, capture_output=True, check=True)
        check_demo(demo.stdout, demo.stderr)
    else:
        helper("check_exports.py", debug / f"libpam_{mode}_demo.so", *EXPORTS[mode])
    if mode in ("scripted", "client"):
        helper("check_starter_walkthrough.py", mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("version", help="expected Pamlume package version")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("provide the full reviewed lowercase GitHub SHA")

    scratch = Path(os.environ.get("TMPDIR") or "/tmp").resolve()
    with TemporaryDirectory(dir=scratch) as directory:
        root = Path(directory)
        for parent in root.parents:
            if any((parent / ".cargo" / name).exists() for name in ("config", "config.toml")):
                parser.error(f"unexpected ancestor Cargo configuration under {parent}")
        rustup = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
        for key in list(os.environ):
            if key not in ("PATH", "RUSTUP_TOOLCHAIN"):
                del os.environ[key]
        os.environ.update(HOME=directory, TMPDIR=directory, CARGO_HOME=str(root / "cargo"),
                          RUSTUP_HOME=rustup, GIT_CONFIG_NOSYSTEM="1")
        with projects(root, args.revision) as pairs:
            for mode, (original, copy) in pairs.items():
                subprocess.run(["cargo", "fetch", "--locked"], cwd=original, check=True)
                subprocess.run(["cargo", "fetch"], cwd=copy, check=True)
                check_update(original, copy, mode, args.revision, args.version)

            os.environ["CARGO_NET_OFFLINE"] = "true"
            for mode, (original, copy) in pairs.items():
                check_pin(original, mode, SHIPPED[mode], SHIPPED_VERSION)
                check_pin(copy, mode, args.revision, args.version)
            for mode, (original, copy) in pairs.items():
                for project, sha in ((original, SHIPPED[mode]), (copy, args.revision)):
                    exercise(project, mode)
                    print(f"PASS {project.name} {sha}", flush=True)
        print("Verified byte-for-byte restoration of all manifests and locks.")


if __name__ == "__main__":
    main()
