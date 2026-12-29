# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify a trusted generated starter after cargo fetch --locked."""

import argparse
import json
import re
import subprocess
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

GIT = "https://github.com/archledger/pamlume"
SHIPPED = {
    "session": "e2957b9d746d04855aac106c14a64b1ea13499d8",
    "identity": "ac3050b7e1f3cfed506d99e37c9b50b4f9445063",
    "scripted": "506550e75a38589a8e2a4fdefff53818f54e900e",
    "client": "f6af637c413d9f0094b2f93bcae9a4c5481d11c4",
    "password": "78152192c78c050b96e2e66783ba886fb034e2cb",
}


def check_files(project, mode, revision, version):
    if mode not in SHIPPED or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected a starter mode and full reviewed revision")
    manifest = tomllib.loads((project / "Cargo.toml").read_text())
    pin = {"git": GIT, "rev": revision}
    normal = dict(pin, features=["client"]) if mode == "client" else pin
    tables = {"workspace": {}, "dependencies": {"pamlume": normal}}
    if mode in ("scripted", "client"):
        tables["dev-dependencies"] = {"pamlume": dict(pin, features=["test-support"])}
    if mode != "client":
        tables["lib"] = {"crate-type": ["cdylib"]}
    package = manifest.pop("package", {})
    if manifest != tables or package.get("name") != f"pam_{mode}_demo":
        raise ValueError(f"Cargo.toml: expected {mode} starter pinned to {revision}")

    lock = tomllib.loads((project / "Cargo.lock").read_text())
    entries = [p for p in lock["package"] if p["name"] == "pamlume"]
    source = f"git+{GIT}?rev={revision}#{revision}"
    if entries != [{"name": "pamlume", "version": version, "source": source}]:
        raise ValueError(f"Cargo.lock: expected one pamlume {version} at {revision}")


def check_metadata(packages, source, version):
    selected = [p for p in packages if p["name"] == "pamlume"]
    if len(selected) != 1 or not isinstance(source, str) or not source:
        raise ValueError("metadata: expected one pamlume package and a reference source")
    if selected[0]["source"] != source or selected[0]["version"] != version:
        raise ValueError(f"metadata: expected pamlume {version} from {source}")


def packages(project, *options):
    output = subprocess.check_output(
        ["cargo", "metadata", "--offline", "--format-version=1", *options], cwd=project
    )
    return json.loads(output)["packages"]


def check_pin(project, mode, revision, version):
    check_files(project, mode, revision, version)
    with TemporaryDirectory() as directory:
        reference = Path(directory)
        (reference / "lib.rs").touch()
        (reference / "Cargo.toml").write_text(
            '[workspace]\n[package]\nname = "reference"\nversion = "0.0.0"\nedition = "2021"\n'
            '[lib]\npath = "lib.rs"\n[dependencies.pamlume]\n'
            f'git = "{GIT}"\nrev = "{revision}"\n'
        )
        approved = packages(project, "--manifest-path", reference / "Cargo.toml")
        source, = (p["source"] for p in approved if p["name"] == "pamlume")
    check_metadata(packages(project, "--locked"), source, version)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=SHIPPED)
    mode = parser.parse_args().mode
    check_pin(Path.cwd(), mode, SHIPPED[mode], "0.2.0")
