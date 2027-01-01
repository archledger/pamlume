# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check the zero-dependency and GitHub-only distribution policy."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib


# Cargo 1.88 also accepts the legacy underscore spellings.
DEPENDENCY_TABLES = (
    "dependencies", "build-dependencies", "dev-dependencies",
    "build_dependencies", "dev_dependencies",
)

# This scan supplements workflow review. It does not interpret YAML or shell.
REGISTRY_PUBLISH = re.compile(
    r"\bcargo(?:\s+\+\S+)?\s+(?:publish|login)\b"
    r"|\buses:\s*['\"]?[^\s@#]+/(?:publish-crates|cargo-publish)@"
    r"|\bCARGO_REGISTR(?:Y|IES)_[A-Z0-9_]*TOKEN\b"
)


def check_file_path(path: Path, name: str, errors: list[str]) -> bool:
    try:
        if not path.is_symlink() and path.resolve(strict=True) == path:
            return True
    except (OSError, RuntimeError) as error:
        errors.append(f"{name}: cannot resolve path: {error}")
        return False
    errors.append(f"{name}: symbolic links are forbidden")
    return False


def read_toml(path: Path, name: str, errors: list[str]) -> dict:
    if not check_file_path(path, name, errors):
        return {}
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (OSError, ValueError) as error:
        errors.append(f"{name}: cannot read TOML: {error}")
        return {}


def check_dependency_tables(table: dict, prefix: str, errors: list[str]) -> None:
    for key in DEPENDENCY_TABLES:
        if key in table and table[key] != {}:
            errors.append(f"{prefix}{key}: dependency declarations are forbidden")


def check_manifest(root: Path, name: str, errors: list[str]) -> dict:
    manifest = read_toml(root / name, name, errors)
    check_dependency_tables(manifest, f"{name}: ", errors)
    for key in ("patch", "replace"):
        if key in manifest:
            errors.append(f"{name}: {key} dependency overrides are forbidden")

    targets = manifest.get("target", {})
    if not isinstance(targets, dict):
        errors.append(f"{name}: target must be a table")
    else:
        for target, table in targets.items():
            if isinstance(table, dict):
                check_dependency_tables(table, f"{name}: target.{target}.", errors)
            else:
                errors.append(f"{name}: target.{target} must be a table")

    workspace = manifest.get("workspace", {})
    if not isinstance(workspace, dict):
        errors.append(f"{name}: workspace must be a table")
    else:
        check_dependency_tables(workspace, f"{name}: workspace.", errors)
        if "target" in workspace:
            errors.append(f"{name}: workspace.target declarations are forbidden")
        for key in ("members", "default-members"):
            if workspace.get(key, []) not in ([], ["."]):
                errors.append(f"{name}: workspace.{key} must stay within the root package")

    package = manifest.get("package")
    if not isinstance(package, dict):
        errors.append(f"{name}: missing or invalid package table")
        return {}
    if "workspace" in package:
        errors.append(f"{name}: package.workspace may not refer to another manifest")
    if "build" in package and package["build"] is not False:
        errors.append(f"{name}: package.build may not enable a build script")
    if "build" not in package and (root / name).with_name("build.rs").is_file():
        errors.append(f"{name}: implicit build script is forbidden")
    return package


def check_workflow(root: Path, name: str, errors: list[str]) -> None:
    path = root / name
    if not check_file_path(path, name, errors):
        return
    try:
        workflow = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        errors.append(f"{name}: cannot read workflow: {error}")
        return
    commands = "\n".join(line for line in workflow.splitlines() if not line.lstrip().startswith("#"))
    if REGISTRY_PUBLISH.search(commands.replace("\\\n", "")):
        errors.append(f"{name}: registry publishing commands, actions or credentials are forbidden")


def check_policy(root: Path) -> list[str]:
    """Inspect tracked files using the worktree contents, without running Cargo."""
    try:
        root = root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        return [f"cannot resolve checkout: {error}"]
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "--cached", "-z"], cwd=root, capture_output=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        return [f"cannot enumerate tracked files: {error}"]
    files = set(os.fsdecode(tracked.stdout).split("\0")) - {""}
    errors: list[str] = []

    for required in ("Cargo.toml", "Cargo.lock"):
        if required not in files:
            errors.append(f"{required}: required tracked file")

    package = {}
    for name in sorted(files):
        path = Path(name)
        if path.name == "Cargo.toml":
            found = check_manifest(root, name, errors)
            if name == "Cargo.toml":
                package = found
            else:
                errors.append(f"{name}: additional manifest violates the one-package policy")
        elif path.name == "Cargo.lock" and name != "Cargo.lock":
            errors.append(f"{name}: additional lockfile violates the one-package policy")
        elif path.parent.name == ".cargo" and path.name in ("config", "config.toml"):
            config = read_toml(root / name, name, errors)
            for key in ("patch", "paths", "include"):
                if key in config:
                    errors.append(f"{name}: {key} is forbidden in tracked Cargo configuration")
        elif path.name == ".cargo":
            if check_file_path(root / name, name, errors):
                errors.append(f"{name}: Cargo configuration directory cannot be a tracked entry")
        elif path.parent == Path(".github/workflows") and path.suffix in (".yml", ".yaml"):
            check_workflow(root, name, errors)

    if package.get("name") != "pamlume" or not isinstance(package.get("version"), str):
        errors.append("Cargo.toml: expected the pamlume package with a version")
    if package.get("publish") is not False:
        errors.append("Cargo.toml: package.publish must be false")
    if "Cargo.lock" in files:
        lock = read_toml(root / "Cargo.lock", "Cargo.lock", errors)
        expected = {"name": "pamlume", "version": package.get("version")}
        if (
            lock.keys() != {"version", "package"}
            or type(lock["version"]) is not int
            or lock["package"] != [expected]
        ):
            errors.append("Cargo.lock: expected only the local pamlume package with no dependency edges")
    return errors


def check_metadata(root: Path) -> list[str]:
    """Cross-check the declarations against Cargo's offline resolution."""
    try:
        output = subprocess.run(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--all-features"],
            cwd=root, capture_output=True, check=True,
        )
        metadata = json.loads(output.stdout)
    except subprocess.CalledProcessError as error:
        return [f"cargo metadata failed: {os.fsdecode(error.stderr).strip()}"]
    except (OSError, ValueError) as error:
        return [f"cannot read cargo metadata: {error}"]

    packages = metadata["packages"]
    if len(packages) != 1:
        return ["cargo metadata: expected exactly one local package"]
    (package,) = packages
    package_id = package["id"]
    if (
        package["name"] != "pamlume"
        or package["source"] is not None
        or Path(package["manifest_path"]).resolve() != root / "Cargo.toml"
        or metadata["workspace_members"] != [package_id]
        or Path(metadata["workspace_root"]).resolve() != root
    ):
        return ["cargo metadata: expected only the local pamlume package in the root workspace"]
    if package["publish"] != []:
        return ["cargo metadata: pamlume must be ineligible for registry publication"]
    if any("custom-build" in target["kind"] for target in package["targets"]):
        return ["cargo metadata: custom build scripts are forbidden"]

    resolution = metadata["resolve"] or {}
    nodes = resolution.get("nodes", [])
    if (
        resolution.get("root") != package_id
        or len(nodes) != 1
        or nodes[0]["id"] != package_id
        or package["dependencies"]
        or nodes[0]["dependencies"]
        or nodes[0]["deps"]
    ):
        return ["cargo metadata: expected one resolved package with no dependency edges"]
    return []


def main() -> int:
    argparse.ArgumentParser(description=__doc__, allow_abbrev=False).parse_args()
    root = Path(__file__).resolve().parents[1]
    errors = check_policy(root) or check_metadata(root)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("Pamlume policy passed (one local package, zero Cargo dependencies, registry publishing disabled).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
