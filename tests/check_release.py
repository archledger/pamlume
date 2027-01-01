# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check one qualification receipt against a trusted, clean local checkout.

Use a static evidence directory. Digests bind bytes, not their provenance.
Check signatures, report contents and reviewer identity independently.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from native import profiles


ROOT = Path(__file__).resolve().parents[1]
KINDS = ("tests", "compatibility", "rollback", "review")
SCOPE = {
    "commit", "tree", "predecessor", "rustc", "features", "profile_id", "profile_sha256",
    "limitations", "package_sha256", "lock_sha256",
}


def git(*args, cwd=ROOT):
    # Ignore inherited repository overrides, replacements and user configuration.
    env = {"PATH": "/usr/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1"}
    if args[0] == "clone":
        env["GIT_ALLOW_PROTOCOL"] = "file"
    result = subprocess.run(
        ["git", "--no-optional-locks", "--no-replace-objects", *args],
        cwd=cwd, env=env, check=True, capture_output=True, timeout=30,
    )
    return result.stdout.removesuffix(b"\n")


class CheckoutError(ValueError):
    """Fixed checkout diagnostics suitable for the rollback report."""


def checkout_identity(root=ROOT):
    if git("rev-parse", "--show-toplevel", cwd=root) != os.fsencode(root):
        raise CheckoutError("expected the root of a Git checkout")
    if git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none", cwd=root):
        raise CheckoutError("dirty checkout")
    head = git("rev-parse", "--verify", "HEAD", cwd=root).decode("ascii")
    tree = git("rev-parse", "--verify", "HEAD^{tree}", cwd=root).decode("ascii")
    return head, tree


def check_checkout(scope):
    head, tree = checkout_identity()
    if scope["commit"] != head or scope["tree"] != tree:
        raise CheckoutError("candidate commit or tree differs from HEAD")
    check_predecessor(head, scope["predecessor"])


def check_predecessor(head, old):
    if (not isinstance(old, str) or not re.fullmatch("[0-9a-f]+", old)
            or len(old) != len(head) or old == head):
        raise CheckoutError("expected a distinct, full predecessor commit ID")
    if git("rev-parse", "--verify", "--end-of-options", old + "^{commit}").decode("ascii") != old:
        raise CheckoutError("expected a predecessor commit")
    git("merge-base", "--is-ancestor", old, head)


def unique_fields(pairs):
    fields = dict(pairs)
    if len(pairs) != len(fields):
        raise ValueError("duplicate JSON field")
    return fields


def require_fields(record, expected, name):
    if not isinstance(record, dict) or record.keys() != expected:
        raise ValueError(f"invalid fields in {name}")


def require_text(value, name):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"expected nonempty printable {name}")


def check_file(path):
    if (path.resolve(strict=True) != path or not path.is_file()
            or path.stat().st_nlink != 1 or not path.stat().st_size):
        raise ValueError(f"expected a nonempty regular file without links: {path.name}")


def read_json(path):
    check_file(path)
    if path.stat().st_size > 1024 * 1024:
        raise ValueError(f"oversized JSON file: {path.name}")
    data = path.read_bytes()
    record = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    return record, hashlib.sha256(data).hexdigest()


def check_scope(scope, directory):
    require_fields(scope, SCOPE, "scope")
    require_text(scope["limitations"], "limitations")
    rustc = scope["rustc"]
    require_text(rustc, "rustc")
    if (not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", rustc)
            or tuple(map(int, rustc.split("."))) < (1, 88, 0)):
        raise ValueError("expected an exact rustc version at least 1.88.0")
    name = scope["profile_id"]
    require_text(name, "profile ID")
    runtime = profiles.load_profile(name)
    if scope["profile_sha256"] != profiles.APPROVED[runtime.name]:
        raise ValueError("runtime profile digest mismatch")
    features = scope["features"]
    if features != [] and (features != ["client"] or name != "arch-x86_64-gnu"):
        raise ValueError("unsupported feature set for this runtime")
    check_checkout(scope)
    if scope["package_sha256"] == scope["lock_sha256"]:
        raise ValueError("duplicate rollback artifacts")
    for filename, key in (("predecessor.crate", "package_sha256"),
                          ("predecessor.lock", "lock_sha256")):
        path = directory / filename
        check_file(path)
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != scope[key]:
                raise ValueError(f"digest mismatch: {filename}")


def check_release(path):
    if ".." in path.parts:
        raise ValueError("use a physical path without '..' for the receipt")
    path = path.absolute()
    receipt, _ = read_json(path)
    require_fields(receipt, {"schema", "scope", "evidence"}, "receipt")
    if receipt["schema"] != "pamlume-qualification-v1":
        raise ValueError("unsupported receipt schema")
    scope = receipt["scope"]
    check_scope(scope, path.parent)
    evidence = receipt["evidence"]
    require_fields(evidence, {f"{kind}.json" for kind in KINDS}, "evidence")
    for kind in KINDS:
        filename = f"{kind}.json"
        report, digest = read_json(path.parent / filename)
        if evidence[filename] != digest:
            raise ValueError(f"digest mismatch: {filename}")
        fields = {"kind", "scope", "result", "summary"}
        if kind == "review":
            fields.update({"reviewer", "independent", "disposition"})
        require_fields(report, fields, filename)
        if report["kind"] != kind or report["scope"] != scope or report["result"] != "pass":
            raise ValueError(f"mismatched or unsuccessful report: {filename}")
        require_text(report["summary"], "report summary")
        if kind == "review":
            require_text(report["reviewer"], "reviewer")
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", report["reviewer"])
                    or report["independent"] is not True or report["disposition"] != "approve"):
                raise ValueError("expected independent approval")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, help="physical path without '..' or symbolic links")
    try:
        check_release(parser.parse_args().receipt)
    except subprocess.SubprocessError:
        print("Cannot verify local checkout or predecessor ancestry.", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Invalid receipt: {error}", file=sys.stderr)
        return 1
    print("Qualification receipt is internally consistent for this scope.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
