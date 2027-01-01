# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check or list one module's Linux-PAM exports or compare two modules' hook names
without loading either file."""

import argparse
import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


ENTRIES = {
    "Authentication": ("pam_sm_authenticate", "pam_sm_setcred"),
    "Account": ("pam_sm_acct_mgmt",),
    "Session": ("pam_sm_open_session", "pam_sm_close_session"),
    "Password": ("pam_sm_chauthtok",),
}
ALL_ENTRIES = tuple(name for group in ENTRIES.values() for name in group)


@dataclass(frozen=True)
class Module:
    path: Path
    digest: str


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_exports(path):
    result = subprocess.run(
        ["/usr/bin/readelf", "--wide", "--dyn-syms", path], env={}, timeout=30,
        capture_output=True, text=True, check=True,
    )
    exports = []
    for line in result.stdout.splitlines():
        if "pam_sm_" not in line:
            continue
        fields = line.split(maxsplit=6)
        if len(fields) != 7:
            raise ValueError(f"malformed PAM symbol: {line}")
        kind, binding, visibility, tail = fields[3:]
        # GNU readelf may insert [attributes] before Ndx. Only one space
        # separates Ndx from the name, which can itself start with spaces.
        match = re.fullmatch(r"(\[[^]]*\]\s+)?(\S+) (.*)", tail)
        if not match:
            raise ValueError(f"malformed PAM symbol: {line}")
        attributes, index, name = match.groups()
        if not name.lstrip().startswith("pam_sm_"):
            continue
        if index == "UND" or binding == "LOCAL" or visibility in ("HIDDEN", "INTERNAL"):
            continue
        if attributes or name[0].isspace():
            raise ValueError(f"malformed PAM symbol: {line}")
        if kind != "FUNC" or binding != "GLOBAL" or visibility != "DEFAULT":
            raise ValueError(f"unexpected PAM symbol: {line}")
        exports.append(name)
    return exports, result.stderr


def require_exports(path, expected):
    exports, stderr = read_exports(path)
    if stderr or not exports or sorted(exports) != sorted(expected):
        raise ValueError(f"expected {expected}, found {exports}: {stderr}")


def inspect_module(path, expected):
    selected = Module(path, digest(path))
    require_exports(path, expected)
    return selected


def inventory(path):
    names, stderr = read_exports(path)
    if stderr:
        raise ValueError(f"readelf: {stderr}")
    if not names:
        raise ValueError("no PAM exports")
    exports = set()
    for name in names:
        if name not in ALL_ENTRIES:
            raise ValueError(f"unexpected PAM export: {name}")
        if name in exports:
            raise ValueError(f"duplicate PAM export: {name}")
        exports.add(name)
    return exports


def check(module, expected=None):
    try:
        if not module.is_file():
            raise ValueError("expected a regular file")
        if expected is None:
            return inventory(module.absolute())
        require_exports(module.absolute(), expected)
        return expected
    except subprocess.TimeoutExpired as error:
        detail = f"readelf timed out after {error.timeout} seconds"
    except subprocess.CalledProcessError as error:
        detail = f"readelf failed ({error.returncode}): {error.stderr or ''}"
    except (OSError, ValueError) as error:
        detail = str(error)
    print(f"Cannot check {module}: {detail}".rstrip(": \n"), file=sys.stderr)
    return None


def list_exports(module):
    exports = check(module)
    if exports is None:
        return 1
    for group, hooks in ENTRIES.items():
        present = [hook for hook in hooks if hook in exports]
        if present:
            status = "complete" if len(present) == len(hooks) else "partial"
            print(f"{group} ({status}):", *present)
    return 0


def compare(baseline, candidate):
    before = check(baseline)
    if before is None:
        return 1
    after = check(candidate)
    if after is None:
        return 1
    if before == after:
        print("Matched PAM exports:", *sorted(before))
        return 0
    if removed := before - after:
        print("Removed PAM exports:", *sorted(removed), file=sys.stderr)
    if added := after - before:
        print("Added PAM exports:", *sorted(added), file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        usage=(
            "%(prog)s MODULE GROUP [GROUP ...]\n"
            "       %(prog)s --list MODULE\n"
            "       %(prog)s --compare BASELINE CANDIDATE"
        ),
    )
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--compare":
        parser.add_argument("baseline", metavar="BASELINE", type=Path)
        parser.add_argument("candidate", metavar="CANDIDATE", type=Path)
        args = parser.parse_args(argv[1:])
        return compare(args.baseline, args.candidate)

    parser.add_argument("module", metavar="MODULE", type=Path)
    if argv and argv[0] == "--list":
        args = parser.parse_args(argv[1:])
        return list_exports(args.module)

    parser.add_argument(
        "groups",
        metavar="GROUP",
        nargs="+",
        choices=ENTRIES,
        help="export_module! groups: " + ", ".join(ENTRIES),
    )
    args = parser.parse_args(argv)
    if len(set(args.groups)) != len(args.groups):
        parser.error("specify each group only once")

    expected = [name for group in args.groups for name in ENTRIES[group]]
    if check(args.module, expected) is None:
        return 1
    print("Matched PAM exports:", *expected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
