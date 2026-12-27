# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check or list one module's Linux-PAM exports or compare two modules' hook names
without loading either file."""

import argparse
import subprocess
import sys
from pathlib import Path

import run
from native import isolate


def inventory(path):
    names, stderr = isolate.read_exports(path)
    if stderr:
        raise ValueError(f"readelf: {stderr}")
    if not names:
        raise ValueError("no PAM exports")
    exports = set()
    for name in names:
        if name not in run.ALL_ENTRIES:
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
        isolate.inspect_module(module.absolute(), expected)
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
    for group, hooks in run.ENTRIES.items():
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
        choices=run.ENTRIES,
        help="export_module! groups: " + ", ".join(run.ENTRIES),
    )
    args = parser.parse_args(argv)
    if len(set(args.groups)) != len(args.groups):
        parser.error("specify each group only once")

    expected = [name for group in args.groups for name in run.ENTRIES[group]]
    if check(args.module, expected) is None:
        return 1
    print("Matched PAM exports:", *expected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
