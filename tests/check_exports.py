# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a module's Linux-PAM exports without loading it."""

import argparse
import subprocess
import sys
from pathlib import Path

import run
from native import isolate


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("module", metavar="MODULE", type=Path)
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
    try:
        if not args.module.is_file():
            raise ValueError("expected a regular file")
        isolate.inspect_module(args.module.absolute(), expected)
    except subprocess.TimeoutExpired as error:
        detail = f"readelf timed out after {error.timeout} seconds"
    except subprocess.CalledProcessError as error:
        detail = f"readelf failed ({error.returncode}): {error.stderr or ''}"
    except (OSError, ValueError) as error:
        detail = str(error)
    else:
        print("Matched PAM exports:", *expected)
        return 0

    print(f"Cannot check {args.module}: {detail}".rstrip(": \n"), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
