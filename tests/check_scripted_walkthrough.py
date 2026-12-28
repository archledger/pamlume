# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replay the pending notice walkthrough from a generated scripted starter in CI."""

import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

TEST = "tests::pending_notice_waits_for_each_resume"
NOTICE = "Demo access is unavailable"


def check(project, stage, diagnostic=None):
    result = subprocess.run(
        ["cargo", "test", "--lib", "--locked", "--offline", "--", "--exact", TEST],
        cwd=project,
        env={**os.environ, "CARGO_TARGET_DIR": str(project / "target")},
        capture_output=True,
        text=True,
    )
    if NOTICE in result.stdout or NOTICE in result.stderr:
        raise SystemExit(f"{stage} exposed notice text")

    lines = result.stdout.splitlines()
    status = "FAILED" if diagnostic else "ok"
    summary = "FAILED. 0 passed; 1 failed;" if diagnostic else "ok. 1 passed; 0 failed;"
    if (
        result.returncode != (101 if diagnostic else 0)
        or lines.count(f"test {TEST} ... {status}") != 1
        or not any(line.startswith(f"test result: {summary}") for line in lines)
    ):
        raise SystemExit(f"{stage} expected {TEST} {status}, cargo exited {result.returncode}")

    if diagnostic:
        panics = re.findall(
            rf"^thread '{re.escape(TEST)}'(?: \(\d+\))? panicked at .+:\n(.*)$",
            result.stdout,
            re.MULTILINE,
        )
        if panics != [diagnostic] or lines.count(diagnostic) != 1:
            raise SystemExit(f"{stage} expected one panic with '{diagnostic}'")
    print(f"{stage} verified {diagnostic or '1 passed'}")


def main():
    last_resume = "assert_eq!(authentication_status(script, args), Status::AUTH_ERR);"
    exercises = [
        ("Skipped resume", last_resume, "// " + last_resume, "missing operation at step 3"),
        (
            "Changed notice",
            f'source.info(c"{NOTICE}.")',
            f'source.info(c"{NOTICE}")',
            "unexpected operation at step 1",
        ),
    ]
    with TemporaryDirectory() as directory:
        project = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(name, project / name)
        source = project / "src/lib.rs"
        source.parent.mkdir()
        original = Path("src/lib.rs").read_text()
        source.write_text(original)
        check(project, "Original test")
        for stage, before, after, diagnostic in exercises:
            if original.count(before) != 1:
                raise SystemExit(f"{stage} expected one edit site in src/lib.rs")
            source.write_text(original.replace(before, after))
            check(project, stage, diagnostic)
            source.write_text(original)
            check(project, f"{stage} restoration")


if __name__ == "__main__":
    main()
