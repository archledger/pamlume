# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replay the documented failures from a generated starter in CI."""

import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

SCRIPTED_TEST = "tests::pending_notice_waits_for_each_resume"
CLIENT_TEST = "tests::answers_only_prompts_in_order"
NOTICE = "Demo access is unavailable"


def check(project, test, stage, diagnostic=None):
    client = test == CLIENT_TEST
    command = ["cargo", "test", "--locked", "--offline"]
    if not client:
        command.extend(["--lib", "--", "--exact", test])
    result = subprocess.run(
        command,
        cwd=project,
        env={**os.environ, "CARGO_TARGET_DIR": str(project / "target")},
        capture_output=True,
        text=True,
    )
    for output in (result.stdout, result.stderr):
        if client and re.search(r"\b(Forest|Animal|Trail closed|Shelter|fox|den|hut)\b", output):
            raise SystemExit(f"{stage} exposed a message or answer")
        if not client and NOTICE in output:
            raise SystemExit(f"{stage} exposed notice text")

    lines = result.stdout.splitlines()
    status = "FAILED" if diagnostic else "ok"
    failed = 1 if diagnostic else 0
    passed = (17 if client else 1) - failed
    summary = f"test result: {status}. {passed} passed; {failed} failed;"
    failures = [
        line for line in lines if line.startswith("test ") and line.endswith(" ... FAILED")
    ]
    summaries = [line for line in lines if line.startswith("test result:")]
    if (
        result.returncode != (101 if diagnostic else 0)
        or lines.count(f"test {test} ... {status}") != 1
        or failures != ([f"test {test} ... FAILED"] if diagnostic else [])
        or len(summaries) != 1
        or not summaries[0].startswith(summary)
    ):
        raise SystemExit(
            f"{stage} expected {test} {status} with {passed} passing and {failed} failing, "
            f"cargo exited {result.returncode}"
        )

    if diagnostic:
        panics = re.findall(
            r"^thread '([^']+)'(?: \(\d+\))? panicked at .+:\n(.*)\n"
            r"(?=note: |stack backtrace:|\n|\Z)",
            result.stdout,
            re.MULTILINE,
        )
        if panics != [(test, diagnostic)] or lines.count(diagnostic) != 1:
            raise SystemExit(f"{stage} expected one panic with '{diagnostic}'")
    success = "all 17 client tests" if client else "1 passed"
    print(f"{stage} verified {diagnostic or success}", flush=True)


def scripted_exercises():
    last_resume = "assert_eq!(authentication_status(script, args), Status::AUTH_ERR);"
    return [
        ("Skipped resume", last_resume, "// " + last_resume, "missing operation at step 3"),
        (
            "Changed notice",
            f'source.info(c"{NOTICE}.")',
            f'source.info(c"{NOTICE}")',
            "unexpected operation at step 1",
        ),
    ]


def client_exercises():
    before = '''fn answers_only_prompts_in_order() {
        assert_auth_reply(
            &mut Demo,
            &mixed_batch(),
            Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),'''
    return [
        (
            "Changed answer",
            before,
            before.replace('b"den"', 'b"hut"'),
            "unexpected answers (first mismatch at answer 2, message 4)",
        ),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("starter", choices=("scripted", "client"))
    if parser.parse_args().starter == "client":
        path, test, exercises = "src/main.rs", CLIENT_TEST, client_exercises()
        baseline = "Client baseline"
    else:
        path, test, exercises = "src/lib.rs", SCRIPTED_TEST, scripted_exercises()
        baseline = "Original test"

    with TemporaryDirectory() as directory:
        project = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(name, project / name)
        source = project / path
        source.parent.mkdir()
        original = Path(path).read_text()
        source.write_text(original)
        check(project, test, baseline)
        for stage, before, after, diagnostic in exercises:
            if original.count(before) != 1:
                raise SystemExit(f"{stage} expected one edit site in {path}")
            source.write_text(original.replace(before, after))
            check(project, test, stage, diagnostic)
            source.write_text(original)
            check(project, test, f"{stage} restoration")


if __name__ == "__main__":
    main()
