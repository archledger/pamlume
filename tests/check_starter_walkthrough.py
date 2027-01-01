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


def caller_line(source, call):
    start = 0
    end = len(source)
    if call in ("script.run", "script.run_step"):
        signature = "fn pending_notice_waits_for_each_resume() {"
        if source.count(signature) != 1:
            raise SystemExit(f"expected one {SCRIPTED_TEST} in src/lib.rs")
        start = source.index(signature)
        end = source.index("\n    }", start)
    anchor = call + "("
    expected = 3 if call == "script.run_step" else 1
    if source.count(anchor, start, end) != expected:
        raise SystemExit(f"expected {expected} occurrences of {call} in the exercise")
    return source.count("\n", 0, source.index(anchor, start, end)) + 1


def check(project, test, stage, diagnostic=None, caller=None):
    client = test == CLIENT_TEST
    command = ["cargo", "test", "--locked", "--offline", "--color=never"]
    if not client:
        command.extend(["--lib", "--", "--exact", test])
    result = subprocess.run(
        command,
        cwd=project,
        env={**os.environ, "CARGO_TARGET_DIR": str(project / "target"), "CARGO_TERM_VERBOSE": "false",
             "RUST_BACKTRACE": "0", "RUST_TEST_NOCAPTURE": "0"},
        capture_output=True,
        text=True,
    )
    # Leave both test streams intact, even if a test prints a Cargo progress line.
    stderr = result.stderr
    running = re.search(r"^     Running unittests src/(?:main|lib)\.rs \(", stderr, re.MULTILINE)
    if running:
        progress = re.sub(
            rf"^   Compiling pam_(?:client|scripted)_demo v[0-9.]+ \({re.escape(str(project))}\)$",
            "", stderr[:running.start()], flags=re.MULTILINE,
        )
        stderr = progress + running.group() + stderr[running.end():].removeprefix(f"{project}/target/")
    for output in (result.stdout, stderr):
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
        headers = [
            i for i, line in enumerate(lines)
            if re.fullmatch(r"thread '.+'(?: \(\d+\))? panicked at .+:", line)
        ]
        note = "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace"
        footer = ["", "", "failures:", f"    {test}", ""]
        if (
            len(headers) != 1
            or not lines[headers[0]].startswith(f"thread '{test}'")
            or lines.count(diagnostic) != 1
            or lines[headers[0] + 1 : lines.index(summaries[0])]
            not in ([diagnostic, *footer], [diagnostic, note, *footer])
        ):
            raise SystemExit(f"{stage} expected one panic with '{diagnostic}'")
        if not client:
            number = caller_line((project / "src/lib.rs").read_text(), caller)
            if not re.search(rf" panicked at src/lib\.rs:{number}:[1-9][0-9]*:$", lines[headers[0]]):
                raise SystemExit(f"{stage} expected {caller} at src/lib.rs:{number}")
    success = "all 17 client tests" if client else "1 passed"
    print(f"{stage} verified {diagnostic or success}", flush=True)


def scripted_exercises():
    last_resume = "assert_eq!(script.run_step(notify), Status::AUTH_ERR);"
    return [
        (
            "Skipped resume",
            last_resume,
            "// " + last_resume,
            "missing operation at step 3",
            "script.run",
        ),
        (
            "Changed notice",
            f'source.info(c"{NOTICE}.")',
            f'source.info(c"{NOTICE}")',
            "unexpected operation at step 1",
            "source.info",
        ),
        (
            "Premature retry",
            'let notify = |script: &mut Script| authentication_status(script, &[c"notice"]);',
            """let notify = |script: &mut Script| {
                let _ = authentication_status(script, &[c"notice"]);
                authentication_status(script, &[c"notice"])
            };""",
            "extra operation in run_step at step 2",
            "script.run_step",
        ),
    ]


def client_exercises():
    before = '''assert_auth_reply(
            &mut Demo,
            &mixed_batch(),
            Reply::Answers(vec![b"fox".to_vec(), b"den".to_vec()]),
        );'''
    return [
        (
            "Changed answer",
            before,
            before.replace('b"den"', 'b"hut"'),
            "unexpected answers (first mismatch at answer 2, message 4)",
            None,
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
        for stage, before, after, diagnostic, caller in exercises:
            if original.count(before) != 1:
                raise SystemExit(f"{stage} expected one edit site in {path}")
            if test == CLIENT_TEST:
                location = "fn answers_only_prompts_in_order() {\n        " + before
                if location not in original:
                    raise SystemExit(f"{stage} expected the edit site in {test}")
            source.write_text(original.replace(before, after))
            check(project, test, stage, diagnostic, caller)
            source.write_text(original)
            check(project, test, f"{stage} restoration")


if __name__ == "__main__":
    main()
