# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check feature isolation from a generated starter's directory."""

import argparse
from io import StringIO
import json
import subprocess

MODULE_TESTS = {"session": 3, "identity": 3, "scripted": 7, "password": 4}


def require_finished(messages, success):
    finished = [m for m in messages if m["reason"] == "build-finished"]
    if (len(finished) != 1 or finished[0] is not messages[-1]
            or finished[0]["success"] is not success):
        raise ValueError(f"expected a single terminal build-finished (success={success})")


def feature_names(features):
    return ", ".join(features) or "(none)"


def verify_features(messages, expected, package):
    require_finished(messages, True)
    artifacts = []
    for message in messages:
        if message["reason"] != "compiler-artifact" or message["target"]["name"] != "pamlume":
            continue
        pinned = message["package_id"] == package["id"]
        if message["target"]["kind"] != ["lib"]:
            continue
        if not pinned:
            raise ValueError("wrong package revision")
        artifacts.append(message)
    if len(artifacts) != 1:
        raise ValueError(f"expected one pamlume artifact, found {len(artifacts)}")
    crate = artifacts[0]
    features = crate.get("features")
    if not isinstance(features, list) or not all(
        isinstance(name, str) and name and name.isprintable() for name in features
    ):
        raise ValueError("invalid pamlume features")
    observed = sorted(features)
    if observed != expected:
        raise ValueError(f"expected pamlume features {feature_names(expected)}, found {feature_names(observed)}")


def verify_summary(lines, mode):
    summaries = [line for line in lines if line.startswith("test result:")]
    prefix = f"test result: ok. {MODULE_TESTS[mode]} passed; 0 failed; 0 ignored;"
    if len(summaries) != 1 or not summaries[0].startswith(prefix):
        raise ValueError(f"expected one {mode} summary starting with {prefix}")


def cargo(phase, command, *options):
    result = subprocess.run(
        ["cargo", command, "--locked", "--offline", *options],
        stdout=subprocess.PIPE, text=True,
    )
    if result.returncode:
        if command != "metadata":
            print(result.stdout, end="")
        raise SystemExit(f"{phase}: cargo {command} exited with status {result.returncode}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(
        description="Run from a trusted generated starter after cargo fetch --locked. "
                    "Builds the starter and runs its tests offline.",
        epilog="Module builds use no pamlume features. The client starter always "
               "requires 'client'. Only the scripted and client starters add "
               "'test-support' for tests.",
    )
    parser.add_argument("mode", choices=("client", *MODULE_TESTS))
    parser.add_argument("--shipped", action="store_true",
                        help="require the shipped module's test count and zero ignored tests")
    args = parser.parse_args()
    mode = args.mode
    normal = ["client"] if mode == "client" else []
    test_features = normal + ["test-support"] if mode in ("client", "scripted") else []
    test_options = [] if mode == "client" else ["--lib"]
    check_count = args.shipped and mode in MODULE_TESTS
    if check_count:
        test_options.extend(["--", "--color=never"])

    metadata = json.loads(cargo("metadata", "metadata", "--format-version=1"))
    packages = [p for p in metadata["packages"] if p["name"] == "pamlume"]
    if len(packages) != 1:
        raise SystemExit(f"metadata: expected one pamlume package, found {len(packages)}")

    for phase, command, options, expected in (
        ("initial build", "build", [], normal),
        ("test", "test", test_options, test_features),
        ("rebuild", "build", [], normal),
    ):
        output = cargo(phase, command, "--message-format=json-render-diagnostics", *options)
        messages = []
        try:
            lines = StringIO(output)
            for line in lines:
                if line.startswith("{"):
                    messages.append(json.loads(line))
                    if command == "test" and messages[-1]["reason"] == "build-finished":
                        break
                else:
                    print(line, end="")
            test_output = lines.read()
            print(test_output, end="")
            verify_features(messages, expected, packages[0])
            if command == "test" and check_count:
                verify_summary(test_output.split("\n"), mode)
        except (KeyError, TypeError, ValueError) as error:
            raise SystemExit(f"{phase}: {error}") from error
        print(f"{phase}: pamlume features: {feature_names(expected)}", flush=True)


if __name__ == "__main__":
    main()
