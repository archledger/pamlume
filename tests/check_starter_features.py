# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check feature isolation from a generated starter's directory."""

import argparse
import json
import subprocess


def require_finished(messages, success):
    finished = [m for m in messages if m["reason"] == "build-finished"]
    if (len(finished) != 1 or finished[0] is not messages[-1]
            or finished[0]["success"] is not success):
        raise ValueError(f"expected a single terminal build-finished (success={success})")


def feature_names(features):
    return ", ".join(features) or "(none)"


def verify_features(messages, expected, package):
    require_finished(messages, True)
    artifacts = [m for m in messages if m["reason"] == "compiler-artifact"
                 and m["target"]["name"] == "pamlume"]
    if len(artifacts) != 1:
        raise ValueError(f"expected one pamlume artifact, found {len(artifacts)}")
    crate = artifacts[0]
    if crate["package_id"] != package["id"]:
        raise ValueError("wrong package revision")
    features = crate.get("features")
    if not isinstance(features, list) or not all(
        isinstance(name, str) and name and name.isprintable() for name in features
    ):
        raise ValueError("invalid pamlume features")
    observed = sorted(features)
    if observed != expected:
        raise ValueError(f"expected pamlume features {feature_names(expected)}, found {feature_names(observed)}")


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
    parser.add_argument("mode", choices=("client", "session", "identity", "scripted", "password"))
    mode = parser.parse_args().mode
    normal = ["client"] if mode == "client" else []
    test_features = normal + ["test-support"] if mode in ("client", "scripted") else []
    test_options = [] if mode == "client" else ["--lib"]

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
            for line in output.splitlines():
                if line.startswith("{"):
                    messages.append(json.loads(line))
                else:
                    print(line)
            verify_features(messages, expected, packages[0])
        except (KeyError, TypeError, ValueError) as error:
            raise SystemExit(f"{phase}: {error}") from error
        print(f"{phase}: pamlume features: {feature_names(expected)}", flush=True)


if __name__ == "__main__":
    main()
