# SPDX-License-Identifier: MIT OR Apache-2.0
"""Paired performance and size observations for the offline x86-64 guest."""

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import run
from native import isolate


BASE = "8982f74df8257ec09bfb69dad43fed0da1899627"
TRIALS = 30
# Per batch: operations, final status (0 denotes a successful load), prompts.
EXPECTED = {
    "load": (1, 0, 0),
    "dispatch": (8192, 6, 0),
    "cached": (8192, 6, 0),
    "silent": (8192, 9, 0),
    "prompt": (512, 6, 512),
    "stack": (8, 6, 8),
}


def validate(case, operations, status, prompts, resolution_ns, elapsed_ns):
    if EXPECTED.get(case) != (operations, status, prompts):
        raise ValueError("incomparable operation, status or prompt count")
    if resolution_ns <= 0 or elapsed_ns <= resolution_ns:
        raise ValueError("batch did not exceed timer resolution")


def parse(output):
    lines = output.splitlines()
    if len(lines) != 1 + len(EXPECTED) or not re.fullmatch(r"resolution [0-9]+", lines[0]):
        raise ValueError("unexpected benchmark transcript")
    resolution = int(lines[0].split()[1])
    measurements = {}
    for case, line in zip(EXPECTED, lines[1:], strict=True):
        if not re.fullmatch(rf"{case}( [0-9]+){{4}}", line):
            raise ValueError("unexpected benchmark row")
        count, status, prompts, elapsed = map(int, line.split()[1:])
        validate(case, count, status, prompts, resolution, elapsed)
        measurements[case] = dict(case=case, operations=count, status=status,
                                  prompts=prompts, resolution_ns=resolution, elapsed_ns=elapsed)
    return measurements


def compare(previous, current):
    left, right = previous.copy(), current.copy()
    before, after = left.pop("samples_ns"), right.pop("samples_ns")
    if left != right or len(before) != TRIALS or len(after) != TRIALS:
        raise ValueError("incomparable benchmark series")
    for elapsed in before + after:
        validate(left["case"], left["operations"], left["status"], left["prompts"],
                 left["resolution_ns"], elapsed)
    count = left["operations"]
    changes = sorted(100 * (b - a) / a for a, b in zip(before, after, strict=True))
    # Nearest-rank p95. The 10th and 21st paired changes bound an exact
    # distribution-free interval for the median at n=30 (binomial sign test).
    return {
        "median_ns": median(after) / count, "p95_ns": sorted(after)[28] / count,
        "median_change_pct": 100 * (median(after) - median(before)) / median(before),
        "paired_median_pct": median(changes),
        "paired_interval_pct": [changes[9], changes[20]],
    }


def review_cases(candidate, size_change):
    review = [case for case, row in candidate.items() if row["median_change_pct"] > 10]
    if size_change > 5:
        review.append("stripped_bytes")
    return review


def orders():
    # Each batch of six trials includes every possible ordering once.
    return list(itertools.permutations(("release", "candidate", "c"))) * (TRIALS // 6)


def require_guest(env):
    if env.get("PAMLUME_OFFLINE_GUEST") != "1" or not os.getuid() or not os.geteuid():
        raise PermissionError("requires an unprivileged, disposable offline guest and explicit opt-in")


REFERENCE_FLAGS = ("-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-Wshadow",
                   "-DBENCH_REFERENCE", "-fPIC", "-shared")


def command(*args):
    subprocess.run(args, cwd=run.ROOT, env=run.BUILD_ENV, check=True, timeout=60)


def archive(root, name, revision):
    # Only the pinned ancestor and the clean, reviewed HEAD are inputs.
    source = root / name
    source.mkdir()
    bundle = root / "source.tar"
    command("git", "archive", "-o", bundle, revision)
    command("tar", "-xf", bundle, "-C", source)
    return source


def build(root, revision, toolchain):
    previous = archive(root, "before", BASE)
    current = archive(root, "latest", revision)
    native = current / "tests/native/bench.c"
    driver = root / "driver"
    command("cc", *run.DRIVER_FLAGS, native, "-o", driver, "-lpam", "-ldl", "-lmd")
    reference = root / "reference.so"
    command("cc", *REFERENCE_FLAGS, native, "-o", reference, "-lpam")
    consumer = (current / "tests/consumers/bench.rs").read_text()
    tools = run.rust_tools(toolchain)
    paths = {
        label: run.build_cdylib(root / label, consumer, tools, "release",
                                dependency_root=source, with_fixture=False)
        for label, source in (("release", previous), ("candidate", current))
    }
    paths["c"] = reference
    return driver, {label: isolate.inspect_module(path, run.ENTRIES["Authentication"])
                    for label, path in paths.items()}


def describe(module):
    path = module.path
    sections = run.version("size", "-A", path)
    text, = re.findall(r"^\.text\s+(\d+)\s+", sections, re.MULTILINE)
    dynamic = run.version("readelf", "-dW", path)
    needed = re.findall(r"\(NEEDED\).*?\[([\w.+-]+)\]", dynamic)
    comments = run.version("readelf", "-p", ".comment", path)
    stripped = path.with_suffix(".stripped")
    command("strip", "--strip-all", "-o", stripped, path)
    return dict(sha256=module.digest, text_bytes=int(text), stripped_bytes=stripped.stat().st_size,
                needed=needed, lld=re.findall(r"Linker: LLD [0-9.]+", comments))


def measure(driver, modules, environment):
    flags = dict(rust=environment["build"], rustflags=environment["rustflags"],
                 driver=environment["cflags"], reference=REFERENCE_FLAGS)
    data = {}
    for label, module in modules.items():
        warmup = parse(isolate.run_benchmark(driver, module))
        for row in warmup.values():
            row.pop("elapsed_ns")
            row.update(build_flags=flags, package_sha256=environment["package_sha256"], samples_ns=[])
        data[label] = warmup
    for order in orders():
        for label in order:
            batch = parse(isolate.run_benchmark(driver, modules[label]))
            for case, row in batch.items():
                series = data[label][case]
                if row["resolution_ns"] != series["resolution_ns"]:
                    raise ValueError("timer resolution changed")
                series["samples_ns"].append(row["elapsed_ns"])
    return data


def frequency_policy(root):
    try:
        policies = sorted(root.iterdir())
    except OSError:
        return "unavailable in guest"
    governors = []
    for policy in policies:
        if not re.fullmatch(r"policy[0-9]+", policy.name):
            continue
        try:
            governor = (policy / "scaling_governor").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            governor = ""
        governors.append(f"{policy.name}={governor or 'unavailable'}")
    return ", ".join(governors) or "unavailable in guest"


def main():
    argparse.ArgumentParser(description=__doc__, allow_abbrev=False).parse_args()
    require_guest(os.environ)
    args = SimpleNamespace(command="bench", profile="release", toolchain="stable")
    info = run.environment(args)
    if info["state"] != "clean":
        raise ValueError("benchmark requires a clean checkout")
    command("git", "merge-base", "--is-ancestor", BASE, info["revision"])
    with TemporaryDirectory(prefix="pamlume-bench-") as scratch:
        driver, modules = build(Path(scratch), info["revision"], args.toolchain)
        artifacts = {label: describe(module) for label, module in modules.items()}
        package_hash = hashlib.sha256(json.dumps(info["packages"]).encode()).hexdigest()
        data = measure(driver, modules, dict(info, package_sha256=package_hash))
        if info != run.environment(args):
            raise ValueError("benchmark environment changed")
        info.update(base=BASE, tree=run.version("git", "rev-parse", "HEAD^{tree}"),
                    package_sha256=package_hash,
                    cpu=re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(),
                                  re.MULTILINE)[1],
                    os=os.uname().sysname, kernel=os.uname().release,
                    frequency_policy=frequency_policy(Path("/sys/devices/system/cpu/cpufreq")),
                    ld=run.version("ld", "-v"),
                    driver_sha256=isolate.digest(driver), reference_flags=REFERENCE_FLAGS)
    summary = {}
    for label, series in data.items():
        summary[label] = {case: compare(data["release"][case], row) for case, row in series.items()}
    before = artifacts["release"]["stripped_bytes"]
    after = artifacts["candidate"]["stripped_bytes"]
    change = 100 * (after - before) / before
    review = review_cases(summary["candidate"], change)
    # Shared controls appear once. Retain each batch in chronological order.
    raw = {label: {case: row["samples_ns"] for case, row in series.items()}
           for label, series in data.items()}
    print(json.dumps(dict(environment=info, artifacts=artifacts, order=orders(),
                          workloads=EXPECTED, resolution_ns=data["release"]["load"]["resolution_ns"],
                          samples_ns=raw, summary=summary, stripped_change_pct=change, review=review)))


if __name__ == "__main__":
    main()
