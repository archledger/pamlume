# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline tests for the benchmark contract. No native execution."""

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import bench


class FrequencyPolicyTests(unittest.TestCase):
    def test_reports_each_governor(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            for name, governor in (("policy4", "schedutil"), ("policy0", "performance")):
                (root / name).mkdir()
                (root / name / "scaling_governor").write_text(governor + "\n")
            self.assertEqual(bench.frequency_policy(root), "policy0=performance, policy4=schedutil")

    def test_unavailable_policies(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch) / "cpufreq"
            self.assertEqual(bench.frequency_policy(root), "unavailable in guest")
            (root / "policy0").mkdir(parents=True)
            (root / "policy1" / "scaling_governor").mkdir(parents=True)
            (root / "policy2").mkdir()
            (root / "policy2" / "scaling_governor").write_text("powersave\n")
            self.assertEqual(bench.frequency_policy(root),
                             "policy0=unavailable, policy1=unavailable, policy2=powersave")


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.series = {
            "case": "prompt", "status": 6, "prompts": 512, "operations": 512,
            "build_flags": ["--release"], "package_sha256": "a" * 64,
            "resolution_ns": 1, "samples_ns": [5120] * 30,
        }

    def test_rejects_mismatched_workloads(self):
        for field, value in (("status", 0), ("prompts", 511), ("case", "cached"),
                             ("operations", 511), ("build_flags", []),
                             ("package_sha256", "b" * 64), ("resolution_ns", 2)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                bench.compare(self.series, {**self.series, field: value})

    def test_rejects_shared_invalid_workloads(self):
        for change in ({"status": 0}, {"prompts": 0}, {"case": "unsupported"},
                       {"samples_ns": [5120] * 29}, {"samples_ns": [5120] * 29 + [1]}):
            bad = {**self.series, **change}
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.compare(bad, bad)

    def test_paired_changes_and_nearest_rank_tail(self):
        # Medians differ, but the median paired change is zero.
        old = {**self.series, "samples_ns": [5120] * 16 + [10240] * 14}
        new = {**self.series, "samples_ns": [10240] * 2 + [5120] * 14
               + [10240] * 12 + [15360, 20480]}
        result = bench.compare(old, new)
        self.assertEqual(result["median_ns"], 20)
        self.assertEqual(result["p95_ns"], 30)
        self.assertEqual(result["median_change_pct"], 100)
        self.assertEqual(result["paired_median_pct"], 0)
        self.assertEqual(result["paired_interval_pct"], [0, 0])

    def test_rejects_unexpected_output(self):
        output = ("resolution 1\nload 1 0 0 300\ndispatch 8192 6 0 400\n"
                  "cached 8192 6 0 500\nsilent 8192 9 0 600\nprompt 512 6 512 700\n"
                  "stack 8 6 8 800\n")
        self.assertEqual(bench.parse(output)["prompt"]["elapsed_ns"], 700)
        for bad in (output + "extra\n", output.replace("512 6 512", "512 6 511"),
                    output.replace("8 6 8", "8 0 8"), output.replace("cached", "silent"),
                    output.replace("300", "1"), output.replace("resolution 1", "resolution 0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.parse(bad)

    def test_balances_all_positions(self):
        orders = list(bench.orders())
        self.assertEqual(len(orders), 30)
        for position in zip(*orders, strict=True):
            for label in ("release", "candidate", "c"):
                self.assertEqual(position.count(label), 10)

    def test_requires_guest_opt_in(self):
        with self.assertRaises(PermissionError):
            bench.require_guest({})

    def test_help_and_usage_errors_precede_guest_checks(self):
        for option, status in (("--help", 0), ("--unknown", 2), ("extra", 2)):
            with self.subTest(option=option):
                result = subprocess.run([sys.executable, "-B", bench.__file__, option],
                                        env={}, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertIn("usage:", result.stderr if status else result.stdout)

    def test_flags_only_increases_above_review_thresholds(self):
        candidate = {"load": {"median_change_pct": 10}, "cached": {"median_change_pct": -20}}
        self.assertEqual(bench.review_cases(candidate, 5), [])
        candidate["load"]["median_change_pct"] = 10.001
        self.assertEqual(bench.review_cases(candidate, 5.001), ["load", "stripped_bytes"])
