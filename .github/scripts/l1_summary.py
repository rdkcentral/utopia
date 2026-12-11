#!/usr/bin/env python3
"""Summarize L1 unit test results (gtest JSON reports + lcov tracefile) into one JSON file."""
import argparse
import glob
import json
import os
import re


def parse_coverage(path):
    cov = {"lines": {"hit": 0, "total": 0}, "functions": {"hit": 0, "total": 0}}
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            key, _, val = line.strip().partition(":")
            if not val.isdigit():
                continue
            if key == "LH":
                cov["lines"]["hit"] += int(val)
            elif key == "LF":
                cov["lines"]["total"] += int(val)
            elif key == "FNH":
                cov["functions"]["hit"] += int(val)
            elif key == "FNF":
                cov["functions"]["total"] += int(val)
    for v in cov.values():
        v["pct"] = round(100.0 * v["hit"] / v["total"], 1) if v["total"] else 0.0
    return cov


def parse_gtest_reports(report_dir):
    passed, failed, skipped = [], [], []
    for path in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        for suite in data.get("testsuites", []):
            for case in suite.get("testsuite", []):
                name = f'{suite.get("name", "")}.{case.get("name", "")}'
                if case.get("failures"):
                    failed.append(name)
                elif case.get("result") == "SKIPPED" or case.get("status") == "NOTRUN":
                    skipped.append(name)
                else:
                    passed.append(name)
    return passed, failed, skipped


def parse_crashes(log_path):
    """Return test binaries that crashed (segfault/abort) based on run_ut.sh output."""
    crashed = []
    if not log_path or not os.path.isfile(log_path):
        return crashed
    current = None
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.search(r"Running (\S+\.bin)", line)
            if m:
                current = m.group(1)
                continue
            if current and re.search(r"Segmentation fault|Aborted|core dumped|terminate called", line):
                if current not in crashed:
                    crashed.append(current)
    return crashed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--coverage", default="coverage.info")
    ap.add_argument("--reports", default="/tmp/Gtest_Report")
    ap.add_argument("--log", default="")
    ap.add_argument("--sha", default="")
    ap.add_argument("--ref", default="")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    passed, failed, skipped = parse_gtest_reports(args.reports)
    summary = {
        "sha": args.sha,
        "ref": args.ref,
        "coverage": parse_coverage(args.coverage),
        "tests": {
            "total": len(passed) + len(failed) + len(skipped),
            "passed": len(passed),
            "failed": len(failed),
            "skipped": len(skipped),
        },
        "passed_tests": sorted(passed),
        "failed_tests": sorted(failed),
        "skipped_tests": sorted(skipped),
        "crashed_binaries": parse_crashes(args.log),
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps({k: summary[k] for k in ("coverage", "tests", "crashed_binaries")}, indent=2))


if __name__ == "__main__":
    main()
