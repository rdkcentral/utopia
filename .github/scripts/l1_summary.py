#!/usr/bin/env python3
"""Summarize L1 unit test results (gtest JSON reports + lcov tracefile) into one JSON file."""
import argparse
import glob
import json
import os
import re
import subprocess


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


SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")


def changed_lines(base_sha, head_sha):
    """Return {relative_path: set(line numbers)} of lines added/modified in the PR (non-test sources)."""
    out = subprocess.run(["git", "diff", "--unified=0", "--no-color", base_sha, head_sha],
                         capture_output=True, text=True, check=True).stdout
    changes, path = {}, None
    for line in out.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            path = p[2:] if p.startswith("b/") else None
            if path and (not path.endswith(SOURCE_EXT) or path.startswith("source/test/")):
                path = None
        elif path and line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) or 1)
            if count:
                changes.setdefault(path, set()).update(range(start, start + count))
    return changes


def parse_tracefile(path):
    """Return {source_path: {"lines": {line: hits}, "functions": [(start, end_or_None, name, hits)]}}."""
    files, cur = {}, None
    if not os.path.isfile(path):
        return files
    fn_hits = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("SF:"):
                cur = {"lines": {}, "fn": []}
                fn_hits = {}
                files[line[3:]] = cur
            elif cur is None:
                continue
            elif line.startswith("DA:"):
                parts = line[3:].split(",")
                cur["lines"][int(parts[0])] = cur["lines"].get(int(parts[0]), 0) + int(float(parts[1]))
            elif line.startswith("FN:"):
                parts = line[3:].split(",")
                if len(parts) >= 3 and parts[1].isdigit():
                    cur["fn"].append([int(parts[0]), int(parts[1]), ",".join(parts[2:])])
                else:
                    cur["fn"].append([int(parts[0]), None, ",".join(parts[1:])])
            elif line.startswith("FNDA:"):
                cnt, name = line[5:].split(",", 1)
                fn_hits[name] = fn_hits.get(name, 0) + int(float(cnt))
                cur["fn_hits"] = fn_hits
    for data in files.values():
        hits = data.pop("fn_hits", {})
        fns = sorted(data.pop("fn"), key=lambda x: x[0])
        out = []
        for i, (start, end, name) in enumerate(fns):
            if end is None:
                end = fns[i + 1][0] - 1 if i + 1 < len(fns) else 10 ** 9
            out.append((start, end, name, hits.get(name, 0)))
        data["functions"] = out
    return files


def pr_change_coverage(trace_path, base_sha, head_sha):
    changes = changed_lines(base_sha, head_sha)
    trace = parse_tracefile(trace_path)
    result = {"files": [], "lines": {"hit": 0, "total": 0}, "functions": {"hit": 0, "total": 0},
              "not_in_coverage": []}
    for rel, lines in sorted(changes.items()):
        match = next((d for sf, d in trace.items() if sf.endswith("/" + rel) or sf == rel), None)
        if match is None:
            if not rel.endswith((".h", ".hpp")):
                result["not_in_coverage"].append(rel)
            continue
        exe = [ln for ln in sorted(lines) if ln in match["lines"]]
        hit = [ln for ln in exe if match["lines"][ln] > 0]
        missed = [ln for ln in exe if match["lines"][ln] == 0]
        fns = [f for f in match["functions"] if any(f[0] <= ln <= f[1] for ln in lines)]
        fhit = [f for f in fns if f[3] > 0]
        if not exe and not fns:
            continue
        result["files"].append({
            "file": rel,
            "lines": {"hit": len(hit), "total": len(exe)},
            "functions": {"hit": len(fhit), "total": len(fns)},
            "uncovered_lines": missed,
            "uncovered_functions": [f[2] for f in fns if f[3] == 0],
        })
        result["lines"]["hit"] += len(hit)
        result["lines"]["total"] += len(exe)
        result["functions"]["hit"] += len(fhit)
        result["functions"]["total"] += len(fns)
    for v in (result["lines"], result["functions"]):
        v["pct"] = round(100.0 * v["hit"] / v["total"], 1) if v["total"] else None
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--coverage", default="coverage.info")
    ap.add_argument("--reports", default="/tmp/Gtest_Report")
    ap.add_argument("--log", default="")
    ap.add_argument("--sha", default="")
    ap.add_argument("--ref", default="")
    ap.add_argument("--diff-base", default="", help="base commit; enables PR change coverage")
    ap.add_argument("--ut-outcome", default="")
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
        "ut_outcome": args.ut_outcome,
        "coverage_file_found": os.path.isfile(args.coverage),
        "report_dir_found": os.path.isdir(args.reports),
    }
    if args.diff_base:
        try:
            summary["pr_changes"] = pr_change_coverage(args.coverage, args.diff_base, "HEAD")
        except (subprocess.CalledProcessError, OSError) as exc:
            summary["pr_changes_error"] = str(exc)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps({k: summary[k] for k in ("coverage", "tests", "crashed_binaries")}, indent=2))


if __name__ == "__main__":
    main()
