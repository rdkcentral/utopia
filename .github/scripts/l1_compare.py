#!/usr/bin/env python3
"""Compare PR L1 unit test summary against the develop baseline and render a Markdown report."""
import argparse
import json
import os

MARKER = "<!-- l1-unit-test-compare -->"
MAX_LIST = 50


def load(path):
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return None


def fmt_cov(c):
    return f'{c["pct"]:.1f}% ({c["hit"]}/{c["total"]})' if c else "n/a"


def delta(new, old, unit="", up_is_good=True):
    if new is None or old is None:
        return ""
    d = round(new - old, 1)
    if d == 0:
        return "⚪ 0"
    good = (d > 0) == up_is_good
    return f'{"🟢" if good else "🔴"} {"+" if d > 0 else ""}{d}{unit}'


def bullet_list(items):
    shown = [f"- `{i}`" for i in items[:MAX_LIST]]
    if len(items) > MAX_LIST:
        shown.append(f"- ...and {len(items) - MAX_LIST} more")
    return "\n".join(shown) if shown else "_None_"


def short(sha):
    return sha[:7] if sha else "unknown"


def render(base, head, base_run_url, head_run_url):
    out = [MARKER, "## L1 Unit Test Comparison: PR vs develop", ""]
    hc = head.get("coverage") or {}
    ht = head["tests"]

    if not base:
        out += [
            "⚠️ No develop baseline found, so there is nothing to compare against yet. "
            "A baseline is saved each time the Unit tests workflow runs on develop.",
            "",
            "| Metric | This PR |",
            "|---|---|",
            f'| Line coverage | {fmt_cov(hc.get("lines"))} |',
            f'| Function coverage | {fmt_cov(hc.get("functions"))} |',
            f'| Total tests | {ht["total"]} |',
            f'| Passed | {ht["passed"]} |',
            f'| Failed | {ht["failed"]} |',
            f'| Skipped | {ht["skipped"]} |',
            "",
            f'### Failed tests in this PR ({ht["failed"]})',
            bullet_list(head["failed_tests"]),
        ]
        if head.get("crashed_binaries"):
            out += ["", "### Crashed test binaries", bullet_list(head["crashed_binaries"])]
        out += ["", f"PR run: {head_run_url}"]
        return "\n".join(out), []

    bc = base.get("coverage") or {}
    bt = base["tests"]
    bl, hl = bc.get("lines"), hc.get("lines")
    bf, hf = bc.get("functions"), hc.get("functions")

    out += [
        f'Baseline: develop @ `{short(base.get("sha"))}` ([run]({base_run_url})) · '
        f'PR: `{short(head.get("sha"))}` ([run]({head_run_url}))',
        "",
        "| Metric | develop (baseline) | This PR | Change |",
        "|---|---|---|---|",
        f"| Line coverage | {fmt_cov(bl)} | {fmt_cov(hl)} | "
        f'{delta(hl and hl["pct"], bl and bl["pct"], "%")} |',
        f"| Function coverage | {fmt_cov(bf)} | {fmt_cov(hf)} | "
        f'{delta(hf and hf["pct"], bf and bf["pct"], "%")} |',
        f'| Total tests | {bt["total"]} | {ht["total"]} | {delta(ht["total"], bt["total"])} |',
        f'| Passed | {bt["passed"]} | {ht["passed"]} | {delta(ht["passed"], bt["passed"])} |',
        f'| Failed | {bt["failed"]} | {ht["failed"]} | {delta(ht["failed"], bt["failed"], up_is_good=False)} |',
        f'| Skipped | {bt["skipped"]} | {ht["skipped"]} | {delta(ht["skipped"], bt["skipped"], up_is_good=False)} |',
        "",
    ]

    base_all = set(base["passed_tests"]) | set(base["failed_tests"]) | set(base["skipped_tests"])
    head_all = set(head["passed_tests"]) | set(head["failed_tests"]) | set(head["skipped_tests"])
    base_failed, head_failed = set(base["failed_tests"]), set(head["failed_tests"])

    new_failures = sorted(head_failed - base_failed)
    fixed = sorted(base_failed - head_failed - (base_all - head_all))
    still_failing = sorted(head_failed & base_failed)
    added = sorted(head_all - base_all)
    removed = sorted(base_all - head_all)
    new_crashes = sorted(set(head.get("crashed_binaries", [])) - set(base.get("crashed_binaries", [])))

    findings = []
    if hl and bl and hl["pct"] < bl["pct"]:
        findings.append(f'🔴 Line coverage dropped from {bl["pct"]:.1f}% to {hl["pct"]:.1f}%.')
    if hf and bf and hf["pct"] < bf["pct"]:
        findings.append(f'🔴 Function coverage dropped from {bf["pct"]:.1f}% to {hf["pct"]:.1f}%.')
    if new_failures:
        findings.append(f"🔴 {len(new_failures)} test(s) fail in this PR but pass (or don't exist) on develop.")
    if new_crashes:
        findings.append(f"🔴 {len(new_crashes)} test binary(ies) crashed in this PR but not on develop.")
    if removed:
        findings.append(f"🟠 {len(removed)} test(s) that ran on develop did not run in this PR.")
    if fixed:
        findings.append(f"🟢 {len(fixed)} test(s) that fail on develop now pass.")
    if added:
        findings.append(f"🟢 {len(added)} new test(s) added.")
    if hl and bl and hl["pct"] > bl["pct"]:
        findings.append(f'🟢 Line coverage improved from {bl["pct"]:.1f}% to {hl["pct"]:.1f}%.')
    if not findings:
        findings.append("⚪ No change in coverage or test results compared to develop.")

    out += ["### Findings"] + [f"- {f}" for f in findings] + [""]
    out += [f"### Newly failing tests ({len(new_failures)})", bullet_list(new_failures), ""]
    out += [f"### All failed tests in this PR ({len(head['failed_tests'])})", bullet_list(head["failed_tests"]), ""]
    if still_failing:
        out += [f"<details><summary>Already failing on develop ({len(still_failing)})</summary>", "",
                bullet_list(still_failing), "", "</details>", ""]
    if fixed:
        out += [f"<details><summary>Fixed in this PR ({len(fixed)})</summary>", "", bullet_list(fixed), "", "</details>", ""]
    if added:
        out += [f"<details><summary>New tests ({len(added)})</summary>", "", bullet_list(added), "", "</details>", ""]
    if removed:
        out += [f"<details><summary>Tests not run in this PR ({len(removed)})</summary>", "", bullet_list(removed),
                "", "</details>", ""]
    if head.get("crashed_binaries"):
        out += ["### Crashed test binaries in this PR", bullet_list(head["crashed_binaries"]), ""]
    return "\n".join(out), new_failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="")
    ap.add_argument("--head", required=True)
    ap.add_argument("--base-run-url", default="")
    ap.add_argument("--head-run-url", default="")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    head = load(args.head)
    if head is None:
        body = f"{MARKER}\n## L1 Unit Test Comparison: PR vs develop\n\n❌ No unit test results were produced for this PR. Check the run log: {args.head_run_url}"
    else:
        body, _ = render(load(args.base), head, args.base_run_url, args.head_run_url)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(body + "\n")
    print(body)


if __name__ == "__main__":
    main()
