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


def ranges(nums):
    out, start, prev = [], None, None
    for n in nums:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            out.append(f"{start}-{prev}" if prev != start else str(start))
            start = prev = n
    if start is not None:
        out.append(f"{start}-{prev}" if prev != start else str(start))
    text = ", ".join(out)
    return text if len(text) <= 120 else text[:117] + "..."


def pct_cell(c):
    if not c or not c.get("total"):
        return "n/a"
    return f'{c["pct"]:.1f}% ({c["hit"]}/{c["total"]})'


def problems_section(head, base):
    probs = []
    if head.get("ut_outcome") and head["ut_outcome"] != "success":
        probs.append(f'❌ `run_ut.sh` finished with status **{head["ut_outcome"]}** (build or coverage step failed).')
    if head.get("coverage_file_found") is False:
        probs.append("❌ No coverage data (`coverage.info`) was produced.")
    if head.get("report_dir_found") is False or head["tests"]["total"] == 0:
        probs.append("❌ No gtest results were found in `/tmp/Gtest_Report`.")
    base_crash = set((base or {}).get("crashed_binaries", []))
    for b in head.get("crashed_binaries", []):
        tag = "already crashes on develop" if b in base_crash else "new in this PR"
        probs.append(f"💥 Test binary `{b}` crashed ({tag}); its test results are missing from the counts.")
    if head.get("pr_changes_error"):
        probs.append(f'⚠️ Could not compute PR change coverage: {head["pr_changes_error"]}')
    if not probs:
        return []
    return ["### ⚠️ Problems"] + [f"- {p}" for p in probs] + [""]


def pr_changes_section(head):
    pc = head.get("pr_changes")
    if pc is None:
        return []
    out = ["### Coverage of code changed in this PR"]
    if not pc["files"] and not pc["not_in_coverage"]:
        return out + ["_No executable C/C++ source lines changed (test code is excluded)._", ""]
    out += [
        "| Scope | Lines | Functions |",
        "|---|---|---|",
        f'| Changed code | {pct_cell(pc["lines"])} | {pct_cell(pc["functions"])} |',
        "",
    ]
    if pc["files"]:
        out += ["| File | Lines | Functions | Uncovered changed lines | Uncovered functions |", "|---|---|---|---|---|"]
        for f in pc["files"]:
            out.append(f'| `{f["file"]}` | {pct_cell(dict(f["lines"], pct=100.0 * f["lines"]["hit"] / f["lines"]["total"] if f["lines"]["total"] else 0))} '
                       f'| {pct_cell(dict(f["functions"], pct=100.0 * f["functions"]["hit"] / f["functions"]["total"] if f["functions"]["total"] else 0))} '
                       f'| {ranges(f["uncovered_lines"]) or "-"} | {", ".join(f"`{n}`" for n in f["uncovered_functions"][:10]) or "-"} |')
        out.append("")
    if pc["not_in_coverage"]:
        out += ["Changed source files not built into any unit test (0% covered):", bullet_list(pc["not_in_coverage"]), ""]
    return out


def added_tests_section(head, added):
    hp, hf, hs = set(head["passed_tests"]), set(head["failed_tests"]), set(head["skipped_tests"])
    p = [t for t in added if t in hp]
    f = [t for t in added if t in hf]
    sk = [t for t in added if t in hs]
    out = ["### Test cases added in this PR",
           "| Added | Passed | Failed | Skipped |", "|---|---|---|---|",
           f"| {len(added)} | {len(p)} | {len(f)} | {len(sk)} |", ""]
    if f:
        out += ["Failed new tests:", bullet_list(f), ""]
    return out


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
        ] + problems_section(head, None) + pr_changes_section(head) + [
            f'### Failed tests in this PR ({ht["failed"]})',
            bullet_list(head["failed_tests"]),
        ]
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
    out += problems_section(head, base) + pr_changes_section(head) + added_tests_section(head, added)
    out += [f"### Newly failing tests ({len(new_failures)})", bullet_list(new_failures), ""]
    if fixed:
        out += [f"<details><summary>Fixed in this PR ({len(fixed)})</summary>", "", bullet_list(fixed), "", "</details>", ""]
    if added:
        out += [f"<details><summary>New tests ({len(added)})</summary>", "", bullet_list(added), "", "</details>", ""]
    if removed:
        out += [f"<details><summary>Tests not run in this PR ({len(removed)})</summary>", "", bullet_list(removed),
                "", "</details>", ""]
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
