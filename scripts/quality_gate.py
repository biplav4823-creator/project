#!/usr/bin/env python3
"""Ratchet quality gate: fail if a tool count exceeds its baseline.

Usage:
    python scripts/quality_gate.py [ruff|format|mypy|bandit ...]

With no arguments all four checks run. Counts are compared with
quality-baseline.json at the repository root: PASS when
count <= baseline, FAIL when count > baseline. Exit codes:
0 all pass, 1 a count exceeds its baseline, 2 tool execution or
parse failure (never silently pass). Tools are run as
``[sys.executable, -m, TOOL, ...]`` so the gate is cross-platform.

Counting notes:
- ruff: length of the JSON list from ``ruff check --output-format=json``.
- format: ruff versions differ in --check output wording (older:
  lines starting "Would reformat"; newer: "unformatted:" blocks
  plus a summary line "N files would be reformatted"). The summary
  total is used when present, otherwise the per-file lines are
  counted, so the count is never silently zero on a mismatch.
- mypy: lines containing ": error:" (a duplicate-module abort
  still yields parseable error lines and is counted, not hidden).
- bandit: length of "results" in the JSON report.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = ROOT / "quality-baseline.json"
TOOLS = ("ruff", "format", "mypy", "bandit")


class ToolFailure(Exception):
    pass


def run_tool(args):
    proc = subprocess.run(
        [sys.executable, "-m"] + args,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        check=False,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    if "No module named" in combined:
        raise ToolFailure("tool module not available: " + combined.strip())
    return proc, combined


def count_ruff():
    proc, _combined = run_tool(["ruff", "check", ".", "--output-format=json"])
    try:
        data = json.loads(proc.stdout)
    except (ValueError, TypeError) as exc:
        raise ToolFailure("ruff JSON parse failed: " + str(exc))
    if not isinstance(data, list):
        raise ToolFailure("ruff JSON is not a list")
    return len(data)


def count_format():
    proc, combined = run_tool(["ruff", "format", "--check", "."])
    summary = re.findall(r"(\d+) files? would be reformatted", combined)
    if summary:
        return int(summary[-1])
    would = [
        line for line in combined.splitlines() if line.startswith("Would reformat")
    ]
    if would:
        return len(would)
    unformatted = [
        line for line in combined.splitlines() if line.startswith("unformatted:")
    ]
    if unformatted:
        return len(unformatted)
    if proc.returncode == 0:
        return 0
    raise ToolFailure("could not parse ruff format output")


def count_mypy():
    proc, combined = run_tool(
        ["mypy", "core", "tools", "capabilities", "--no-error-summary"]
    )
    lines = [line for line in combined.splitlines() if ": error:" in line]
    if (
        not lines
        and proc.returncode != 0
        and "error:" not in combined
        and "Traceback" in combined
    ):
        raise ToolFailure("mypy execution failed")
    return len(lines)


def count_bandit():
    proc, _combined = run_tool(
        ["bandit", "-r", "core", "tools", "capabilities", "-f", "json", "-q"]
    )
    text = proc.stdout
    start = text.find("{")
    if start >= 0:
        text = text[start:]
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise ToolFailure("bandit JSON parse failed: " + str(exc))
    results = data.get("results")
    if not isinstance(results, list):
        raise ToolFailure("bandit JSON has no results list")
    return len(results)


COUNTERS = {
    "ruff": count_ruff,
    "format": count_format,
    "mypy": count_mypy,
    "bandit": count_bandit,
}


def main(argv):
    selected = list(argv) if argv else list(TOOLS)
    unknown = [name for name in selected if name not in TOOLS]
    if unknown:
        print("error: unknown tool(s): " + ", ".join(unknown), file=sys.stderr)
        print("usage: quality_gate.py [ruff|format|mypy|bandit ...]", file=sys.stderr)
        return 2
    try:
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("error: cannot read baseline: " + str(exc), file=sys.stderr)
        return 2
    print("tool | count | baseline | verdict")
    failed = False
    exec_failed = False
    for name in selected:
        if name not in baseline:
            print(name + " | - | - | EXEC_FAIL")
            print("error: no baseline entry for " + name, file=sys.stderr)
            exec_failed = True
            continue
        base = baseline[name]
        try:
            count = COUNTERS[name]()
        except ToolFailure as exc:
            print(name + " | - | " + str(base) + " | EXEC_FAIL")
            print("error: " + name + ": " + str(exc), file=sys.stderr)
            exec_failed = True
            continue
        verdict = "PASS" if count <= base else "FAIL"
        if verdict == "FAIL":
            failed = True
        print(name + " | " + str(count) + " | " + str(base) + " | " + verdict)
    if exec_failed:
        return 2
    if failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
