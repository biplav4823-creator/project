#!/usr/bin/env python
"""R5 Mutation proof for M-A (core/redact.py)."""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
TARGET = ROOT / "core" / "redact.py"
ORIG = TARGET.read_text(encoding="utf-8")

MUTATIONS = [
    ("sk_regex_20_regression", "{8,256}", "{20,256}"),
    ("fail_open_on_exception", "return REDACTION_ERROR", "return str(text)"),
]

killed = 0
try:
    for name, old, new in MUTATIONS:
        assert old in ORIG, f"Target string not found for mutation {name}"
        TARGET.write_text(ORIG.replace(old, new, 1), encoding="utf-8")
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "tests/test_m_a_redaction.py",
                "-q",
                "-p",
                "no:randomly",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        status = "KILLED" if res.returncode != 0 else "SURVIVED"
        print(f"[{status}] {name} (rc={res.returncode})")
        if res.returncode != 0:
            killed += 1
finally:
    TARGET.write_text(ORIG, encoding="utf-8")

print(f"Mutation score: {killed}/{len(MUTATIONS)}")
sys.exit(0 if killed == len(MUTATIONS) else 1)
