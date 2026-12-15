#!/usr/bin/env python
"""R5 Mutation proof for M-B (error safety)."""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

MUTATIONS = [
    (
        ROOT / "core" / "llm.py",
        "llm_emit_raw_str_e",
        '_emit_model_event("ollama", model, prompt_chars, 0, latency_ms, False, e)',
        '_emit_model_event("ollama", model, prompt_chars, 0, latency_ms, False, str(e))',
    ),
    (
        ROOT / "core" / "recovery.py",
        "recovery_debug_raw_str_error",
        'metadata["error_detail"] = redact(f"{type(error).__name__}: {error}")[:500]',
        'metadata["error_detail"] = str(error)',
    ),
]

killed = 0
for target, name, old, new in MUTATIONS:
    orig = target.read_text(encoding="utf-8")
    assert old in orig, f"Target not found in {target} for {name}"
    try:
        target.write_text(orig.replace(old, new, 1), encoding="utf-8")
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "tests/test_m_b_error_safety.py",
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
        target.write_text(orig, encoding="utf-8")

print(f"Mutation score: {killed}/{len(MUTATIONS)}")
sys.exit(0 if killed == len(MUTATIONS) else 1)
