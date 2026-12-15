#!/usr/bin/env python
"""R5 Mutation proof for M-C (path traversal)."""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
TARGET = ROOT / "tools" / "files.py"
ORIG = TARGET.read_text(encoding="utf-8")

MUTATIONS = [
    (
        "bypass_root_containment",
        '    if not _is_within_roots(resolved, roots):\n        raise PermissionError(redact(f"Path outside allowed roots: {raw}"))',
        '    if False:\n        raise PermissionError("disabled")',
    ),
    (
        "bypass_toctou_handle_check",
        'def _verify_handle_within_roots(\n    file_obj: Any,\n    roots: list[pathlib.Path],\n    expected_resolved: pathlib.Path | None = None,\n) -> None:\n    if os.name != "nt":',
        'def _verify_handle_within_roots(\n    file_obj: Any,\n    roots: list[pathlib.Path],\n    expected_resolved: pathlib.Path | None = None,\n) -> None:\n    return\n    if os.name != "nt":',
    ),
]

killed = 0
try:
    for name, old, new in MUTATIONS:
        assert old in ORIG, f"Target not found for {name}"
        TARGET.write_text(ORIG.replace(old, new, 1), encoding="utf-8")
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "tests/test_m_c_path_traversal.py",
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
