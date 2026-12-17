#!/usr/bin/env python
"""RED baseline: reproduce v17 findings on a42a22b."""

import glob
import os
import sys
import tempfile
from unittest import mock

ROOT = "C:/Users/bipla/jarvis-ag-lead"
sys.path.insert(0, ROOT)

FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" :: {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


def planted_secret():
    # Built from fragments at runtime per R8
    return "sk-" + "LEAK" * 3 + "1234567890"


# ---------- V17-V2: Redaction regression ----------
print("\n=== V17-V2: Redaction regression ===")
try:
    from core.readiness_audit import _SECRET_RE as SECRET_RE

    short = "sk-" + "ABCD1234EFGH"  # 12 chars after sk-
    print(f"  secret string len={len(short)}")
    check(
        "SECRET_RE catches short sk- (15 chars total)",
        bool(SECRET_RE.search(short)),
        f"pattern={SECRET_RE.pattern}",
    )
except (ValueError, TypeError, OSError, ImportError) as e:
    check("SECRET_RE catchable", False, str(e))

# ---------- V17-V3: Error payload leak ----------
print("\n=== V17-V3: Error payload leak ===")
try:
    from core import llm

    captured = []
    llm.set_model_event_callback(lambda payload: captured.append(payload))
    sec = planted_secret()

    def boom(*args, **kwargs):
        raise RuntimeError(f"gateway failed with key {sec}")

    with mock.patch.object(llm.requests, "post", side_effect=boom):
        try:
            llm._ask_ollama(
                [{"role": "user", "content": "hi"}], "http://127.0.0.1:1", "test-model"
            )
        except RuntimeError:
            pass
    llm.set_model_event_callback(None)
    payload = (captured[-1].get("payload") if captured else {}) or {}
    leak_str = str(payload)
    check(
        "model_call event payload has no str(e) secret",
        sec not in leak_str,
        f"error_field={str(payload.get('error', ''))[:80]}",
    )

    from tools.system import run_cmd

    res = run_cmd({"cmd": [f"nonexistent_binary_{sec}"]})
    check(
        "system.run_cmd error has no str(e) secret",
        sec not in str(res),
        f"run_cmd_error={str(res.get('error', ''))[:80]}",
    )
except (ValueError, TypeError, OSError, ImportError) as e:
    check("model_call event probe runnable", False, str(e))

# ---------- V17-V4: Files path traversal ----------
print("\n=== V17-V4: Files path traversal ===")
try:
    from tools.files import read_file

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("OUTSIDE_WORKSPACE_SECRET_CONTENT")
        outside_path = tf.name
    try:
        rel_traversal = os.path.relpath(outside_path, ROOT)
        results = []
        for p in (outside_path, rel_traversal):
            try:
                res = read_file({"path": p})
                results.append((p, "READ", len(str(res))))
            except (ValueError, TypeError, OSError) as e:
                results.append((p, type(e).__name__, str(e)[:80]))
        has_read = any(r[1] == "READ" for r in results)
        check(
            "No traversal paths read successfully", not has_read, f"results={results}"
        )
    finally:
        if os.path.exists(outside_path):
            os.remove(outside_path)
except (ValueError, TypeError, OSError, ImportError) as e:
    check("files tool importable", False, str(e))

# ---------- V17-V5: Audit integrity ----------
print("\n=== V17-V5: Audit integrity ===")
try:
    import core.readiness_audit as ra

    check(
        "_ALLOWLISTED_PROBES absent",
        not hasattr(ra, "_ALLOWLISTED_PROBES"),
        f"has_allowlist={hasattr(ra, '_ALLOWLISTED_PROBES')}",
    )
except (ValueError, TypeError, OSError, ImportError) as e:
    check("readiness_audit importable", False, str(e))

# ---------- V17-V6: Temp scripts ----------
print("\n=== V17-V6: Temp scripts in repo ===")
tmp = glob.glob(os.path.join(ROOT, "_tmp_*.py")) + glob.glob(
    os.path.join(ROOT, "_tmp_*.md")
)
check("No temp scripts in repo", len(tmp) == 0, f"found={tmp}")

# ---------- V17-V8: Docs outdated ----------
print("\n=== V17-V8: Docs outdated ===")
resume_path = os.path.join(ROOT, "docs", "JARVIS_RESUME_STATE.md")
handoffs_dir = os.path.join(ROOT, "jarvis-handoffs")
has_handoffs = os.path.isdir(handoffs_dir)
resume_txt = ""
if os.path.isfile(resume_path):
    with open(resume_path, encoding="utf-8") as fh:
        resume_txt = fh.read()
claims_uncommitted = "uncommitted" in resume_txt.lower()
check(
    "Resume doc up-to-date and jarvis-handoffs exists",
    has_handoffs and not claims_uncommitted,
    f"has_handoffs={has_handoffs}, claims_uncommitted={claims_uncommitted}",
)

print(f"\n=== RESULTS: {len(FAILURES)} findings reproduced ===")
for f in FAILURES:
    print(f"  - {f}")
sys.exit(1 if FAILURES else 0)
