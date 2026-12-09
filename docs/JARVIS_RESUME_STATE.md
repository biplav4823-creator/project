# JARVIS OS — Resume State

**Last updated:** 2026-12-09
**Workspace:** `C:\Users\bipla\jarvis-ag-lead`
**Branch:** `jarvis/antigravity-lead`
**Base HEAD:** `f44c4b441429cd41f566b4df16315399db5b4087` (CP-59 `baseline-cp59`)
**Merge-readiness fixes:** F1 `3851930`, F2 `7bb0470`, F3 `8218b1e`, F4 `300e361`,
F5 `49c4429`, F4b (GAP closure) `6321b1f` — this docs commit follows F4b.

## Current Gate Status
- **G2a (P0 error redaction, atomic state+events, leases/fencing, idempotency-key forwarding):** `DONE_VERIFIED`, committed `4843d6b`.
- **G2b (subprocess bounds, semantic verifier, post_execution interrupt):** `DONE_VERIFIED`, committed `c0dd9c1`. Boundary honesty (v18/F2d): `tools/python_tool.py` enforces a Windows Job Object (kill-on-close, process/job memory limits at 512 MB, fail-closed) only; filesystem, network, and credentials are NOT enforced — the socket block is a best-effort egress hint, not isolation.
- **M-A/M-B/M-C (central redaction, error safety across sinks, path containment):** `DONE_VERIFIED`, committed `c8bdcdd`, `56dc0f9`, `705d71b`. Evidence in `docs/EVIDENCE_LEDGER.md` (LEDGER-010…016) and `docs/THREAT_MODEL.md`.
- **M5–M16 wiring (subsystems, placeholder tools, model-call events):** committed `a42a22b`; defects found by v17 audit fixed under F1–F5 below.
- **F1 (P0) `tools/system.py`:** `DONE_VERIFIED` `3851930` — `run_cmd` allowlist `{echo, dir, ver}`, never `shell=True`; env reads restricted to a safe-key allowlist; `env_set` touches only a child-process env dict; `system_info` leaks no cwd/executable/env values. Tag: local.
- **F2 (P0) `tools/python_tool.py`:** `DONE_VERIFIED` `7bb0470` — Job Object flags `0x2000|0x100|0x200` at 512 MB; every ctypes call checked, fail-closed; `pandas` removed from eager template imports (measured: hard-killed at 512 MB, passes at 768 MB). Tag: local-live (real subprocesses).
- **F3 (P1) `core/llm.py`:** `DONE_VERIFIED` `8218b1e` — errors scrubbed via `redact_error_payload` before `_emit_model_event` on both provider paths; dict-branch payloads redacted via `redact_value`. Tag: local (mocked HTTP in tests).
- **F4 (P1) `core/readiness_audit.py`:** `DONE_VERIFIED` `300e361` + `6321b1f` — forced unreachable URLs and planner env-set removed; prompt restored to `calculate 2 + 3`; secret handling via central `core/redact.py` (`{8,}` minimum, no regression vs baseline); model-call pipeline proven by an explicit labelled-mock check (`requests.post` stubbed, tagged mocked). GAP=0 earned: the only former GAP now reports SKIP for the default single-candidate flow (no model call expected) with the pipeline PASS proven separately. Tag: mocked (labelled) for the model-call check, local for the rest.
- **F5 (P1) test hang:** `DONE_VERIFIED` `49c4429` — root cause was an unbounded post-timeout `communicate()` in `tools/python_tool.py` plus a POSIX group-kill that targeted the parent's process group (child had no own session). Fixed with `start_new_session=True` on POSIX, a parent-group guard, and a bounded `_reap()` (5 s grace). Full suite: 51 passed in ~7–11 s (Windows, local). Tag: local.

## Verification (final HEAD, local unless tagged)
- `python -B verify_pre_master.py` → `BASELINE PASSED` (35 verifiers, local).
- `python -B -m core.readiness_audit` → `PASS=34 FAIL=0 GAP=0 SKIP=1` (local; model-call pipeline check tagged mocked).
- `python -B -m pytest tests -q` → `51 passed` (local; HTTP mocked in provider-path tests).

## Known Limitations (do not overclaim)
- Job Object is process control, not a filesystem/network/credential sandbox (see F2/G2b above).
- `pandas` is not pre-imported in `run_python` user code under the 512 MB limit; import it explicitly and it stays memory-bounded (may be hard-killed).
- OmniRoute: UNVERIFIED (reachable, `authentication_required` in v17 probe; no live inference proven).
- Ollama: local-live detection only (model catalog probe passed in v17; tiny live inference timed out — UNVERIFIED).
- F5 POSIX fix verified on Windows (code path platform-guarded); confirm on Linux CI that the suite finishes well under 120 s.

## Next Step (merge gate, per directive v18)
Open PR on GitHub: base `main`, compare `jarvis/antigravity-lead`; wait for green CI; merge with "Create a merge commit". Do not merge locally; do not delete branches.
