# Evidence Ledger - JARVIS Adversarial Closure v19

**Start HEAD**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`  
**Branch**: `jarvis/antigravity-lead`  
**Remote**: `https://github.com/biplav4823-creator/project.git`

---

## Phase 0: Baseline Snapshot

| Item | Value | LEDGER ID |
|------|-------|-----------|
| HEAD | `a42a22bbac2221e415e67a6e4615f2c8c1ca967b` | LEDGER-000 |
| Branch | `jarvis/antigravity-lead` | LEDGER-000 |
| Remote HEAD match | YES (`a42a22bbac2221e415e67a6e4615f2c8c1ca967b`) | LEDGER-000 |
| Python | `Python 3.11.9` | LEDGER-000 |
| Node | `v24.21.0` | LEDGER-000 |
| `pytest tests/ -q -p no:randomly` | `10 passed in 9.65s` | LEDGER-000 |
| `python -B verify_pre_master.py` | `BASELINE PASSED` (35 verifiers, 54 required files) | LEDGER-000 |
| `python -B -m core.readiness_audit` | `SUMMARY: PASS=34  FAIL=0  GAP=0  SKIP=0` | LEDGER-000 |
| `verify_cp58.py`, `verify_cp59.py` vs `f44c4b4` | Empty diff (untouched) | LEDGER-000 |
| `pip freeze` | Captured (148 packages incl. `pytest==9.1.0`, `hypothesis==6.170.32`, `psutil==7.2.2`, `requests==2.33.1`, `cryptography==50.0.2`) | LEDGER-000 |

---

## Phase 0: RED Baseline Reproduction of v17 Findings (on `a42a22b`)

### LEDGER-001 — V17-V0: G2a/G2b separate commits
- **Command**: `git -C C:\Users\bipla\jarvis-ag-lead log --oneline -5`
- **Timestamp**: `2026-12-07T17:20:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**:
  ```
  a42a22b M5-M16: wire subsystems, placeholder tools, model-call event emission
  c0dd9c1 G2b: subprocess sandbox with output cap, memory limit, process-tree kill; semantic verifier with INDETERMINATE; post_execution interrupt
  f727297 M3: fix secret-scanner false positives with narrow allowlist
  4843d6b G2a: error redaction, atomic events, leases/fencing, idempotency
  f44c4b4 Merge pull request #8 from biplav4823-creator/cp59-readiness-audit
  ```
- **Status**: VERIFIED
- **Correction (v18/F2d)**: The `c0dd9c1` commit subject's word "sandbox" is inaccurate.
  `tools/python_tool.py` enforces a Windows Job Object (kill-on-close, process/job
  memory limits) only; filesystem, network, and credentials are NOT enforced — the
  socket block is a best-effort egress hint, not isolation.

### LEDGER-002 — V17-V1: Existing G2a/G2b tests
- **Command**: `python -B -m pytest tests/ -q -p no:randomly`
- **Timestamp**: `2026-12-07T17:19:26Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**: `10 passed in 9.65s`
- **Status**: VERIFIED

### LEDGER-003 — V17-V2: Redaction regression (`_SECRET_RE` `{20,}` vs `{8,}` + duplicate regexes)
- **Command**: `python -B tests\mutations\repro_v17_findings.py`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**:
  ```
  === V17-V2: Redaction regression ===
    secret string len=15
  [FAIL] SECRET_RE catches short sk- (15 chars total) :: pattern=(sk-[A-Za-z0-9_-]{20,}|bearer\s+[A-Za-z0-9._~+/=-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})
  ```
- **Status**: VERIFIED (defect reproduced)

### LEDGER-004 — V17-V3: Error payload secret leak (`str(e)` into events/returns)
- **Command**: `python -B tests\mutations\repro_v17_findings.py`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**:
  ```
  === V17-V3: Error payload leak ===
  [FAIL] model_call event payload has no str(e) secret :: error_field=gateway failed with key sk-LEAKLEAKLEAK1234567890
  ```
  Additional sites confirmed via source scan: `core/llm.py:189,220`, `tools/system.py:60`, `core/recovery.py:54`, `core/readiness_audit.py:104`.
- **Status**: VERIFIED (defect reproduced)

### LEDGER-005 — V17-V4: Files tool path traversal unrestricted
- **Command**: `python -B tests\mutations\repro_v17_findings.py`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**:
  ```
  === V17-V4: Files path traversal ===
  [FAIL] No traversal paths read successfully :: results=[('C:\\Users\\bipla\\AppData\\Local\\Temp\\tmp2qckihe_.txt', 'READ', 59), ('..\\AppData\\Local\\Temp\\tmp2qckihe_.txt', 'READ', 59)]
  ```
- **Status**: VERIFIED (defect reproduced)

### LEDGER-006 — V17-V5: Audit integrity issues
- **Command**: `python -B tests\mutations\repro_v17_findings.py` + `python -B -m core.readiness_audit`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**:
  ```
  [FAIL] _ALLOWLISTED_PROBES absent :: has_allowlist=True
  PASS model-call events (tokens/cost)  - runtime emits no model_call events; cost metrics are empty
  ```
- **Status**: VERIFIED (defect reproduced)

### LEDGER-007 — V17-V6: Temp scripts in repo
- **Command**: `python -B tests\mutations\repro_v17_findings.py`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**: `[PASS] No temp scripts in repo :: found=[]`
- **Status**: VERIFIED (did not reproduce on `a42a22b` — no `_tmp_*.py` or `_tmp_*.md` present)

### LEDGER-008 — V17-V7: Provider live checks
- **Status**: UNVERIFIED (baseline; deferred to Milestone M-H)

### LEDGER-009 — V17-V8: Docs outdated
- **Command**: `python -B tests\mutations\repro_v17_findings.py`
- **Timestamp**: `2026-12-07T17:23:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**: `[FAIL] Resume doc up-to-date and jarvis-handoffs exists :: has_handoffs=False, claims_uncommitted=True`
- **Status**: VERIFIED (defect reproduced)

---

## Milestone M-A: Central Redaction Choke Point (`core/redact.py`)

### LEDGER-010 — M-A Fail-first proof (R4)
- **Command**: `python -B -m pytest tests\test_m_a_redaction.py -q -p no:randomly` (before creating `core/redact.py`)
- **Timestamp**: `2026-12-07T17:26:00Z`
- **Commit**: `a42a22bbac2221e415e67a6e4615f2c8c1ca967b`
- **Output excerpt**: `8 failed in 2.33s` (`ModuleNotFoundError: No module named 'core.redact'`, `AssertionError: core/llm.py does not import core.redact`)
- **Status**: VERIFIED

### LEDGER-011 — M-A Implementation & 10x Determinism (R7)
- **Command**: `1..10 | ForEach-Object { python -B -m pytest tests\test_m_a_redaction.py -q -p no:randomly }`
- **Timestamp**: `2026-12-07T17:29:12Z`
- **Output excerpt**: `8 passed in 1.28s-1.43s` (10/10 runs passed, 0 flakes)
- **Status**: VERIFIED

### LEDGER-012 — M-A Mutation Proof (R5)
- **Command**: `python -B tests\mutations\mutate_m_a.py`
- **Timestamp**: `2026-12-07T17:28:41Z`
- **Output excerpt**:
  ```
  [KILLED] sk_regex_20_regression (rc=1)
  [KILLED] fail_open_on_exception (rc=1)
  Mutation score: 2/2
  ```
- **Status**: VERIFIED

---

## Milestone M-B: Error Safety Across All Sinks

### LEDGER-013 — M-B Fail-first proof (R4)
- **Command**: `python -B -m pytest tests\test_m_b_error_safety.py -q -p no:randomly` (on `c8bdcdd`)
- **Timestamp**: `2026-12-07T17:45:00Z`
- **Output excerpt**: `4 failed in 1.68s` (`test_model_call_error_schema_and_redaction`, `test_debug_mode_still_redacts_in_recovery`, `test_sink_sweep_10_plus_origins`, `test_lint_guard_no_raw_exception_stringification`)
- **Status**: VERIFIED

### LEDGER-014 — M-B Implementation, Mutation Proof (R5), & 10x Determinism (R7)
- **Command**: `python -B tests\mutations\mutate_m_b.py` + 10x `pytest tests\test_m_b_error_safety.py` + `pytest tests/ -q -p no:randomly`
- **Timestamp**: `2026-12-07T17:51:18Z`
- **Output excerpt**: `Mutation score: 2/2`; 10/10 runs `4 passed in 1.41s-1.56s`; full suite `22 passed in 9.64s`
- **Status**: VERIFIED

---

## Milestone M-C: Path Traversal Hardening (`tools/files.py`, `core/artifacts.py`)

### LEDGER-015 — M-C Fail-first proof (R4)
- **Command**: `python -B -m pytest tests\test_m_c_path_traversal.py -q -p no:randomly` (on `56dc0f9`)
- **Timestamp**: `2026-12-07T17:58:00Z`
- **Output excerpt**: `6 failed, 23 passed in 3.89s` (incl. `\\\\?\\C:\\Windows\\win.ini` read succeeding and `ArtifactStore` junction escape succeeding)
- **Status**: VERIFIED

### LEDGER-016 — M-C Implementation, Mutation Proof (R5), & 25x Determinism (R7)
- **Command**: `python -B tests\mutations\mutate_m_c.py` + 25x `pytest tests\test_m_c_path_traversal.py` + `pytest tests/ -q -p no:randomly`
- **Timestamp**: `2026-12-07T19:11:06Z`
- **Output excerpt**: `Mutation score: 2/2` (`bypass_root_containment`, `bypass_toctou_handle_check`); 25/25 runs `29 passed in 0.76s-1.55s`; full suite `51 passed in 9.12s`
- **Status**: VERIFIED



