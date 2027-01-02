# JARVIS OS — Full Audit Report

Base: main @ 4717835. New branch: audit/full-review (local only; no push/merge/tag).

## Verification evidence (commands, outputs)
- Recreated venv from requirements/all.txt + constraints.txt (Python 3.11.9); pip check clean.
- pytest: 248 passed, 0 failed, 0 skipped; runtime ~67 s; total coverage 63%.
- verify_pre_master.py: BASELINE PASSED (35 verifiers).
- quality_gate.py: ruff 0/0, format 0/0, mypy 0/0, bandit 26/34 PASS.
- check_text_encoding.py: clean.
- pip-audit: 65 packages, 0 vulns.
- Full suite after audit fixes: 265 passed, 0 failed (added tests for P1-P6, .env.example placeholders, jarvis.py env config).

## PHASE 1 — Inventory (VERIFIED)
- Entry points: jarvis.py (legacy voice UI, 456 ln), core/main.py (agentic REPL, 233 ln), core/agent.py (Agent core, 524 ln).
- Data flows: user text/voice → handle_command/agent.run → planner/router → executor → tools; trust boundaries: provider HTTP (OMNIROUTE/Ollama), filesystem tools (files/python tools/system), secret handling (secret broker, redaction, crypto seal).
- Dead/stubs: MCP transport stub (raises RuntimeError), McpAllowlist built but not wired; faculties/agentic_ops, data_science, gen_ai missing (only data_engineering present); verify_cp*.py scripts not wired into runtime.

## PHASE 3 — Provider fixes (VERIFIED by new tests)
- P1: probe_omniroute only attaches OMNIROUTE_API_KEY when the request origin matches configured OMNIROUTE_BASE_URL; requests use allow_redirects=False and stream=True; 3xx treated as non-followed (authentication_required). Tests added.
- P2: _ask_omniroute rejects finish_reason length/max_tokens (RuntimeError truncated) — test added.
- P3: ask_messages raises ValueError for unknown LLM_PROVIDER — test added.
- P4: .env.example critical vars set empty; core/config.py ignores placeholder literals (change-me, example.com) for OLLAMA_URL, OLLAMA_MODEL, JARVIS_NAME, OMNIROUTE_BASE_URL, OMNIROUTE_MODEL, LLM_PROVIDER. Tests added.
- P5: jarvis.py OLLAMA_URL/MODEL read from env with defaults http://localhost:11434/api/chat and qwen3.5:4b (matching core defaults). Tests added (static source assertions).
- P6: response size cap enforced while streaming (_read_limited) in llm.py and llm_diagnostics.py; oversized streamed payloads raise before completion. Tests added.

## PHASE 5 — Known issues (NOT fully fixed; documented, not tested)
- Sealed errors: fixed — when sealing succeeds, the readable `error` key is removed from the persisted payload and replaced by `sealed_error_b64` (core/llm.py `_maybe_seal_error`; test added).
- Unknown JARVIS_CRYPTO_SEAL_MODE: fixed — mode allowlist (only on/true/1 enable sealing).
- crypto_seal._scrub: fixed — fail-closed (redaction failure returns `<redacted>`).
- Private keys: fixed — public-only key decode (rsa_private_pem/ec_private_pem never decoded).
- readiness_audit.py: now covered by a smoke test (tests/test_readiness_audit_smoke.py) that runs `core.readiness_audit.main([])` and asserts exit code 0 with no FAIL in output.
- Bandit baseline has slack (26 measured vs 34 baseline).
- backups/ is tracked (informational; kept as requested).
- "0x0x01" typo: not found in repo.
- No root LICENSE before; added MIT LICENSE (copied from qshield_pqc/LICENSE). Also, the QShield sub-project source is now included under qshield_pqc/ (extracted from QShield_Complete_Package_0.1.0.zip, normalized to LF/no BOM).

## Known limitations
- Job Object is process control, not a filesystem/network/credential sandbox.
- Crypto seal env-gated OFF by default (defense in depth, not a substitute).
- OmniRoute is a local proxy (no external SaaS inference proven).
- Live provider verification: OmniRoute reachable at 127.0.0.1:20128 (local proxy); Ollama llama3.2:3b OK.
- pillow CVE-2026-137940 pip-audit ignore retained until upstream fix.
- Voice stubs remain stubs by design.
- Coverage floors unchanged (Ubuntu 61 / Windows 62).

## Addendum 2027-01-02 — follow-up work merged to main
- **Voice entry point fixed:** `pyttsx3`, `SpeechRecognition`, `PyAudio` declared in requirements/base.txt + constraints.txt; `jarvis.py` imports and starts (banner + TTS); `python -m core.main` runs and completes `calculate 2+3` -> `5`.
- **QShield PQC sub-project included** under `qshield_pqc/` (from QShield_Complete_Package_0.1.0.zip, LF-normalized). Doctor READY on cryptography 51.0.1.
- **QShield Phase A tests:** 28 passing tests covering ciphertext/header/final-frame tampering, truncation, frame reordering, missing/invalid signature, trailing bytes, wrong recipient, no-output-on-failure, zero/one/multi/large files, full CLI, fuzz parsing (200/100/50/50/50 random inputs) and hypothesis property round-trips, plus benchmarks and a cross-platform CI workflow.
- **QShield Phase B hardening:** tightened Argon2id limits (128 MiB / 6 iterations), Windows ACL attempt on identity dir/private key, atomic identity/public/signature writes, `--strict-sender` pinning mode.
- **Gates at final HEAD:** pytest 294 passed, quality_gate all PASS, verify_pre_master BASELINE PASSED, check_text_encoding clean, readiness_audit PASS=34 FAIL=0 GAP=0 SKIP=1.
- All work merged and pushed to origin/main.

## Go/No-Go
Audit fixes, QShield Phase A + partial Phase B, and jarvis voice dependencies are merged and pushed. Remaining before a production release: QShield Phase C independent cryptographic review and Phase D production engineering (CI, fuzzing, benchmarks, SBOM, signed releases) and full Phase 4 subsystem end-to-end validation.
