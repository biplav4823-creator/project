# JARVIS Threat Model & Redaction Contract

**Baseline Commit**: 42a22bbac2221e415e67a6e4615f2c8c1ca967b  
**Scope**: All core subsystems, tools, voice stubs, and LLM providers.

---

## 1. STRIDE Threat Model

| Subsystem | Asset | Trust Boundary | STRIDE Threat | Existing Control | Test ID | Residual Risk |
|-----------|-------|----------------|---------------|------------------|---------|---------------|
| Secret Broker (`core/vault.py`) | API keys, tokens, credentials | Broker <-> Tool/Runtime/Logs | **I** (Information Disclosure): secret value leaks via `repr`, logs, or errors | `scrub()` removes registered secrets (`MIN_SECRET_LEN=6`) | `T-M-F-VAULT` (M-F), `verify_cp57.py` | Scoped access/revocation & sink-sweep verified in M-F; purpose scrubbed in audit log (M-F fix) |
| Owner Policy (`core/owner.py`) | Privilege & approval rules | Untrusted input/child <-> Policy engine | **E** (Elevation of Privilege): unauthorized action or child escalation | Policy checks in `core/owner.py` & `core/approval.py` | `T-M-F-OWNER` (M-F), `verify_cp52.py` | Deny-by-default & audit of policy changes verified in M-F |
| Memory (`core/memory.py`) | Persisted user/job memories | Agent <-> SQLite FTS store | **I/T** (Disclosure/Tampering): secret persisted in memory; DB corruption | `_SECRET` regex on write | `T-M-F-MEM` (M-F), `verify_cp51.py` | Duplicate regex replaced by `core/redact.py` (M-A); metadata redaction (source/tags/job_id) verified in M-F; concurrency/corruption in M-F |
| Scheduler (`core/scheduler.py`) | Scheduled jobs & leases | Multi-worker <-> SQLite | **T/D** (Tampering/DoS): double-dispatch, lost job on crash | Lease/fencing in `core/scheduler.py` | `T-M-F-SCHED` (M-F), `verify_cp55.py` | 8-worker x 200-iter race & crash recovery tested in M-F; atomic claim via UPDATE...WHERE next_run=? + threading.Lock |
| Artifact Store (`core/artifacts.py`) | Content-addressed blobs & metadata | Caller <-> Filesystem | **T/I/D**: path traversal, oversized blob, partial write | SHA-256 `ID_RE`, `MAX_BYTES=50MB`, `_atomic_write` | `T-M-C-ART`, `T-M-F-ART` (M-C/M-F), `verify_cp56.py` | Root containment & fault injection hardened in M-C/M-F |
| Delegation (`core/delegation.py`) | Depth & budget tokens | Parent agent <-> Child agent | **E/D**: child resets budget or exceeds depth | Depth/budget tracking in `core/delegation.py` | `T-M-F-DELEG` (M-F), `verify_cp49.py` | Fail-closed budget/depth enforcement verified in M-F; shared budget across tree via `_delegation_shared` |
| Skill Registry / MCP (`core/skill_manifest.py`, `core/skill_manager.py`, `core/skill_policy.py`) | Allowed skills & MCP servers | External manifest/tool <-> Runtime | **S/E/T** (Spoofing/Elevation/Tampering): unlisted MCP tool or tampered manifest | Allowlist & manifest validation | `T-M-F-MCP` (M-F), `verify_cp49.py`, `verify_cp33.py` | Non-allowlisted denial & tampering detection tested in M-F |
| Skill Scanner (`core/skill_scanner.py`) | Skill source code safety | Untrusted skill code <-> Host Python | **E/T**: obfuscated `eval`/`exec`, base64 payload, subprocess, file/net escape | Static AST/regex scan | `T-M-F-SCAN` (M-F), `verify_cp58.py` | Evasion corpus & no-auto-exec verified in M-F; import bindings, subprocess funcs, encoded payloads, pathlib traversal, __builtins__ subscript covered |
| DAG (`core/dag.py`) | Execution graph & dependencies | Planner <-> Executor | **D/T**: cycles, missed failure propagation, 10k-node blowup | Cycle check & topological run | `T-M-F-DAG` (M-F), `verify_cp54.py` | Diamond, cancel, partial-failure, 10k perf bound tested in M-F |
| `model_call` events (`core/llm.py`, `core/trace.py`) | Telemetry & error diagnostics | Provider SDK <-> Event/Trace sinks | **I**: raw `str(e)` leaks API keys into `model_call` event | `_emit_model_event(..., str(e))` (DEFECT) | `T-M-B-SINK` (M-B), `T-M-F-MODEL` (M-F) | Fixed in M-B via central `core/redact.py` + structured error schema; M-F adds redacted re-raise when `redact(str(e)) != str(e)` |
| Files tool (`tools/files.py`) | Host filesystem | Agent/Tool args <-> OS filesystem | **I/T/E**: arbitrary path read/write/delete outside workspace, junctions, ADS, reserved names | None (`_resolve` has no root check) (DEFECT) | `T-M-C-FILES` (M-C) | Hardened in M-C with realpath containment, Win32 checks, TOCTOU guard |
| System tool (`tools/system.py`, `tools/python_tool.py`) | OS shell, env, child processes | Tool args <-> OS process/env | **E/I/D**: command injection, `shell=True`, env secret leak, orphan processes, OOM | `python_tool.py` Job Object + scrubbed env; `system.py` unhardened (DEFECT) | `T-M-E-G2B` (M-E), `T-M-G-SYS` (M-G) | `system.run_cmd` hardened in M-G: allowlist {echo, dir, ver}, safe env filter, metachar rejection, Windows builtin wrapping; G2b real boundaries proved in M-E |
| Calculator (`tools/calculator.py`) | Expression evaluator | Untrusted expr <-> Python process | **D/E**: `9**9**9` CPU/RAM DoS, AST/attribute gadget | Basic AST eval | `T-M-G-CALC` (M-G) | Hypothesis fuzzing + resource limits in M-G (input 10k, AST nodes 1k, exponent 10k, magnitude 1e308, attribute/dunder blocked) |
| Voice (`voice/stt.py`, `voice/tts.py`, `voice/vad.py`) | Audio I/O capabilities | Caller <-> Stubs | **R/T** (Repudiation): stub falsely reports success | Stubs | `T-M-G-VOICE` (M-G) | Explicit not-implemented error verified in M-G (empty results + `note` field); stubs remain stubs by design |
| Providers (`core/llm.py`, `core/llm_diagnostics.py`) | External LLM endpoints | Local runtime <-> HTTP/TLS | **I/D/T**: key leak on 401/500, slow-loris hang, >50MB payload, `file://` redirect | `_request_omniroute` + fallback | `T-M-H-PROV` (M-H), `verify_cp35.py`, `verify_cp36.py` | Adversarial HTTP mock suite & live Ollama check in M-H; redacted re-raise fixed; GAP: no request/response size cap |

---

## 2. Redaction Contract (Single Choke Point)

### Definition of a Secret
Any credential, token, key, or high-entropy secret matching:
- Provider API keys: `sk-`, `sk-proj-`, `sk-ant-` (minimum 8 chars after prefix)
- Auth headers: `Bearer <token>`, `Basic <token>` (`>=8` chars)
- Cloud/VCS/SaaS tokens: AWS `AKIA`/`ASIA` + secret key pairs, GitHub `ghp_`/`gho_`/`github_pat_`, Slack `xox*`, Google `AIza*`
- Structured tokens: JWT triples (`eyJ...\.eyJ...\....`), multi-line PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- Connection strings & URL userinfo: `scheme://user:pass@host`
- Key-value / JSON fields: `api_key`, `token`, `password`, `secret`, `authorization`
- High-entropy token heuristic (documented thresholds, excluding git SHAs, UUIDs, file paths)

### Single Choke Point
- **Module**: `core/redact.py` (`redact(text)`, `redact_dict(obj)`, `redact_exception(exc)`).
- All duplicate regexes in `core/llm.py`, `core/memory.py`, `core/readiness_audit.py`, `core/trace.py`, `core/errors.py` are deleted and replaced with imports from `core/redact.py`.
- **Fail-closed guarantee**: If `redact()` raises any internal exception, it returns `"[REDACTION_ERROR]"` — never the raw input.
- **Idempotency**: `redact(redact(x)) == redact(x)`.

### Sink Invariant
> **Invariant**: No secret (plain, JSON-escaped, URL-encoded, base64-encoded, or partial `>=8` char form) reaches any sink.

**Enumerated Sinks**:
1. Event callbacks (`model_call` and orchestrator events) -> tested in M-B (`T-M-B-SINK`)
2. `StateStore` SQLite rows (`events`, `jobs`, `leases`) -> tested in M-B (`T-M-B-SINK`)
3. Trace records (`core/trace.py`) -> tested in M-B (`T-M-B-SINK`)
4. Log files / Python `logging` -> tested in M-B (`T-M-B-SINK`)
5. Artifacts (`core/artifacts.py`) -> tested in M-B (`T-M-B-SINK`)
6. Tool outputs (`tools/system.py`, `tools/files.py`, `core/tool_runtime.py`) -> tested in M-B (`T-M-B-SINK`)
7. Exceptions & recovery metadata (`core/errors.py`, `core/recovery.py`) -> tested in M-B (`T-M-B-SINK`)
8. `stdout` / `stderr` -> tested in M-B (`T-M-B-SINK`)

