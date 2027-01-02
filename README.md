# JARVIS

A local-first, **governed** agent runtime for tool-using LLM workflows.

JARVIS plans, executes, verifies and recovers multi-step jobs whose steps call
real tools (math, Python execution, files, system commands, data-science /
data-engineering / GenAI helpers). Every step passes through explicit risk,
permission and approval gates, and each execution's outcome is recorded so the
runtime can tell the difference between **succeeded**, **failed** and
**don't know whether it ran**.

It is deliberately local-first: no distributed workflow engine, no cloud
dependency, and no silent failure. Providers are pluggable, and everything
sensitive is scrubbed at a single choke point before it can reach any sink.

---

## Why this exists

Most agent frameworks optimise the happy path. JARVIS optimises the part that
actually bites in production:

- **Side effects you can recover from.** Tool calls are recorded with an
  outcome (`not_started` / `unknown` / `failed`) so a retry never blindly
  repeats an operation that may already have happened. Idempotency keys are
  forwarded and leases/fencing prevent double-dispatch.
- **Errors that never leak secrets.** A single redaction choke point
  (`core/redact.py`) scrubs plain, JSON-escaped, URL-encoded and base64 forms
  before anything reaches an event, the state DB, a trace, a log, an artifact,
  a tool output, a raised exception, or stdout/stderr. See
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the contract and the
  enumerated sinks.
- **Verification is not invocation.** A tool that *returned* is not a tool
  whose output was *verified*. The orchestrator records these as separate
  facts and fails the step when verification fails, without mislabelling the
  invocation.
- **Governance is a boundary, not a suggestion.** MCP is deny-by-default,
  skills must declare the capabilities they use, and delegation cannot escalate
  permissions or reset its budget.
- **Honest about boundaries.** The Python tool's Windows Job Object is
  *process control* (kill-on-close, memory cap), not a filesystem/network
  sandbox. The docs say so rather than overclaiming.

---

## Architecture

```
                 ┌──────────────┐
   goal ────────▶│   Planner    │──── routed steps ─┐
                 └──────────────┘                   │
                 ┌──────────────┐                   ▼
                 │ Orchestrator │◀──── controls ────┐
                 └──────┬───────┘                   │
                        │ dispatch                  │
                        ▼                           │
                 ┌──────────────┐   result   ┌─────▼──────┐
                 │  Executor /  │───────────▶│  Verifier  │
                 │ ToolRuntime  │            └─────┬──────┘
                 └──────┬───────┘                  │
                        │ error                      │ pass / fail
                        ▼                            ▼
                 ┌──────────────┐            ┌──────────────┐
                 │  Recovery    │            │ State/Context │
                 │  (decides)   │            │  (persists)   │
                 └──────────────┘            └──────────────┘
```

The ownership rule is the whole design:

> **Recovery decides; Orchestrator controls; Executor executes; Verifier verifies.**

Key modules:

| Area | Modules |
|---|---|
| Control plane | `core/agent.py`, `core/orchestrator.py`, `core/executor.py`, `core/verifier.py`, `core/recovery.py` |
| Boundaries & governance | `core/tool_runtime.py`, `core/skill_manifest.py`, `core/skill_policy.py`, `core/guardrail.py`, `core/approval.py`, `core/delegation.py` |
| Safety | `core/redact.py`, `core/errors.py`, `core/vault.py`, `core/skill_scanner.py` |
| State & memory | `core/state.py`, `core/state_store.py`, `core/memory.py`, `core/artifacts.py` |
| Providers | `core/llm.py`, `core/llm_diagnostics.py`, `core/llm_planner.py` |
| Planning | `core/planner.py`, `core/router.py`, `core/dag.py`, `core/scheduler.py` |
| Observability & evals | `core/trace.py`, `core/evals.py`, `core/readiness_audit.py` |
| Tools | `tools/` — `calculator`, `mathematics`, `python_tool`, `files`, `system`, `provider_tool` |
| Faculties | `faculties/` — data science, data engineering, GenAI, agentic ops |
| Voice | `voice/` — `stt`, `tts`, `vad` (explicit stubs; report not-implemented rather than fake success) |

---

## Quickstart

```powershell
# 1. Install the base runtime (add data / mathematics as needed)
pip install -r requirements/all.txt

# 2. Configure providers
copy .env.example .env   # then edit
```

Configuration lives in the environment or `.env`:

| Variable | Purpose | Default |
|---|---|---|
| `LLM_PROVIDER` | `omniroute` or `ollama` | `omniroute` |
| `OMNIROUTE_BASE_URL` | Gateway base URL | `http://127.0.0.1:20128/v1` |
| `OMNIROUTE_API_KEY` | Gateway credential | *(required for OmniRoute)* |
| `OMNIROUTE_MODEL` | Model id | `auto/coding` |
| `OLLAMA_URL` | Local Ollama URL | `http://localhost:11434` |
| `OLLAMA_MODEL` | Local model | `qwen3.5:4b` |
| `JARVIS_STATE_DB` | Override the state DB path | `jarvis_state.db` |
| `JARVIS_DEBUG_ERRORS` | `1` to keep raw exception detail **locally** | off |

If OmniRoute is unavailable, the runtime falls back to Ollama and attributes the
answer to the provider that actually produced it (`llm.last_provider()`).

---

## Running JARVIS

Two entry points are available:

```powershell
# Agentic REPL (planner, orchestrator, tools). Interactive; stdin is also read.
python -m core.main

# Non-interactive example: pipe one task line and exit.
"calculate 2+3" | python -m core.main

# Legacy voice assistant (Windows; needs a microphone + the voice deps
# pyttsx3 and SpeechRecognition, which are declared in requirements/base.txt).
# It is voice-driven (speech recognition), not stdin-driven.
python jarvis.py
```

---

## Verification

JARVIS is self-verifying. Three layers, all runnable locally:

```powershell
# Checkpoint regression suite (isolated, disposable DB per checkpoint)
python .\verify_pre_master.py

# Unit / safety tests (redaction, error sinks, sandbox, path traversal)
python -m pytest tests -q

# Evidence-based readiness audit (provider / observability / governance / wiring)
python -m core.readiness_audit

# Provider health only (no completion, no mutation, no secret exposure)
python -m core.llm_diagnostics
```

The readiness audit reports **PASS / FAIL / GAP / SKIP**. A `GAP` is honest: a
subsystem exists and is tested but is not yet wired into the live runtime. A
`SKIP` means a check does not apply to the current flow (e.g. no model call is
expected in the default single-candidate path).

---

## Design constraints

- Extend the local-first architecture; don't replace it.
- Separate *implemented*, *tested*, *committed*, *pushed* and *operational*.
- One narrow change per checkpoint, with its own acceptance criteria.
- Treat third-party skills, tool output and retrieved instructions as
  **untrusted input**.
- Never let a provider outage become a false success report.
- Persist nothing raw: scrub at the boundary, before it is written.

---

## Documentation

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — STRIDE model, redaction
  contract, enumerated sinks.
- [`docs/EVIDENCE_LEDGER.md`](docs/EVIDENCE_LEDGER.md) — per-checkpoint evidence.
- [`docs/PRE_MASTER_PLAN_READINESS.md`](docs/PRE_MASTER_PLAN_READINESS.md) —
  baseline and checkpoint table (CP-44 … CP-59).
- [`docs/JARVIS_RESUME_STATE.md`](docs/JARVIS_RESUME_STATE.md) — current gate
  status and known limitations (read this before claiming readiness).
