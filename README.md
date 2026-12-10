# JARVIS

A local-first, governed agent runtime for tool-using LLM workflows.

JARVIS plans, executes, verifies and recovers multi-step jobs whose steps call
real tools (math, Python execution, data-science / data-engineering / GenAI
helpers). Every step passes through explicit risk, permission and approval
gates, and each execution's outcome is recorded so the runtime can tell the
difference between "succeeded", "failed" and "don't know if it ran".

It is deliberately **local-first**: no distributed workflow engine, no cloud
dependency, and no silent failure. Providers are pluggable, and everything
sensitive is scrubbed before it is persisted or logged.

---

## Why this exists

Most agent frameworks optimise for the happy path. JARVIS optimises for the
part that actually bites in production:

- **Side effects you can recover from.** Tool calls are recorded with an
  outcome (`not_started` / `unknown` / `failed`) so a retry never blindly
  repeats an operation that may already have happened.
- **Errors that never leak secrets.** The typed error model (`core/errors.py`)
  guarantees the persisted `ErrorInfo.message` never contains `str(exc)` — only
  a fixed label and the exception class. Nothing raw from a provider or a tool
  reaches the job record or the event log.
- **Verification is not invocation.** A tool that *returned* is not the same as
  a tool whose output was *verified*. The orchestrator records these as separate
  facts and fails the step when verification fails, without mislabelling the
  invocation.
- **Governance is a boundary, not a suggestion.** MCP is deny-by-default, skills
  must declare the capabilities they use, and delegation cannot escalate
  permissions.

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

| Module | Responsibility |
|---|---|
| `core/agent.py` | Public entry point; registers tools, exposes `get_trace()` |
| `core/orchestrator.py` | Runs a job step-by-step through the gates; the control plane |
| `core/executor.py` | Invokes a single step's tool |
| `core/tool_runtime.py` | Canonical boundary: risk class, permission, approval, timeout |
| `core/verifier.py` | Execution-output verification contract |
| `core/recovery.py` | Turns an outcome into a retry / stop / reconcile decision |
| `core/errors.py` | Typed, secret-safe error model (`classify`) |
| `core/state.py`, `core/state_store.py` | Durable job/step/execution state (SQLite) |
| `core/llm.py` | Provider integration (OmniRoute + Ollama) with safe fallback |
| `core/planner.py`, `core/router.py` | Plan generation and capability routing |
| `core/trace.py` | Redacted, secret-safe observability |
| `core/evals.py` | End-state eval harness (pass@1, pass^k, false-success rate) |
| `core/readiness_audit.py` | Self-audit: evidence-based PASS / FAIL / GAP report |
| `capabilities/` | Capability and skill registries |
| `faculties/` | Domain modules: data science, data engineering, GenAI, agentic ops |

---

## Quickstart

```powershell
# 1. Install the base runtime (add data/mathematics as needed)
pip install -r requirements/base.txt
pip install -r requirements/development.txt

# 2. Configure providers (copy the example and set values)
copy .env.example .env
```

Providers are configured via environment / `.env`:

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
answer to the provider that actually produced it.

---

## Verification

JARVIS is self-verifying. There are three layers, all runnable locally:

```powershell
# Full checkpoint regression suite (isolated, disposable DB per checkpoint)
python .\verify_pre_master.py

# Evidence-based readiness audit of provider / observability / governance / wiring
python -m core.readiness_audit

# Provider health only (no completion, no mutation, no secret exposure)
python -m core.llm_diagnostics
```

`verify_pre_master.py` runs every declared checkpoint verifier against a
throwaway database, then compiles the project. A green run means the
implemented checkpoints still behave — not that Jarvis is production-ready.

The readiness audit reports **PASS / FAIL / GAP**. A `GAP` is honest: it means a
subsystem exists and is tested but is not yet wired into the live runtime,
rather than pretending it is integrated.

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

## Status

See [`docs/PRE_MASTER_PLAN_READINESS.md`](docs/PRE_MASTER_PLAN_READINESS.md) for the
tracked baseline and the checkpoint table (CP-44 … CP-59). Emitting *model-call*
cost/token metrics and wiring the standalone platform subsystems (memory, owner
policy, scheduler, DAG, artifacts, secret broker, skill scanner) into the live
runtime are the known outstanding gaps, tracked as `GAP` in the readiness audit.
