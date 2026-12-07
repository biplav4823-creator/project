import ast
import inspect
import re
import uuid
from datetime import datetime, timezone
from dataclasses import asdict

from core.state import JobState, StepState, ExecutionRecord
from core.guardrail import Guardrail
from core.approval import ApprovalGate
from core.interrupt import InterruptEngine
from core.recovery import Recovery, RecoveryDecision
from core.state_store import StateStore
from core.context import Context
from core.tool_runtime import ToolRuntime
from core.errors import CapabilityNotDeclaredError, classify
from core.vault import SecretBroker
from core.owner import OwnerPolicy
from core.memory import MemoryStore
from core.scheduler import Scheduler
from core.artifacts import ArtifactStore
from core.delegation import Budget
from core.skill_manifest import SkillRegistry, McpAllowlist
from core.dag import validate as validate_dag, run_dag
from .llm import set_job_id, reset_job_id


class Orchestrator:
    def __init__(
        self,
        planner,
        router,
        executor,
        verifier,
        explainer,
        capabilities=None,
        guardrail=None,
        interrupt_engine=None,
        approval_gate=None,
        recovery=None,
        state_store=None,
        context=None,
        tool_runtime=None,
        secret_broker: SecretBroker | None = None,
        owner_policy: OwnerPolicy | None = None,
        memory: MemoryStore | None = None,
        scheduler: Scheduler | None = None,
        artifact_store: ArtifactStore | None = None,
        delegation_budget: Budget | None = None,
        skill_registry: SkillRegistry | None = None,
        mcp_allowlist: McpAllowlist | None = None,
    ):
        self.planner = planner
        self.router = router
        self.executor = executor
        self.verifier = verifier
        self.explainer = explainer
        self.capabilities = capabilities

        # Wired subsystems (assign before ToolRuntime creation)
        self.secret_broker = secret_broker
        self.owner_policy = owner_policy
        self.memory = memory
        self.scheduler = scheduler
        self.artifact_store = artifact_store
        self.delegation_budget = delegation_budget
        self.skill_registry = skill_registry
        self.mcp_allowlist = mcp_allowlist

        self.tool_runtime = tool_runtime
        if self.tool_runtime is None and capabilities is not None:
            self.tool_runtime = ToolRuntime(
                capabilities,
                delegation_budget=self.delegation_budget,
                artifact_store=self.artifact_store,
                secret_broker=self.secret_broker,
            )

        # Allow tool_runtime to access orchestrator subsystems
        self.tool_runtime.orchestrator = self

        if self.tool_runtime is not None and hasattr(self.executor, "runtime"):
            self.executor.runtime = self.tool_runtime

        self.guardrail = guardrail or Guardrail(
            allow_medium=True,
            allow_high=True,
        )

        self.interrupt_engine = (
            interrupt_engine or InterruptEngine()
        )

        self.approval_gate = (
            approval_gate or ApprovalGate()
        )

        self.recovery = recovery or Recovery()
        self.state_store = state_store or StateStore()
        self.context = context or Context()
        self._active_leases: dict[str, tuple[str, int]] = {}

        # Wired subsystems
        self.secret_broker = secret_broker
        self.owner_policy = owner_policy
        self.memory = memory
        self.scheduler = scheduler
        self.artifact_store = artifact_store
        self.delegation_budget = delegation_budget
        self.skill_registry = skill_registry
        self.mcp_allowlist = mcp_allowlist

    # =========================================================
    # DEPENDENCY VALUES
    # =========================================================

    def _dependency_values(self, previous_results):
        values = {}

        for item in previous_results:
            step_id = item.get("step")
            result = item.get("result")

            if step_id is None or result is None:
                continue

            if isinstance(result, dict) and "result" in result:
                result = result["result"]

            values[f"$step{step_id}.result"] = result
            values[f"$step{step_id}"] = result

        return values

    # =========================================================
    # REFERENCE RESOLUTION
    # =========================================================

    def _resolve_references(self, text, previous_results):
        values = self._dependency_values(previous_results)
        resolved = text

        for reference, value in values.items():
            resolved = resolved.replace(
                reference,
                str(value),
            )

        if previous_results:
            latest = previous_results[-1].get("result")

            if isinstance(latest, dict) and "result" in latest:
                latest = latest["result"]

            latest_text = str(latest)

            resolved = re.sub(
                r"\b(the\s+)?(previous|prior|last)\s+(result|answer|value)\b",
                latest_text,
                resolved,
                flags=re.I,
            )

            resolved = re.sub(
                r"\bthe\s+result\b",
                latest_text,
                resolved,
                count=1,
                flags=re.I,
            )

        return resolved

    # =========================================================
    # ARGUMENT PARSING
    # =========================================================

    def _arguments(
        self,
        capability,
        description,
        previous_results,
    ):
        text = self._resolve_references(
            description.strip(),
            previous_results,
        )

        prefixes = {
            "calculate": "calculate ",
            "simplify": "simplify ",
            "factor": "factor ",
            "expand": "expand ",
            "derivative": "derivative ",
            "integral": "integral ",
            "definite_integral": "definite integral ",
            "limit": "limit ",
            "series": "series ",
            "numerical": "numerical ",
            "nth_derivative": "nth derivative ",
            "solve_equation": "solve ",
            "solve_system": "solve system ",
            "matrix_determinant": "determinant ",
            "matrix_inverse": "inverse ",
            "matrix_rank": "rank ",
            "run_python": "python ",
        }

        prefix = prefixes.get(
            capability,
            "",
        )

        expression = (
            text[len(prefix):].strip()
            if prefix
            and text.lower().startswith(prefix)
            else text
        )

        if capability == "calculate":
            patterns = [
                (
                    r"^multiply\s+(.+?)\s+by\s+(.+)$",
                    r"\1 * \2",
                ),
                (
                    r"^multiplied\s+(.+?)\s+by\s+(.+)$",
                    r"\1 * \2",
                ),
                (
                    r"^add\s+(.+?)\s+and\s+(.+)$",
                    r"\1 + \2",
                ),
                (
                    r"^add\s+(.+?)\s+to\s+(.+)$",
                    r"\2 + \1",
                ),
                (
                    r"^subtract\s+(.+?)\s+from\s+(.+)$",
                    r"\2 - \1",
                ),
                (
                    r"^divide\s+(.+?)\s+by\s+(.+)$",
                    r"\1 / \2",
                ),
            ]

            for pattern, replacement_expr in patterns:
                if re.match(
                    pattern,
                    expression,
                    flags=re.I,
                ):
                    expression = re.sub(
                        pattern,
                        replacement_expr,
                        expression,
                        flags=re.I,
                    )
                    break

        if capability in {
            "derivative",
            "nth_derivative",
        }:
            expression = re.sub(
                r"^\s*of\s+",
                "",
                expression,
                flags=re.I,
            )

            variable = None

            match = re.search(
                r"\s+(?:with\s+respect\s+to|wrt)\s+([A-Za-z_]\w*)\s*$",
                expression,
                flags=re.I,
            )

            if match:
                variable = match.group(1)
                expression = expression[
                    :match.start()
                ].strip()

            arguments = {
                "expression": expression
            }

            if variable:
                arguments["variable"] = variable

            return arguments

        if capability == "solve_equation":
            expression = re.sub(
                r"^\s*(?:the\s+)?equation\s+",
                "",
                expression,
                flags=re.I,
            )

            variable = None

            match = re.search(
                r"\s+(?:for|with\s+respect\s+to|wrt)\s+([A-Za-z_]\w*)\s*$",
                expression,
                flags=re.I,
            )

            if match:
                variable = match.group(1)
                expression = expression[
                    :match.start()
                ].strip()

            arguments = {
                "expression": expression
            }

            if variable:
                arguments["variable"] = variable

            return arguments

        if capability == "solve_system":
            equations_text = re.sub(
                r"^\s*(?:the\s+)?system\s+",
                "",
                expression,
                flags=re.I,
            )

            equations = [
                part.strip()
                for part in re.split(
                    r"\s+and\s+|,\s*",
                    equations_text,
                    flags=re.I,
                )
                if part.strip()
            ]

            if not equations:
                raise ValueError(
                    "No equations found for solve_system."
                )

            variables = sorted(
                set(
                    re.findall(
                        r"\b[A-Za-z_]\w*\b",
                        " ".join(equations),
                    )
                )
            )

            variables = [
                value
                for value in variables
                if value.lower() not in {
                    "and",
                    "or",
                    "the",
                    "system",
                    "solve",
                }
            ]

            return {
                "equations": ";".join(equations),
                "variables": ",".join(variables),
            }

        if capability in {
            "matrix_determinant",
            "matrix_inverse",
            "matrix_rank",
        }:
            match = re.search(
                r"\[\[.*?\]\]",
                text,
            )

            if not match:
                raise ValueError(
                    "Matrix data not found in request."
                )

            return {
                "matrix": ast.literal_eval(
                    match.group(0)
                )
            }

        return {
            "expression": expression
        }

    # =========================================================
    # STATE PERSISTENCE
    # =========================================================

    def _record_event(self, state, event_type, step_id=None, payload=None):
        self.state_store.record_event(
            state.job_id,
            event_type,
            step_id=step_id,
            payload=payload or {},
        )


    # =========================================================
    # CONTEXT UPDATE
    # =========================================================

    def _update_context(self, step_id, result):
        self.context.set(
            f"step{step_id}",
            result,
        )

        self.context.set(
            f"step{step_id}.result",
            result,
        )

        self.context.set(
            "last_result",
            result,
        )

    # =========================================================
    # EXECUTION HISTORY
    # =========================================================


    def get_execution_history(self, job_id):
        """Return the recorded execution events for a job."""
        if not job_id:
            return []

        return self.state_store.get_events(job_id)

    # =========================================================
    # MAIN EXECUTION
    # =========================================================




    # =========================================================
    # CP-28: DURABLE LIFECYCLE
    # =========================================================

    def _persist_state(self, state):
        lease = self._active_leases.get(state.job_id)
        fencing_token = lease[1] if lease else None
        save_with_events = getattr(self.state_store, "save_with_events", None)
        if callable(save_with_events):
            save_with_events(
                state.job_id,
                state.to_dict(),
                events=(),
                fencing_token=fencing_token,
            )
            return
        self.state_store.save(state.job_id, state.to_dict())

    def _commit(self, state, *events):
        lease = self._active_leases.get(state.job_id)
        fencing_token = lease[1] if lease else None
        save_with_events = getattr(self.state_store, "save_with_events", None)
        if callable(save_with_events):
            save_with_events(
                state.job_id,
                state.to_dict(),
                events=events,
                fencing_token=fencing_token,
            )
            return
        for event in events:
            self._record_event(
                state,
                event["event_type"],
                step_id=event.get("step_id"),
                payload=event.get("payload"),
            )
        self.state_store.save(state.job_id, state.to_dict())

    def _acquire_job_lease(self, job_id: str):
        acquire = getattr(self.state_store, "acquire_lease", None)
        if not callable(acquire):
            return None
        owner_token = f"orch-{uuid.uuid4().hex}"
        fencing_token = acquire(job_id, owner_token)
        self._active_leases[job_id] = (owner_token, fencing_token)
        return (owner_token, fencing_token)

    def _release_job_lease(self, job_id: str):
        lease = self._active_leases.pop(job_id, None)
        if lease is None:
            return
        release = getattr(self.state_store, "release_lease", None)
        if callable(release):
            release(job_id, lease[0], fencing_token=lease[1])

    def _state_from_dict(self, data):
        return JobState.from_dict(data)

    def _load_state(self, job_id):
        data = self.state_store.load(job_id)

        if data is None:
            raise ValueError(
                f"No persisted job found for job_id: {job_id}"
            )

        return self._state_from_dict(data)

    def _plan_from_state(self, state):
        return {
            "goal": state.goal,
            "steps": [
                {
                    "id": step.id,
                    "description": step.description,
                    "status": step.status,
                    "depends_on": step.depends_on,
                    "capability": step.capability,
                    "skill": step.skill,
                    "candidates": step.candidates,
                    "result": step.result,
                }
                for step in state.plan
            ],
        }

    def _waiting_step(self, state, step_id=None):
        waiting = [
            s.id for s in state.plan
            if s.status == "waiting_approval"
        ]

        if not waiting:
            raise ValueError("Job has no step waiting for approval.")

        if step_id is None:
            return waiting[0]

        if step_id not in waiting:
            raise ValueError(
                f"Step {step_id} is not waiting for approval."
            )

        return step_id

    def resume(self, job_id, tools):
        self._acquire_job_lease(job_id)
        try:
            return self._resume_with_lease(job_id, tools)
        finally:
            self._release_job_lease(job_id)

    def _resume_with_lease(self, job_id, tools):
        state = self._load_state(job_id)

        if state.status in ("completed", "waiting_approval", "cancelled"):
            return self.explainer.explain(state)

        rejected = (
            isinstance(state.approval, dict)
            and state.approval.get("decision") == "rejected"
        )

        if state.status == "failed" and rejected:
            return self.explainer.explain(state)

        incomplete_step_ids = {
            step.id for step in state.plan if step.id not in state.completed_steps
        }
        last_success = {}
        for index, execution in enumerate(state.executions):
            if execution.status == "SUCCEEDED":
                last_success[execution.step_id] = index
        uncertain_executions = [
            execution
            for index, execution in enumerate(state.executions)
            if execution.step_id in incomplete_step_ids
            and execution.status in {"RUNNING", "UNKNOWN"}
            and index > last_success.get(execution.step_id, -1)
        ]
        if uncertain_executions:
            by_step = {}
            for execution in uncertain_executions:
                by_step.setdefault(execution.step_id, []).append(execution)
            for step_id, executions in sorted(by_step.items()):
                self._record_event(
                    state,
                    "resume_blocked_uncertain_execution",
                    step_id=step_id,
                    payload={
                        "reason": "manual_reconciliation_required",
                        "executions": [
                            {
                                "execution_id": item.execution_id,
                                "attempt": item.attempt,
                                "status": item.status,
                            }
                            for item in executions
                        ],
                    },
                )
            self._persist_state(state)
            raise RuntimeError(
                "Cannot resume automatically: an execution is RUNNING or has "
                "an UNKNOWN outcome; manual reconciliation is required."
            )

        if state.status == "failed":
            state.reset_failed()

        state.status = "running"

        self._record_event(
            state,
            "job_resumed",
            payload={
                "completed_steps": state.completed_steps,
                "current_step": state.current_step,
            },
        )
        self._persist_state(state)

        return self._execute_state(
            state,
            self._plan_from_state(state),
            tools,
        )

    def approve(self, job_id, tools, step_id=None):
        self._acquire_job_lease(job_id)
        try:
            return self._approve_with_lease(job_id, tools, step_id=step_id)
        finally:
            self._release_job_lease(job_id)

    def _approve_with_lease(self, job_id, tools, step_id=None):
        state = self._load_state(job_id)

        if state.status != "waiting_approval":
            raise ValueError(
                "Job is not waiting for approval (status: "
                + state.status + ")."
            )

        target = self._waiting_step(state, step_id)
        state.approve(target)

        self._record_event(
            state,
            "approval_granted",
            step_id=target,
            payload={"decision": "approved"},
        )
        self._persist_state(state)

        return self._execute_state(
            state,
            self._plan_from_state(state),
            tools,
        )

    def reject(self, job_id, reason="rejected by user", step_id=None):
        self._acquire_job_lease(job_id)
        try:
            return self._reject_with_lease(job_id, reason=reason, step_id=step_id)
        finally:
            self._release_job_lease(job_id)

    def _reject_with_lease(self, job_id, reason="rejected by user", step_id=None):
        state = self._load_state(job_id)

        if state.status != "waiting_approval":
            raise ValueError(
                "Job is not waiting for approval (status: "
                + state.status + ")."
            )

        target = self._waiting_step(state, step_id)
        state.reject(target, reason)
        state.current_step = None
        state.finish()

        self._record_event(
            state,
            "approval_rejected",
            step_id=target,
            payload={"decision": "rejected", "reason": reason},
        )
        self._record_event(
            state,
            "job_failed",
            payload={
                "status": state.status,
                "completed_steps": state.completed_steps,
                "failed_steps": state.failed_steps,
            },
        )
        self._persist_state(state)

        return self.explainer.explain(state)

    def _execute_state(self, state, plan, tools):
        if state.status == "cancel_requested":
            state.begin_cancelling()
            self._record_event(state, "job_cancelling")
            self._persist_state(state)

        if state.status == "cancelling":
            state.cancel()
            self._record_event(state, "job_cancelled")
            self._persist_state(state)
            return self.explainer.explain(state)

        for raw, step in zip(plan["steps"], state.plan):
            if (
                step.id in state.completed_steps
                or step.status == "completed"
            ):
                self._record_event(
                    state,
                    "step_skipped_on_resume",
                    step_id=step.id,
                    payload={"reason": "already_completed"},
                )
                self._persist_state(state)
                continue

            outcome = self._run_step(state, raw, step, tools)

            if outcome != "completed":
                break

        state.current_step = None
        state.finish()

        terminal_events = {
            "completed": "job_completed",
            "failed": "job_failed",
            "waiting_approval": "job_waiting_approval",
            "pending": "job_pending",
        }

        terminal_event = terminal_events.get(state.status)

        if terminal_event is not None:
            self._record_event(
                state,
                terminal_event,
                payload={
                    "status": state.status,
                    "completed_steps": state.completed_steps,
                    "failed_steps": state.failed_steps,
                },
            )

        self._persist_state(state)

        return self.explainer.explain(state)

    def _run_step(self, state, raw, step, tools):
        state.current_step = step.id
        state.begin_step(step.id)

        self._record_event(
            state,
            "step_started",
            step_id=step.id,
            payload={
                "description": step.description,
                "depends_on": step.depends_on,
            },
        )
        self._persist_state(state)

        done = set(state.completed_steps) | {
            s.id for s in state.plan if s.status == "completed"
        }
        unmet = [d for d in step.depends_on if d not in done]

        if unmet:
            state.fail_step(
                step.id,
                f"Unmet dependencies: {unmet}",
            )
            self._persist_state(state)
            return "failed"

        deps = [
            x
            for x in state.intermediate_results
            if x.get("step") in step.depends_on
        ]

        capability = raw.get("capability")

        if not capability:
            state.fail_step(
                step.id,
                "No capability found for: " + step.description,
            )
            self._persist_state(state)
            return "failed"

        max_attempts = state.max_recovery_attempts

        while True:
            try:
                return self._attempt_step(
                    state,
                    step,
                    capability,
                    deps,
                    tools,
                )

            except Exception as exc:
                info = classify(exc)
                attempts = state.recovery_attempts.get(step.id, 0)
                recover_method = self.recovery.recover
                try:
                    parameters = inspect.signature(recover_method).parameters.values()
                    accepts_idempotency = any(
                        parameter.name == "tool_idempotent"
                        or parameter.kind == inspect.Parameter.VAR_KEYWORD
                        for parameter in parameters
                    )
                except (TypeError, ValueError):
                    accepts_idempotency = False

                if accepts_idempotency:
                    tool_idempotent = None
                    idempotency_lookup = getattr(self.tool_runtime, "idempotent", None)
                    if callable(idempotency_lookup):
                        try:
                            tool_idempotent = bool(idempotency_lookup(capability))
                        except Exception:
                            tool_idempotent = None
                    recovery_result = recover_method(
                        exc, tool_idempotent=tool_idempotent
                    )
                else:
                    # Keep compatibility with historical one-argument recovery adapters.
                    recovery_result = recover_method(exc)

                if isinstance(recovery_result, RecoveryDecision):
                    recovery_action = recovery_result.action
                    recovery_payload = {
                        "action": recovery_result.action,
                        "reason": recovery_result.reason,
                        "retryable": recovery_result.retryable,
                        "retry_policy": recovery_result.retry_policy,
                        "alternative_capability": recovery_result.alternative_capability,
                        "replan_required": recovery_result.replan_required,
                        "rollback_required": recovery_result.rollback_required,
                        "human_intervention_required": recovery_result.human_intervention_required,
                        "metadata": recovery_result.metadata,
                    }
                else:
                    recovery_action = str(recovery_result.get("action", "")).upper()
                    recovery_payload = dict(recovery_result)

                self._record_event(
                    state,
                    "recovery_attempted",
                    step_id=step.id,
                    payload={
                        "error": info.message,
                        "recovery": recovery_payload,
                    },
                )

                state.execution_context["recovery"] = recovery_payload

                if (
                    recovery_action == "RETRY"
                    and attempts < max_attempts
                ):
                    attempts += 1
                    state.recovery_attempts[step.id] = attempts
                    state.execution_context["recovery_attempts"] = attempts

                    self._record_event(
                        state,
                        "recovery_retry",
                        step_id=step.id,
                        payload={
                            "attempt": attempts,
                            "max_attempts": max_attempts,
                            "reason": recovery_payload.get("reason"),
                        },
                    )
                    self._persist_state(state)
                    continue

                state.fail_step(step.id, info.message)
                self._persist_state(state)
                return "failed"

    def _attempt_step(self, state, step, capability, deps, tools):
        arguments = self._arguments(
            capability,
            step.description,
            deps,
        )

        decision = {
            "action": "tool",
            "tool": capability,
            "arguments": arguments,
            "description": step.description,
            "step_id": step.id,
            "depends_on": step.depends_on,
            "previous_results": deps,
        }

        route = self.router.route(decision)

        if route.action != "tool" or not route.tool:
            raise RuntimeError(
                "Router did not select a tool for '"
                + step.description
                + "'"
            )

        self._record_event(
            state,
            "capability_selected",
            step_id=step.id,
            payload={"capability": route.tool},
        )

        capability_contract = None

        if self.capabilities is not None:
            capability_contract = self.capabilities.get(route.tool)
            capability_contract.validate_input(route.arguments)

            from core.skill_policy import build_effective_contract

            skill = None
            if step.skill:
                skill_manager = getattr(self.planner, "skill_manager", None)
                if skill_manager is None:
                    raise RuntimeError(
                        f"Step {step.id!r} references skill {step.skill!r}, "
                        "but no SkillManager is available."
                    )
                try:
                    skill = skill_manager.get(step.skill)
                except KeyError as exc:
                    raise RuntimeError(
                        f"Step {step.id!r} references unknown skill "
                        f"{step.skill!r}."
                    ) from exc
                if skill is None:
                    raise RuntimeError(
                        f"Step {step.id!r} references unknown skill "
                        f"{step.skill!r}."
                    )

            if skill is not None and route.tool not in skill.capabilities():
                raise CapabilityNotDeclaredError(route.tool)

            effective_contract = build_effective_contract(
                capability_contract, skill
            )

            self.guardrail.check(
                effective_contract,
                route.arguments,
            )

            self._record_event(
                state,
                "guardrail_checked",
                step_id=step.id,
                payload={
                    "capability": route.tool,
                    "outcome": "allow",
                },
            )

            interrupt_result = self.interrupt_engine.pre_execution(
                effective_contract,
                step_id=step.id,
                arguments=route.arguments,
            )

            if interrupt_result.interrupts:
                state.record_interrupts(interrupt_result.interrupts)
                self._persist_state(state)

            tool_approval_check = getattr(
                self.tool_runtime, "requires_approval", None
            )
            tool_requires_approval = (
                bool(tool_approval_check(route.tool))
                if callable(tool_approval_check)
                else False
            )
            if tool_requires_approval:
                effective_contract.requires_approval = True

            approved = step.id in state.approved_steps
            if not approved:
                approval = self.approval_gate.evaluate(
                    effective_contract,
                    step_id=step.id,
                    arguments=route.arguments,
                    interrupts=interrupt_result.interrupts,
                )

                if approval.action != "allow":
                    self._record_event(
                        state,
                        "approval_requested",
                        step_id=step.id,
                        payload={
                            "action": approval.action,
                            "approval": str(approval),
                        },
                    )
                    state.wait_for_approval(step.id, approval)
                    self._persist_state(state)
                    return "waiting"
                approved = True

        execution_attempt = state.recovery_attempts.get(step.id, 0) + 1
        idempotency_key = f"{state.job_id}:step:{step.id}"
        legacy_key_prefix = f"{state.job_id}:step:{step.id}:attempt:"

        existing_execution = next(
            (
                item
                for item in reversed(state.executions)
                if item.status == "SUCCEEDED"
                and (
                    item.idempotency_key == idempotency_key
                    or (
                        isinstance(item.idempotency_key, str)
                        and item.idempotency_key.startswith(legacy_key_prefix)
                    )
                )
            ),
            None,
        )

        execution = ExecutionRecord(
            execution_id=str(uuid.uuid4()),
            job_id=state.job_id,
            step_id=step.id,
            attempt=execution_attempt,
            idempotency_key=idempotency_key,
            status="RUNNING",
            started_at=datetime.now(timezone.utc).isoformat(),
        )
        state.executions.append(execution)
        self._persist_state(state)
        execution_id = execution.execution_id

        reused_execution = existing_execution is not None
        result = None

        # Invocation failures belong to the execution lifecycle.
        try:
            if existing_execution is not None:
                result = existing_execution.result
                execution.result = result
                self._record_event(
                    state,
                    "execution_reused",
                    step_id=step.id,
                    payload={
                        "execution_id": execution_id,
                        "source_execution_id": existing_execution.execution_id,
                        "idempotency_key": idempotency_key,
                    },
                )
            else:
                self._record_event(
                    state,
                    "execution_started",
                    step_id=step.id,
                    payload={
                        "capability": route.tool,
                        "execution_id": execution_id,
                        "attempt": execution_attempt,
                    },
                )
                exec_kwargs = {
                    "approved": approved,
                    "allowed_permissions": effective_contract.permissions,
                    "effective_risk": effective_contract.risk,
                }
                try:
                    params = inspect.signature(self.executor.execute).parameters.values()
                    if any(
                        p.name == "idempotency_key" or p.kind == inspect.Parameter.VAR_KEYWORD
                        for p in params
                    ):
                        exec_kwargs["idempotency_key"] = idempotency_key
                except (TypeError, ValueError):
                    pass
                result = self.executor.execute(
                    tools,
                    route.tool,
                    route.arguments,
                    **exec_kwargs,
                )
                execution.result = result
        except Exception as exc:
            info = classify(exc)
            status_by_outcome = {
                "not_started": "NOT_STARTED",
                "unknown": "UNKNOWN",
                "failed": "FAILED",
            }
            event_by_outcome = {
                "not_started": "execution_not_started",
                "unknown": "execution_unknown",
                "failed": "execution_failed",
            }
            execution.status = status_by_outcome[info.outcome]
            execution.completed_at = datetime.now(timezone.utc).isoformat()
            execution.result = result
            self._persist_state(state)
            self._record_event(
                state,
                event_by_outcome[info.outcome],
                step_id=step.id,
                payload={
                    "capability": route.tool,
                    "execution_id": execution_id,
                    "reused": reused_execution,
                    "reason": info.message,
                    "error_info": info.to_dict(),
                },
            )
            self._persist_state(state)
            raise

        # A returned invocation is successful independently of later checks.
        execution.status = "SUCCEEDED"
        execution.completed_at = datetime.now(timezone.utc).isoformat()
        execution.result = result
        self._persist_state(state)
        self._record_event(
            state,
            "execution_completed",
            step_id=step.id,
            payload={
                "capability": route.tool,
                "execution_id": execution_id,
                "reused": reused_execution,
            },
        )
        self._persist_state(state)

        # Validation failures fail the step, not the already-returned invocation.
        try:
            if capability_contract is not None:
                capability_contract.validate_output(result)
        except Exception as exc:
            info = classify(exc)
            self._commit(
                state,
                {
                    "event_type": "output_validation_failed",
                    "step_id": step.id,
                    "payload": {
                        "capability": route.tool,
                        "execution_id": execution_id,
                        "reused": reused_execution,
                        "error_type": info.error_type,
                        "reason": info.message,
                    },
                },
            )
            raise RuntimeError(
                f"Output validation failed: {info.message}"
            ) from exc

        # Normalize verifier exceptions to non-retryable RuntimeError failures.
        try:
            verified = self.verifier.verify(result)
            if not isinstance(verified, dict):
                raise TypeError("Verifier returned an invalid result contract.")
        except Exception as exc:
            info = classify(exc)
            self._commit(
                state,
                {
                    "event_type": "verification_failed",
                    "step_id": step.id,
                    "payload": {
                        "capability": route.tool,
                        "execution_id": execution_id,
                        "status": "error",
                        "error_type": info.error_type,
                        "reason": info.message,
                    },
                },
            )
            raise RuntimeError(
                f"Verification failed due to verifier error: {info.message}"
            ) from exc

        verification_status = verified.get("status")
        if verification_status is None:
            verification_status = (
                "passed"
                if verified.get("verified") is True
                else "indeterminate"
            )

        verification_passed = (
            verification_status == "passed"
            and verified.get("verified") is True
        )

        if not verification_passed:
            from core.trace import redact

            reason = str(
                redact(verified.get("reason") or "Verification did not pass.")
            )
            self._commit(
                state,
                {
                    "event_type": "verification_failed",
                    "step_id": step.id,
                    "payload": {
                        "capability": route.tool,
                        "execution_id": execution_id,
                        "status": str(verification_status),
                        "reason": reason,
                    },
                },
            )
            raise RuntimeError(
                f"Verification did not pass ({verification_status}): {reason}"
            )

        self._record_event(
            state,
            "verification_completed",
            step_id=step.id,
            payload={"capability": route.tool, "execution_id": execution_id},
        )
        self._persist_state(state)

        if capability_contract is not None:
            post_interrupt = self.interrupt_engine.post_execution(
                capability_contract,
                verified,
                step_id=step.id,
            )

            if post_interrupt.interrupts:
                state.record_interrupts(post_interrupt.interrupts)

            if post_interrupt.action != "continue":
                raise RuntimeError(
                    "Post-execution interrupt: "
                    + str(post_interrupt.interrupts)
                )

        state.complete_step(step.id, verified)
        self._update_context(step.id, verified)

        self._record_event(
            state,
            "step_completed",
            step_id=step.id,
            payload={"status": "completed"},
        )
        self._persist_state(state)

        return "completed"

    def run(self, user_input, tools):
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        token = set_job_id(job_id)
        try:
            plan = self.planner.plan(
                user_input
            )
        finally:
            reset_job_id(token)

        steps = [
            StepState(
                id=s["id"],
                description=s["description"],
                status=s.get(
                    "status",
                    "pending",
                ),
                depends_on=s.get(
                    "depends_on",
                    [],
                ),
                capability=s.get("capability"),
                skill=s.get("skill"),
                candidates=s.get("candidates", []),
                result=s.get(
                    "result"
                ),
            )
            for s in plan["steps"]
        ]

        state = JobState(
            job_id=job_id,
            user_input=user_input,
            goal=plan["goal"],
            plan=steps,
        )

        self._acquire_job_lease(state.job_id)
        try:
            state.start()
            self._commit(
                state,
                {
                    "event_type": "job_created",
                    "payload": {
                        "goal": state.goal,
                        "step_count": len(state.plan),
                    },
                },
            )
            return self._execute_state(state, plan, tools)
        finally:
            self._release_job_lease(state.job_id)


