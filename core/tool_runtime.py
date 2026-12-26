import inspect
import threading
from dataclasses import dataclass
from typing import Any, ClassVar

from core.dag import run_dag
from core.dag import validate as validate_dag
from core.delegation import Budget, Delegator
from core.errors import classify


@dataclass(frozen=True)
class ToolExecutionResult:
    tool: str
    status: str
    result: Any = None
    error: str | None = None
    dry_run: bool = False
    error_info: Any = None
    idempotency_key: str | None = None


class ToolRuntime:
    """Governed execution boundary for canonical JARVIS tools."""

    RISK_ORDER: ClassVar[dict[str, int]] = {
        "low": 0,
        "medium": 1,
        "high": 2,
        "critical": 3,
    }
    BLOCKED_PERMISSIONS = frozenset(
        {
            "system_admin",
            "process_control",
            "network_admin",
            "credential_access",
            "secret_access",
        }
    )

    def __init__(
        self,
        registry,
        *,
        delegation_budget: Budget | None = None,
        artifact_store: Any | None = None,
        secret_broker: Any | None = None,
    ):
        self.registry = registry
        self.delegation_budget = delegation_budget
        self.artifact_store = artifact_store
        self.secret_broker = secret_broker
        self._delegation_shared = {"calls": 0}
        self._delegate_lock = threading.RLock()

    def has_tool(self, name: str) -> bool:
        return self.registry.has(name)

    def get_tool(self, name: str):
        if hasattr(self.registry, "get_tool"):
            return self.registry.get_tool(name)
        return self.registry.get(name)

    @staticmethod
    def _member(tool, method_name, attribute_name, default=None):
        value = getattr(tool, method_name, None)
        if callable(value):
            return value()
        if value is not None:
            return value
        value = getattr(tool, attribute_name, default)
        return value() if callable(value) else value

    def _effective_risk(self, name, tool, effective_risk=None):
        raw = self._member(tool, "risk", "risk", "low")
        risks = [str(raw or "low").strip().lower()]
        if effective_risk is not None:
            risks.append(str(effective_risk or "low").strip().lower())

        unknown = next((risk for risk in risks if risk not in self.RISK_ORDER), None)
        if unknown is not None:
            return unknown

        risk = max(risks, key=self.RISK_ORDER.__getitem__)
        if name == "run_python" and self.RISK_ORDER[risk] < self.RISK_ORDER["high"]:
            risk = "high"
        return risk

    def permissions(self, name):
        tool = self.get_tool(name)
        value = self._member(tool, "permissions", "permissions", ())
        if isinstance(value, str):
            return (value,)
        return tuple(value or ())

    def risk(self, name):
        tool = self.get_tool(name)
        return self._effective_risk(name, tool)

    def idempotent(self, name):
        tool = self.get_tool(name)
        return bool(self._member(tool, "idempotency", "idempotent", False))

    def requires_approval(self, name):
        tool = self.get_tool(name)
        risk = self._effective_risk(name, tool)
        explicit = self._member(tool, "requires_approval", "requires_approval", False)
        return bool(explicit) or risk in {"medium", "high"}

    def execute(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approved: bool = False,
        allowed_permissions=(),
        effective_risk=None,
        idempotency_key: str | None = None,
    ):
        try:
            tool = self.get_tool(name)
            risk = self._effective_risk(name, tool, effective_risk)

            if risk not in self.RISK_ORDER:
                return ToolExecutionResult(
                    name,
                    "blocked",
                    error=f"Unknown risk level {risk!r}; execution is denied.",
                )

            if risk == "critical":
                return ToolExecutionResult(
                    name,
                    "blocked",
                    error=f"Tool '{name}' is critical risk and is blocked.",
                )

            required = set(self.permissions(name))
            blocked = required & self.BLOCKED_PERMISSIONS
            if blocked:
                return ToolExecutionResult(
                    name,
                    "blocked",
                    error=f"Tool '{name}' requires blocked permission(s): {sorted(blocked)}.",
                )

            granted = set(allowed_permissions or ())
            missing = required - granted
            if missing:
                return ToolExecutionResult(
                    name,
                    "blocked",
                    error=f"Permission grant missing for: {sorted(missing)}.",
                )

            explicit_approval = self._member(
                tool, "requires_approval", "requires_approval", False
            )
            if (risk in {"medium", "high"} or bool(explicit_approval)) and not approved:
                return ToolExecutionResult(
                    name,
                    "approval_required",
                    error=f"Tool '{name}' requires approval before execution.",
                )

            spec = getattr(tool, "spec", None)
            timeout = getattr(spec, "timeout_seconds", None)
            if timeout is None:
                timeout = getattr(tool, "timeout_seconds", None)

            if timeout is not None:
                import math

                try:
                    timeout_value = float(timeout)
                except (TypeError, ValueError):
                    return ToolExecutionResult(
                        name, "blocked", error="Invalid timeout contract."
                    )
                if not math.isfinite(timeout_value) or timeout_value <= 0:
                    return ToolExecutionResult(
                        name,
                        "blocked",
                        error="Timeout must be a positive finite number.",
                    )

                hook = getattr(tool, "execute_with_timeout", None)
                if not callable(hook):
                    return ToolExecutionResult(
                        name,
                        "unsupported",
                        error=(
                            f"Tool '{name}' declares a timeout but has no "
                            "timeout-aware execution hook; normal execution was not called."
                        ),
                        idempotency_key=idempotency_key,
                    )
                if idempotency_key is not None and self._accepts_kwarg(
                    hook, "idempotency_key"
                ):
                    result = hook(
                        arguments or {},
                        timeout_seconds=timeout_value,
                        idempotency_key=idempotency_key,
                    )
                else:
                    result = hook(arguments or {}, timeout_seconds=timeout_value)
            else:
                if idempotency_key is not None and self._accepts_kwarg(
                    tool.execute, "idempotency_key"
                ):
                    result = tool.execute(
                        arguments or {}, idempotency_key=idempotency_key
                    )
                else:
                    result = tool.execute(arguments or {})

            return ToolExecutionResult(
                name, "succeeded", result=result, idempotency_key=idempotency_key
            )

        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            info = classify(exc)
            return ToolExecutionResult(
                name,
                "failed",
                error=info.message,
                error_info=info,
                idempotency_key=idempotency_key,
            )

    @staticmethod
    def _accepts_kwarg(fn, kwarg_name: str) -> bool:
        try:
            params = inspect.signature(fn).parameters.values()
        except (TypeError, ValueError):
            return False
        return any(
            p.name == kwarg_name or p.kind == inspect.Parameter.VAR_KEYWORD
            for p in params
        )

    def dry_run(self, name, arguments=None):
        tool = self.get_tool(name)
        if not hasattr(tool, "dry_run"):
            return ToolExecutionResult(
                name,
                "unsupported",
                dry_run=True,
                error=f"Tool '{name}' does not support dry-run.",
            )
        try:
            return ToolExecutionResult(
                name, "succeeded", result=tool.dry_run(arguments or {}), dry_run=True
            )
        except NotImplementedError:
            return ToolExecutionResult(
                name,
                "unsupported",
                dry_run=True,
                error=f"Tool '{name}' does not support dry-run.",
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            info = classify(exc)
            return ToolExecutionResult(
                name,
                "failed",
                error=info.message,
                error_info=info,
                dry_run=True,
            )

    def health(self, name):
        tool = self.get_tool(name)
        return (
            dict(tool.health())
            if hasattr(tool, "health")
            else {"name": name, "healthy": True}
        )

    # =========================================================
    # DELEGATION
    # =========================================================
    def delegate(
        self,
        name: str,
        fn: Any,
        permissions: list[str],
        output_schema: dict[str, type],
        verify: Any,
    ) -> dict[str, Any] | ToolExecutionResult:
        """Execute a delegated sub-task with bounded budget and permission inheritance."""
        if self.delegation_budget is None:
            return ToolExecutionResult(
                name, "failed", error="Delegation budget not configured."
            )

        try:
            with self._delegate_lock:
                delegator = Delegator(
                    self.delegation_budget, _shared=self._delegation_shared
                )
                return delegator.delegate(name, fn, permissions, output_schema, verify)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                name, "failed", error=info.message, error_info=info
            )

    # =========================================================
    # ARTIFACT STORE
    # =========================================================
    def artifact_put(
        self,
        data: bytes,
        kind: str,
        producer: dict | None = None,
        parents: list[str] | None = None,
    ) -> ToolExecutionResult:
        if self.artifact_store is None:
            return ToolExecutionResult(
                "artifact_put", "failed", error="Artifact store not configured."
            )
        try:
            aid = self.artifact_store.put(data, kind, producer, parents or [])
            return ToolExecutionResult(
                "artifact_put", "succeeded", result={"artifact_id": aid}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "artifact_put", "failed", error=info.message, error_info=info
            )

    def artifact_get(self, aid: str) -> ToolExecutionResult:
        if self.artifact_store is None:
            return ToolExecutionResult(
                "artifact_get", "failed", error="Artifact store not configured."
            )
        try:
            data = self.artifact_store.get(aid)
            return ToolExecutionResult("artifact_get", "succeeded", result=data)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "artifact_get", "failed", error=info.message, error_info=info
            )

    def artifact_info(self, aid: str) -> ToolExecutionResult:
        if self.artifact_store is None:
            return ToolExecutionResult(
                "artifact_info", "failed", error="Artifact store not configured."
            )
        try:
            info = self.artifact_store.info(aid)
            return ToolExecutionResult("artifact_info", "succeeded", result=info)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "artifact_info", "failed", error=info.message, error_info=info
            )

    def artifact_verify(self, aid: str) -> ToolExecutionResult:
        if self.artifact_store is None:
            return ToolExecutionResult(
                "artifact_verify", "failed", error="Artifact store not configured."
            )
        try:
            ok = self.artifact_store.verify(aid)
            return ToolExecutionResult(
                "artifact_verify", "succeeded", result={"verified": ok}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "artifact_verify", "failed", error=info.message, error_info=info
            )

    def artifact_lineage(self, aid: str) -> ToolExecutionResult:
        if self.artifact_store is None:
            return ToolExecutionResult(
                "artifact_lineage", "failed", error="Artifact store not configured."
            )
        try:
            lineage = self.artifact_store.lineage(aid)
            return ToolExecutionResult(
                "artifact_lineage", "succeeded", result={"lineage": lineage}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "artifact_lineage", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # SECRET BROKER
    # =========================================================
    def secret_get(self, name: str, purpose: str) -> ToolExecutionResult:
        if self.secret_broker is None:
            return ToolExecutionResult(
                "secret_get", "failed", error="Secret broker not configured."
            )
        try:
            value = self.secret_broker.get(name, purpose)
            return ToolExecutionResult("secret_get", "succeeded", result=value)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "secret_get", "failed", error=info.message, error_info=info
            )

    def secret_available(self, name: str) -> ToolExecutionResult:
        if self.secret_broker is None:
            return ToolExecutionResult(
                "secret_available", "failed", error="Secret broker not configured."
            )
        try:
            ok = self.secret_broker.available(name)
            return ToolExecutionResult(
                "secret_available", "succeeded", result={"available": ok}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "secret_available", "failed", error=info.message, error_info=info
            )

    def secret_scrub(self, text: str) -> ToolExecutionResult:
        if self.secret_broker is None:
            return ToolExecutionResult(
                "secret_scrub", "failed", error="Secret broker not configured."
            )
        try:
            scrubbed = self.secret_broker.scrub(text)
            return ToolExecutionResult("secret_scrub", "succeeded", result=scrubbed)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "secret_scrub", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # SCHEDULER
    # =========================================================
    def schedule_add(
        self,
        name: str,
        interval_seconds: int,
        payload: dict | None = None,
        max_runs: int | None = None,
        start_at: float | None = None,
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "scheduler")
            or self.orchestrator.scheduler is None
        ):
            return ToolExecutionResult(
                "schedule_add", "failed", error="Scheduler not configured."
            )
        try:
            jid = self.orchestrator.scheduler.add(
                name, interval_seconds, payload, max_runs, start_at
            )
            return ToolExecutionResult(
                "schedule_add", "succeeded", result={"job_id": jid}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "schedule_add", "failed", error=info.message, error_info=info
            )

    def schedule_due(self) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "scheduler")
            or self.orchestrator.scheduler is None
        ):
            return ToolExecutionResult(
                "schedule_due", "failed", error="Scheduler not configured."
            )
        try:
            due = self.orchestrator.scheduler.due()
            return ToolExecutionResult("schedule_due", "succeeded", result={"due": due})
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "schedule_due", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # MEMORY
    # =========================================================
    def memory_add(
        self,
        text: str,
        namespace: str = "default",
        source: str = "user",
        tags: list[str] | None = None,
        job_id: str | None = None,
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "memory")
            or self.orchestrator.memory is None
        ):
            return ToolExecutionResult(
                "memory_add", "failed", error="Memory store not configured."
            )
        try:
            mid = self.orchestrator.memory.add(
                text, namespace, source, tags or [], job_id
            )
            return ToolExecutionResult(
                "memory_add", "succeeded", result={"memory_id": mid}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "memory_add", "failed", error=info.message, error_info=info
            )

    def memory_search(
        self,
        query: str,
        namespace: str = "default",
        limit: int = 5,
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "memory")
            or self.orchestrator.memory is None
        ):
            return ToolExecutionResult(
                "memory_search", "failed", error="Memory store not configured."
            )
        try:
            results = self.orchestrator.memory.search(query, namespace, limit)
            return ToolExecutionResult(
                "memory_search", "succeeded", result={"results": results}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "memory_search", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # OWNER POLICY
    # =========================================================
    def owner_decide(
        self,
        action: dict,
        hour: int | None = None,
        spent_usd: float = 0.0,
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "owner_policy")
            or self.orchestrator.owner_policy is None
        ):
            return ToolExecutionResult(
                "owner_decide", "failed", error="Owner policy not configured."
            )
        try:
            decision = self.orchestrator.owner_policy.decide(action, hour, spent_usd)
            return ToolExecutionResult(
                "owner_decide",
                "succeeded",
                result={
                    "allow": decision.allow,
                    "requires_approval": decision.requires_approval,
                    "reason": decision.reason,
                },
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "owner_decide", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # MCP ALLOWLIST
    # =========================================================
    def mcp_allow(
        self, server: str, tool: str, schema: dict | None = None
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "mcp_allowlist")
            or self.orchestrator.mcp_allowlist is None
        ):
            return ToolExecutionResult(
                "mcp_allow", "failed", error="MCP allowlist not configured."
            )
        try:
            self.orchestrator.mcp_allowlist.allow(server, tool, schema)
            return ToolExecutionResult(
                "mcp_allow", "succeeded", result={"allowed": f"{server}/{tool}"}
            )
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "mcp_allow", "failed", error=info.message, error_info=info
            )

    def mcp_invoke(
        self, server: str, tool: str, args: dict | None = None
    ) -> ToolExecutionResult:
        if (
            not hasattr(self, "orchestrator")
            or not hasattr(self.orchestrator, "mcp_allowlist")
            or self.orchestrator.mcp_allowlist is None
        ):
            return ToolExecutionResult(
                "mcp_invoke", "failed", error="MCP allowlist not configured."
            )
        try:
            result = self.orchestrator.mcp_allowlist.invoke(server, tool, args or {})
            return ToolExecutionResult("mcp_invoke", "succeeded", result=result)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "mcp_invoke", "failed", error=info.message, error_info=info
            )

    # =========================================================
    # DAG EXECUTION
    # =========================================================
    def dag_execute(
        self,
        tasks: dict,
        max_workers: int = 4,
        fail_fast: bool = False,
    ) -> ToolExecutionResult:
        try:
            validate_dag(tasks)
            results = run_dag(tasks, max_workers=max_workers, fail_fast=fail_fast)
            return ToolExecutionResult("dag_execute", "succeeded", result=results)
        except Exception as exc:  # noqa: BLE001 -- tool_runtime governed boundary
            from core.errors import classify

            info = classify(exc)
            return ToolExecutionResult(
                "dag_execute", "failed", error=info.message, error_info=info
            )
