import asyncio
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.llm_diagnostics import probe_ollama, probe_omniroute, diagnose_providers
from core.config import OLLAMA_URL, OMNIROUTE_BASE_URL


def provider_health(arguments: dict) -> Any:
    timeout = arguments.get("timeout", 5)
    return diagnose_providers(timeout=timeout)


def ollama_health(arguments: dict) -> Any:
    timeout = arguments.get("timeout", 5)
    base_url = arguments.get("base_url", OLLAMA_URL)
    return probe_ollama(base_url=base_url, timeout=timeout)


def omniroute_health(arguments: dict) -> Any:
    timeout = arguments.get("timeout", 5)
    base_url = arguments.get("base_url", OMNIROUTE_BASE_URL)
    api_key = arguments.get("api_key")
    return probe_omniroute(base_url=base_url, api_key=api_key, timeout=timeout)


def ollama_models(arguments: dict) -> Any:
    """Re-detect available Ollama models."""
    timeout = arguments.get("timeout", 5)
    base_url = arguments.get("base_url", OLLAMA_URL)
    result = probe_ollama(base_url=base_url, timeout=timeout)
    if result.get("reachable") and result.get("status") == "ready":
        return {
            "models": result.get("models", []),
            "count": result.get("model_count", 0),
        }
    return {"models": [], "count": 0, "error": result.get("detail")}


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="provider.health",
            description="Check health of all configured model providers",
            input_schema={
                "type": "object",
                "properties": {"timeout": {"type": "integer", "default": 5}},
            },
            output_schema={"type": "object"},
            permissions=[],
            risk="low",
            executor=provider_health,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="provider.ollama.health",
            description="Check Ollama provider health",
            input_schema={
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "timeout": {"type": "integer", "default": 5},
                },
            },
            output_schema={"type": "object"},
            permissions=[],
            risk="low",
            executor=ollama_health,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="provider.omniroute.health",
            description="Check OmniRoute provider health",
            input_schema={
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "api_key": {"type": "string"},
                    "timeout": {"type": "integer", "default": 5},
                },
            },
            output_schema={"type": "object"},
            permissions=[],
            risk="low",
            executor=omniroute_health,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="provider.ollama.models",
            description="Re-detect available Ollama models",
            input_schema={
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "timeout": {"type": "integer", "default": 5},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "models": {"type": "array"},
                    "count": {"type": "integer"},
                    "error": {"type": ["string", "null"]},
                },
            },
            permissions=[],
            risk="low",
            executor=ollama_models,
            idempotent=True,
        )
    )
