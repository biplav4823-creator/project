import platform
import os
import sys
import subprocess
import json
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify
from core.redact import redact_error_payload


def system_info(arguments: dict) -> Any:
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python_version": sys.version,
        "python_executable": sys.executable,
        "cwd": os.getcwd(),
        "env_vars": {k: v for k, v in os.environ.items() if not any(s in k.lower() for s in ["secret", "key", "token", "password", "auth"])},
    }


def env_get(arguments: dict) -> Any:
    key = arguments["key"]
    return {"key": key, "value": os.environ.get(key)}


def env_set(arguments: dict) -> Any:
    key = arguments["key"]
    value = arguments.get("value", "")
    os.environ[key] = value
    return {"set": True, "key": key, "value": value}


def run_cmd(arguments: dict) -> Any:
    cmd = arguments["cmd"]
    timeout = arguments.get("timeout", 30)
    shell = arguments.get("shell", False)
    try:
        result = subprocess.run(
            cmd if isinstance(cmd, list) else cmd.split(),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=shell,
        )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "success": result.returncode == 0,
        }
    except subprocess.TimeoutExpired as e:
        return {"error": "timeout", "stdout": e.stdout, "stderr": e.stderr, "success": False}
    except Exception as e:
        err_payload = redact_error_payload(e)
        return {"error": err_payload["message_redacted"], "error_info": err_payload, "success": False}


def which(arguments: dict) -> Any:
    cmd = arguments["command"]
    path = shutil.which(cmd)
    return {"command": cmd, "path": path, "found": path is not None}


import shutil


def register(registry: CapabilityRegistry) -> None:
    registry.register(Capability(
        name="system.info",
        description="Get system information",
        input_schema={"type": "object", "properties": {}},
        output_schema={"type": "object"},
        permissions=[],
        risk="low",
        executor=system_info,
        idempotent=True,
    ))
    registry.register(Capability(
        name="system.env.get",
        description="Get environment variable",
        input_schema={"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]},
        output_schema={"type": "object", "properties": {"key": {"type": "string"}, "value": {"type": ["string", "null"]}}},
        permissions=[],
        risk="low",
        executor=env_get,
        idempotent=True,
    ))
    registry.register(Capability(
        name="system.env.set",
        description="Set environment variable (process only)",
        input_schema={"type": "object", "properties": {"key": {"type": "string"}, "value": {"type": "string"}}, "required": ["key"]},
        output_schema={"type": "object", "properties": {"set": {"type": "boolean"}, "key": {"type": "string"}, "value": {"type": "string"}}},
        permissions=["sys.env"],
        risk="medium",
        executor=env_set,
        idempotent=True,
    ))
    registry.register(Capability(
        name="system.run",
        description="Run a shell command",
        input_schema={"type": "object", "properties": {"cmd": {"type": "string"}, "timeout": {"type": "integer", "default": 30}, "shell": {"type": "boolean", "default": False}}, "required": ["cmd"]},
        output_schema={"type": "object", "properties": {"returncode": {"type": "integer"}, "stdout": {"type": "string"}, "stderr": {"type": "string"}, "success": {"type": "boolean"}}},
        permissions=["sys.exec"],
        risk="high",
        executor=run_cmd,
        idempotent=False,
    ))
    registry.register(Capability(
        name="system.which",
        description="Find executable in PATH",
        input_schema={"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]},
        output_schema={"type": "object", "properties": {"command": {"type": "string"}, "path": {"type": ["string", "null"]}, "found": {"type": "boolean"}}},
        permissions=[],
        risk="low",
        executor=which,
        idempotent=True,
    ))