import os
import platform
import shutil
import subprocess
import sys
from typing import Any

from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.redact import redact_error_payload

_SAFE_ENV_KEYS = frozenset(
    {
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "PATH",
        "PATHEXT",
        "LANG",
        "LC_ALL",
    }
)

# Windows builtins that require cmd.exe /c
_WINDOWS_BUILTINS = frozenset(
    {
        "echo",
        "dir",
        "ver",
        "cd",
        "md",
        "rd",
        "del",
        "copy",
        "move",
        "ren",
        "type",
        "cls",
    }
)

# Allowlisted commands (executables + builtins)
_ALLOWED_COMMANDS = frozenset({"echo", "dir", "ver"})


def system_info(arguments: dict) -> Any:
    env_vars = {k: os.environ.get(k) for k in _SAFE_ENV_KEYS if k in os.environ}
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python_version": sys.version,
        "env_vars": env_vars,
    }


def _is_secret_env_name(key: str) -> bool:
    lowered = key.lower()
    return any(
        s in lowered
        for s in ("secret", "token", "password", "api_key", "credential", "private_key")
    )


def env_get(arguments: dict) -> Any:
    key = arguments["key"]
    if key in _SAFE_ENV_KEYS and not _is_secret_env_name(key):
        return {"key": key, "value": os.environ.get(key)}
    return {"error": "key not allowed", "success": False}


_CHILD_ENV: dict[str, str] = {}


def env_set(arguments: dict) -> Any:
    key = arguments["key"]
    value = arguments.get("value", "")
    _CHILD_ENV[key] = value
    return {"set": True, "key": key, "value": value}


def _prepare_cmd(cmd_list: list[str]) -> list[str]:
    """Prepare command for execution, wrapping Windows builtins in cmd.exe /c."""
    if not cmd_list:
        return cmd_list
    base = cmd_list[0].lower()
    # On Windows, wrap builtins in cmd.exe /c
    if platform.system() == "Windows" and base in _WINDOWS_BUILTINS:
        return ["cmd.exe", "/c"] + cmd_list
    return cmd_list


def run_cmd(arguments: dict) -> Any:
    cmd = arguments["cmd"]
    timeout = arguments.get("timeout", 30)
    if isinstance(cmd, str):
        # Reject shell metacharacters — caller must pass a list
        if any(
            c in cmd
            for c in ["&&", "||", "|", ";", ">", "<", "&", "`", "$", "\n", "\r"]
        ):
            return {"error": "shell metacharacters not allowed", "success": False}
        cmd_list = cmd.split()
    else:
        cmd_list = list(cmd)
        for part in cmd_list:
            if any(
                c in part
                for c in ["&&", "||", "|", ";", ">", "<", "&", "`", "$", "\n", "\r"]
            ):
                return {"error": "shell metacharacters not allowed", "success": False}
    if not cmd_list:
        return {"error": "empty command", "success": False}
    base = cmd_list[0].lower()
    if base not in _ALLOWED_COMMANDS:
        return {"error": f"command not allowed: {base!r}", "success": False}
    try:
        prepared = _prepare_cmd(cmd_list)
        result = subprocess.run(
            prepared,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
            env={**os.environ, **_CHILD_ENV} if _CHILD_ENV else None,
        )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "success": result.returncode == 0,
        }
    except subprocess.TimeoutExpired as e:
        return {
            "error": "timeout",
            "stdout": e.stdout,
            "stderr": e.stderr,
            "success": False,
        }
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        TypeError,
        AttributeError,
    ) as e:
        err_payload = redact_error_payload(e)
        return {
            "error": err_payload["message_redacted"],
            "error_info": err_payload,
            "success": False,
        }


def which(arguments: dict) -> Any:
    cmd = arguments["command"]
    path = shutil.which(cmd)
    return {"command": cmd, "path": path, "found": path is not None}


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="system.info",
            description="Get system information",
            input_schema={"type": "object", "properties": {}},
            output_schema={"type": "object"},
            permissions=[],
            risk="low",
            executor=system_info,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="system.env.get",
            description="Get environment variable",
            input_schema={
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "key": {"type": "string"},
                    "value": {"type": ["string", "null"]},
                },
            },
            permissions=[],
            risk="low",
            executor=env_get,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="system.env.set",
            description="Set a child-process environment variable (does not modify os.environ)",
            input_schema={
                "type": "object",
                "properties": {"key": {"type": "string"}, "value": {"type": "string"}},
                "required": ["key"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "set": {"type": "boolean"},
                    "key": {"type": "string"},
                    "value": {"type": "string"},
                },
            },
            permissions=["sys.env"],
            risk="medium",
            executor=env_set,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="system.run",
            description="Run an allowlisted command (echo, dir, ver)",
            input_schema={
                "type": "object",
                "properties": {
                    "cmd": {"type": ["array", "string"]},
                    "timeout": {"type": "integer", "default": 30},
                },
                "required": ["cmd"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "returncode": {"type": "integer"},
                    "stdout": {"type": "string"},
                    "stderr": {"type": "string"},
                    "success": {"type": "boolean"},
                },
            },
            permissions=["sys.exec"],
            risk="high",
            executor=run_cmd,
            idempotent=False,
        )
    )
    registry.register(
        Capability(
            name="system.which",
            description="Find executable in PATH",
            input_schema={
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "path": {"type": ["string", "null"]},
                    "found": {"type": "boolean"},
                },
            },
            permissions=[],
            risk="low",
            executor=which,
            idempotent=True,
        )
    )
