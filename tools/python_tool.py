"""Isolated subprocess runner for JARVIS scientific and data Python tasks."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile

DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_OUTPUT_BYTES = 1_048_576
MEMORY_LIMIT_BYTES = 512 * 1024 * 1024

_SAFE_ENV_KEYS = (
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PATH",
    "PATHEXT",
    "LANG",
    "LC_ALL",
)

_RUNNER_TEMPLATE = """
import contextlib
import io
import math
import socket
import statistics
import sys
import urllib.request

def _blocked_network(*args, **kwargs):
    raise PermissionError("Network egress is disabled in python_tool sandbox.")

socket.socket = _blocked_network
socket.create_connection = _blocked_network
urllib.request.urlopen = _blocked_network

namespace = {"math": math, "statistics": statistics}
for _mod, _alias in (("numpy", "np"), ("pandas", "pd"), ("sympy", "sp")):
    try:
        _m = __import__(_mod)
        namespace[_mod] = _m
        namespace[_alias] = _m
    except ImportError:
        pass

code = sys.stdin.read()
out = io.StringIO()
with contextlib.redirect_stdout(out):
    exec(code, namespace, namespace)
text = out.getvalue().strip()
if text:
    sys.stdout.write(text)
"""


def _scrubbed_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env["PYTHONUTF8"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _assign_windows_job_object(proc: subprocess.Popen):
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [("ReadOperationCount", ctypes.c_uint64)] * 6

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        info.BasicLimitInformation.LimitFlags = 0x2000
        # Bounded memory for the whole job (process and job totals).
        info.ProcessMemoryLimit = MEMORY_LIMIT_BYTES
        info.JobMemoryLimit = MEMORY_LIMIT_BYTES
        # JobObjectExtendedLimitInformation = 9
        kernel32.SetInformationJobObject(
            job, 9, ctypes.byref(info), ctypes.sizeof(info)
        )
        kernel32.AssignProcessToJobObject(job, int(proc._handle))
        return job
    except Exception:
        return None


def _kill_process_tree(pid: int) -> None:
    """Terminate the process and its whole tree (zero orphans)."""
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
            )
        else:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
    except Exception:
        pass


def run_python(code: str, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> str:
    """Run Python code in an isolated subprocess with scrubbed env and egress deny."""
    if not isinstance(code, str) or not code.strip():
        raise ValueError("No Python code provided.")
    timeout = float(timeout_seconds)
    if timeout <= 0:
        raise ValueError("timeout_seconds must be positive.")

    with tempfile.TemporaryDirectory(prefix="jarvis_py_") as workdir:
        creationflags = (
            subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        )
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _RUNNER_TEMPLATE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=workdir,
            env=_scrubbed_env(),
            creationflags=creationflags,
        )
        job_handle = _assign_windows_job_object(proc)
        try:
            stdout, stderr = proc.communicate(input=code, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc.pid)
            proc.communicate()
            raise TimeoutError(
                f"Python sandbox execution timed out after {timeout}s."
            ) from None
        finally:
            if job_handle is not None and sys.platform == "win32":
                try:
                    import ctypes

                    ctypes.windll.kernel32.CloseHandle(job_handle)
                except Exception:
                    pass

        if len(stdout or "") > MAX_OUTPUT_BYTES:
            _kill_process_tree(proc.pid)
            raise RuntimeError(
                f"Python sandbox output exceeded cap of {MAX_OUTPUT_BYTES} bytes."
            )

        if proc.returncode != 0:
            err_lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
            summary = err_lines[-1] if err_lines else f"exit code {proc.returncode}"
            raise RuntimeError(f"Python sandbox execution failed: {summary}")

        result = (stdout or "").strip()
        return result or "Python execution completed successfully."
