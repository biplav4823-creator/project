"""Subprocess runner for JARVIS scientific and data Python tasks.

Enforced (Windows): Job Object with kill-on-close, process-memory limit,
and job-memory limit (fail-closed: any ctypes failure kills the child).
NOT enforced: filesystem (no root restriction), network (socket monkeypatch
is a best-effort egress hint only, easily bypassed), credentials (env vars
visible to the child except the scrubbed allowlist).
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
from typing import Any, cast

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
    raise PermissionError("Network egress is disabled (best-effort hint, not isolation).")

socket.socket = _blocked_network
socket.create_connection = _blocked_network
urllib.request.urlopen = _blocked_network

namespace = {"math": math, "statistics": statistics}
# NOTE (v18/F2): pandas is intentionally NOT pre-imported. Under the 512 MB
# Job Object process/job memory limits its import is hard-killed by the OS
# (measured: fails at 512 MB, succeeds at 768 MB), which would kill every
# run_python call. numpy and sympy fit within the limit and stay pre-imported.
# User code may `import pandas` itself; it remains bounded by the same limit.
for _mod, _alias in (("numpy", "np"), ("sympy", "sp")):
    try:
        _m = __import__(_mod)
        namespace[_mod] = _m
        namespace[_alias] = _m
    except (ImportError, MemoryError):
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


class _JobObjectError(RuntimeError):
    """Typed error raised when Windows Job Object setup fails (fail-closed)."""

    def __init__(self, stage: str, win_error: int = 0):
        super().__init__(
            f"Windows Job Object setup failed at {stage} (GetLastError={win_error}). "
            "Refusing to run without process isolation."
        )
        self.stage = stage
        self.win_error = win_error


def _create_windows_job_object():
    """Create a job with kill-on-close + process/job memory limits.

    Raises _JobObjectError on any ctypes failure (fail-closed).
    Returns the job handle (caller must CloseHandle).
    """
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.windll.kernel32
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise _JobObjectError("CreateJobObjectW", ctypes.get_last_error())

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
    # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_PROCESS_MEMORY (0x100)
    # | JOB_OBJECT_LIMIT_JOB_MEMORY (0x200)
    info.BasicLimitInformation.LimitFlags = 0x2000 | 0x100 | 0x200
    info.ProcessMemoryLimit = MEMORY_LIMIT_BYTES
    info.JobMemoryLimit = MEMORY_LIMIT_BYTES
    # JobObjectExtendedLimitInformation = 9
    ok = kernel32.SetInformationJobObject(
        job, 9, ctypes.byref(info), ctypes.sizeof(info)
    )
    if not ok:
        err = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise _JobObjectError("SetInformationJobObject", err)
    return job


def _assign_process_to_job(job, proc: subprocess.Popen) -> None:
    """Assign a started process to a job. Raises _JobObjectError on failure."""
    if sys.platform != "win32":
        raise _JobObjectError("AssignProcessToJobObject", 0)
    import ctypes

    ok = ctypes.windll.kernel32.AssignProcessToJobObject(
        job, int(cast(Any, proc)._handle)
    )
    if not ok:
        raise _JobObjectError("AssignProcessToJobObject", ctypes.get_last_error())


def _kill_process_tree(pid: int) -> None:
    """Terminate the process and its whole tree (zero orphans)."""
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
                check=False,
            )
        else:
            pgid = os.getpgid(pid)
            if pgid == os.getpgrp():
                # Child shares our process group (legacy spawn): never
                # group-kill the parent. Kill only the child PID.
                os.kill(pid, signal.SIGKILL)
            else:
                os.killpg(pgid, signal.SIGKILL)
    except (OSError, TypeError, ValueError):
        pass


def _reap(proc: subprocess.Popen, grace_seconds: float = 5.0) -> None:
    """Wait for a killed child with a bounded grace period. Never hangs.

    F5 root cause: the post-timeout ``proc.communicate()`` was unbounded; on
    POSIX the group-kill could miss (or hit the parent's group), leaving a
    live infinite-loop child whose pipes block ``communicate()`` forever.
    """
    try:
        proc.communicate(timeout=grace_seconds)
        return
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        pass
    try:
        proc.kill()
    except (OSError, TypeError, ValueError):
        pass
    try:
        proc.wait(timeout=grace_seconds)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        pass


def run_python(code: str, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS) -> str:
    """Run Python code in a subprocess with scrubbed env (best-effort egress hint only, not a sandbox)."""
    if not isinstance(code, str) or not code.strip():
        raise ValueError("No Python code provided.")
    timeout = float(timeout_seconds)
    if timeout <= 0:
        raise ValueError("timeout_seconds must be positive.")

    with tempfile.TemporaryDirectory(prefix="jarvis_py_") as workdir:
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            creationflags = 0
        # F2c (gap documented): The child is still created before assignment,
        # so a brief window exists where it runs outside the job. Python's
        # subprocess.Popen does not expose a CREATE_SUSPENDED thread handle
        # for ResumeThread, so a fully race-free spawn would require a manual
        # CreateProcessW rewrite. The gap is a few instructions between Popen
        # return and AssignProcessToJobObject; fail-closed assignment below
        # ensures the child never runs unsupervised past that point.
        job_handle = None
        if sys.platform == "win32":
            # Fail-closed: any failure here raises before a child exists.
            job_handle = _create_windows_job_object()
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
            # POSIX: own session/process group so killpg targets only the
            # child tree, never the parent test runner (F5 hang root cause).
            start_new_session=(sys.platform != "win32"),
        )
        if sys.platform == "win32":
            try:
                _assign_process_to_job(job_handle, proc)
            except _JobObjectError:
                _kill_process_tree(proc.pid)
                _reap(proc)
                try:
                    import ctypes

                    ctypes.windll.kernel32.CloseHandle(job_handle)
                except (OSError, AttributeError, TypeError, ValueError, OverflowError):
                    pass
                raise
        try:
            stdout, stderr = proc.communicate(input=code, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc.pid)
            _reap(proc)
            raise TimeoutError(
                f"Python execution timed out after {timeout}s."
            ) from None
        finally:
            if job_handle is not None and sys.platform == "win32":
                try:
                    import ctypes

                    ctypes.windll.kernel32.CloseHandle(job_handle)
                except (OSError, AttributeError, TypeError, ValueError, OverflowError):
                    pass

        if len(stdout or "") > MAX_OUTPUT_BYTES:
            _kill_process_tree(proc.pid)
            raise RuntimeError(
                f"Python output exceeded cap of {MAX_OUTPUT_BYTES} bytes."
            )

        if proc.returncode != 0:
            err_lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
            summary = err_lines[-1] if err_lines else f"exit code {proc.returncode}"
            raise RuntimeError(f"Python execution failed: {summary}")

        result = (stdout or "").strip()
        return result or "Python execution completed successfully."
