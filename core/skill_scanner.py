"""CP-58: static scanner for quarantined third-party skills.

Never imports or executes scanned code. Findings carry rule, severity, line.
Verdict: block (critical/high), review (medium), pass.
"""

from __future__ import annotations

import ast
import os
import re
from typing import Any, Dict, List

HIGH_IMPORTS = {"subprocess", "socket", "ctypes", "pty", "multiprocessing"}
NET_IMPORTS = {
    "requests",
    "urllib",
    "urllib3",
    "http",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
}
CRITICAL_CALLS = {"eval", "exec", "compile", "__import__"}
OS_DANGEROUS = {
    "system",
    "popen",
    "execv",
    "execve",
    "execl",
    "spawnl",
    "spawnv",
    "remove",
    "rmdir",
}
SHUTIL_DANGEROUS = {"rmtree"}
SUBPROCESS_FUNCS = {
    "run",
    "call",
    "check_call",
    "check_output",
    "Popen",
    "getoutput",
    "getstatusoutput",
}
BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{200,}")
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
SHELL_PATTERNS = re.compile(
    r"(curl|wget)\s+[^|\n]*\|\s*(sh|bash)|pip3?\s+install|Invoke-Expression|iex\s*\(|"
    r"Invoke-WebRequest|rm\s+-rf\s+/|powershell\s+-enc",
    re.IGNORECASE,
)
MAX_FILE = 1_000_000
MAX_FILES = 500
SCRIPT_EXT = {".sh", ".ps1", ".bat", ".cmd", ".js", ".vbs"}
PATHLIB_OUTSIDE_RE = re.compile(r"pathlib\.Path\(\s*['\"][^'\"]*(?:/|\.\.)")


def _f(rule, severity, line, file=""):
    return {"rule": rule, "severity": severity, "line": line, "file": file}


def _concat_strings(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _concat_strings(node.left)
        right = _concat_strings(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _collect_bindings(tree):
    bindings = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                bindings[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bindings[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Assign):
            if (
                len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Name)
            ):
                bindings[node.targets[0].id] = node.value.id
    return bindings


def _resolve_name(name, bindings):
    seen = set()
    while name in bindings and name not in seen:
        seen.add(name)
        name = bindings[name]
    return name


def _call_findings(node, bindings, filename):
    out = []
    line = getattr(node, "lineno", 0)
    fn = node.func

    def add(rule, severity):
        out.append(_f(rule, severity, line, filename))

    if isinstance(fn, ast.Name):
        name = _resolve_name(fn.id, bindings)
        if name in CRITICAL_CALLS:
            add("call_" + name, "critical")
        elif name in OS_DANGEROUS:
            add("os_" + name, "high")
    elif isinstance(fn, ast.Attribute):
        base = None
        if isinstance(fn.value, ast.Name):
            base = _resolve_name(fn.value.id, bindings)
        attr = fn.attr
        if base == "os" and attr in OS_DANGEROUS:
            add("os_" + attr, "high")
        elif base == "subprocess" and attr in SUBPROCESS_FUNCS:
            add("subprocess_" + attr, "high")
        elif base == "builtins" and attr in CRITICAL_CALLS:
            add("call_" + attr, "critical")
        elif base == "shutil" and attr in SHUTIL_DANGEROUS:
            add("shutil_rmtree", "high")
        elif base == "importlib" and attr == "import_module":
            for arg in node.args:
                if _concat_strings(arg) == "subprocess":
                    add("import_subprocess", "high")
    if isinstance(fn, ast.Name) and fn.id == "getattr":
        for arg in node.args[1:]:
            val = _concat_strings(arg)
            if val is None:
                continue
            if val in CRITICAL_CALLS:
                add("call_" + val, "critical")
            elif val in OS_DANGEROUS:
                add("os_" + val, "high")
            elif val in SUBPROCESS_FUNCS:
                add("subprocess_" + val, "high")
    if isinstance(fn, ast.Attribute):
        base = None
        if isinstance(fn.value, ast.Name):
            base = _resolve_name(fn.value.id, bindings)
        if base == "base64" and fn.attr == "b64decode":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    add("encoded_payload_decode", "medium")
        if base == "codecs" and fn.attr == "decode":
            args = list(node.args) + [kw.value for kw in node.keywords]
            for arg in args:
                if isinstance(arg, ast.Constant) and arg.value == "rot_13":
                    add("encoded_payload_decode", "medium")
    return out


def scan_source(source: str, filename: str = "") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        findings.append(_f("unparseable_python", "high", 1, filename))
        tree = None

    if tree is not None:
        bindings = _collect_bindings(tree)
        for node in ast.walk(tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [(node.module or "").split(".")[0]]
            else:
                names = []
            for n in names:
                if n in HIGH_IMPORTS:
                    findings.append(_f("import_" + n, "high", line, filename))
                elif n in NET_IMPORTS:
                    findings.append(_f("network_import_" + n, "medium", line, filename))
            if isinstance(node, ast.Call):
                findings.extend(_call_findings(node, bindings, filename))
                if isinstance(node.func, ast.Name) and node.func.id == "open":
                    path = None
                    mode = None
                    if (
                        len(node.args) >= 1
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                    ):
                        path = node.args[0].value
                    if (
                        len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and isinstance(node.args[1].value, str)
                    ):
                        mode = node.args[1].value
                    writes = mode is not None and any(c in mode for c in "wax+")
                    if writes:
                        findings.append(_f("file_write", "medium", line, filename))
                    if path is not None and (
                        ".." in path
                        or path.startswith(("/", "\\"))
                        or re.match(r"^[A-Za-z]:", path)
                    ):
                        if writes:
                            findings.append(
                                _f("file_write_outside", "high", line, filename)
                            )
                        else:
                            findings.append(
                                _f("file_read_outside", "medium", line, filename)
                            )
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Name)
                and node.value.id == "__builtins__"
            ):
                val = _concat_strings(node.slice)
                if val is not None:
                    if val in CRITICAL_CALLS:
                        findings.append(_f("call_" + val, "critical", line, filename))
                    elif val in OS_DANGEROUS:
                        findings.append(_f("os_" + val, "high", line, filename))

    for i, text in enumerate(source.splitlines(), 1):
        if SECRET_RE.search(text):
            findings.append(_f("hardcoded_secret", "high", i, filename))
        if BLOB_RE.search(text):
            findings.append(_f("encoded_blob", "medium", i, filename))
        if SHELL_PATTERNS.search(text):
            findings.append(_f("shell_install_or_download", "high", i, filename))
        if PATHLIB_OUTSIDE_RE.search(text):
            findings.append(_f("file_read_outside", "medium", i, filename))
    return findings


def scan_tree(root: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    count = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for name in sorted(files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            count += 1
            if count > MAX_FILES:
                findings.append(_f("too_many_files", "high", 0, rel))
                return findings
            if os.path.islink(path):
                findings.append(_f("symlink", "high", 0, rel))
                continue
            if os.path.getsize(path) > MAX_FILE:
                findings.append(_f("file_too_large", "medium", 0, rel))
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext == ".py":
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    findings += scan_source(handle.read(), rel)
            elif ext in SCRIPT_EXT:
                findings.append(_f("non_python_script", "medium", 0, rel))
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    for i, text in enumerate(handle.read().splitlines(), 1):
                        if SHELL_PATTERNS.search(text):
                            findings.append(
                                _f("shell_install_or_download", "high", i, rel)
                            )
    return findings


def verdict(findings: List[Dict[str, Any]]) -> str:
    severities = {f["severity"] for f in findings}
    if severities & {"critical", "high"}:
        return "block"
    if "medium" in severities:
        return "review"
    return "pass"
