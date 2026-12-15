import ctypes
import os
import pathlib
import tempfile
import urllib.parse
from typing import Any

from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.redact import redact

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB

_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def get_allowed_roots() -> list[pathlib.Path]:
    raw = os.environ.get("JARVIS_WORKSPACE_ROOT", "").strip()
    if not raw:
        return [pathlib.Path(os.path.realpath(os.getcwd()))]
    roots = []
    for item in raw.split(os.pathsep):
        item = item.strip()
        if item:
            roots.append(pathlib.Path(os.path.realpath(item)))
    return roots or [pathlib.Path(os.path.realpath(os.getcwd()))]


def _is_within_roots(candidate: pathlib.Path, roots: list[pathlib.Path]) -> bool:
    cand_norm = pathlib.Path(os.path.normcase(os.path.realpath(str(candidate))))
    for root in roots:
        root_norm = pathlib.Path(os.path.normcase(os.path.realpath(str(root))))
        if cand_norm.is_relative_to(root_norm):
            return True
    return False


def _validate_raw_path(raw: str) -> None:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Path must be a non-empty string")
    if "\x00" in raw:
        raise ValueError("Null byte in path")
    lower = raw.lower()
    if any(tok in lower for tok in ("%2e", "%2f", "%5c", "%00")):
        raise PermissionError("Encoded traversal sequence not allowed")
    unquoted = urllib.parse.unquote(urllib.parse.unquote(lower))
    if ".." in unquoted.replace("\\", "/").split("/"):
        raise PermissionError("Path traversal '..' not allowed")
    if raw.startswith("\\\\") or raw.startswith("//"):
        raise PermissionError("UNC or device paths are not allowed")

    parts = raw.replace("\\", "/").split("/")
    for idx, part in enumerate(parts):
        if not part:
            continue
        if part == "..":
            raise PermissionError("Path traversal '..' not allowed")
        if part.endswith(".") or part.endswith(" "):
            raise ValueError("Trailing dot or space in path component")
        # ADS check: colon only allowed in drive letter at index 0 (e.g. C:)
        if ":" in part:
            if not (
                idx == 0 and len(part) == 2 and part[0].isalpha() and part[1] == ":"
            ):
                raise PermissionError("Alternate Data Streams (:) are not allowed")
        stem = part.split(".")[0].upper()
        if stem in _RESERVED_NAMES:
            raise PermissionError("Reserved device name not allowed")


def _resolve_contained(raw: str) -> tuple[pathlib.Path, list[pathlib.Path]]:
    _validate_raw_path(raw)
    roots = get_allowed_roots()
    p = pathlib.Path(raw)
    if not p.is_absolute():
        p = roots[0] / p
    resolved = pathlib.Path(os.path.realpath(str(p)))
    if not _is_within_roots(resolved, roots):
        raise PermissionError(redact(f"Path outside allowed roots: {raw}"))
    return resolved, roots


def _verify_fd_identity(fd: int, expected_resolved: pathlib.Path | None) -> None:
    if expected_resolved is None:
        raise PermissionError("Unable to verify open file handle identity (TOCTOU)")
    try:
        fd_stat = os.fstat(fd)
        expected_stat = os.stat(expected_resolved)
    except OSError as exc:
        raise PermissionError(
            "Unable to verify open file handle identity (TOCTOU)"
        ) from exc
    fd_identity = (fd_stat.st_dev, fd_stat.st_ino)
    expected_identity = (expected_stat.st_dev, expected_stat.st_ino)
    if fd_identity != expected_identity:
        raise PermissionError("Open handle identity mismatch (TOCTOU)")


def _verify_handle_within_roots(
    file_obj: Any,
    roots: list[pathlib.Path],
    expected_resolved: pathlib.Path | None = None,
) -> None:
    if os.name != "nt":
        try:
            fd = file_obj.fileno()
        except Exception as exc:
            raise PermissionError(
                "Unable to verify open file handle path (TOCTOU)"
            ) from exc
        try:
            link_target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            link_target = None
        if link_target is not None:
            link_target = link_target.removesuffix(" (deleted)")
            resolved_link = pathlib.Path(os.path.realpath(link_target))
            if not _is_within_roots(resolved_link, roots):
                raise PermissionError(
                    "Open handle resolved outside allowed roots (TOCTOU)"
                )
            if expected_resolved is None:
                return
        _verify_fd_identity(fd, expected_resolved)
        return
    import msvcrt

    handle = msvcrt.get_osfhandle(file_obj.fileno())
    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
    if length == 0 or length >= len(buf):
        raise PermissionError("Unable to verify open file handle path")
    final_path = buf.value
    if final_path.startswith("\\\\?\\UNC\\"):
        final_path = "\\\\" + final_path[8:]
    elif final_path.startswith("\\\\?\\"):
        final_path = final_path[4:]
    if not _is_within_roots(pathlib.Path(final_path), roots):
        raise PermissionError("Open handle resolved outside allowed roots (TOCTOU)")


def read_file(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments["path"])
    if not path.is_file():
        raise FileNotFoundError(redact(f"Not a file: {path.name}"))
    with open(path, "r", encoding="utf-8") as f:
        _verify_handle_within_roots(f, roots, path)
        content = f.read(MAX_FILE_BYTES + 1)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("File exceeds maximum allowed size")
    return {"content": content, "size": path.stat().st_size}


def write_file(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments["path"])
    content = arguments.get("content", "")
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    encoded_len = len(content.encode("utf-8"))
    if encoded_len > MAX_FILE_BYTES:
        raise ValueError("Content exceeds maximum allowed file size")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not _is_within_roots(path.parent, roots):
        raise PermissionError("Parent directory escaped allowed roots")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".jarvis_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            _verify_handle_within_roots(f, roots, pathlib.Path(tmp_name))
            f.write(content)
        if not _is_within_roots(path, roots):
            raise PermissionError("Target path escaped allowed roots")
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return {"written": path.stat().st_size, "path": str(path)}


def append_file(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments["path"])
    content = arguments.get("content", "")
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    existing = path.stat().st_size if path.exists() else 0
    if existing + len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("Resulting file exceeds maximum allowed size")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not _is_within_roots(path.parent, roots):
        raise PermissionError("Parent directory escaped allowed roots")
    with open(path, "a", encoding="utf-8") as f:
        _verify_handle_within_roots(f, roots, path)
        f.write(content)
    return {"appended": len(content), "path": str(path)}


def list_dir(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments.get("path", "."))
    if not path.is_dir():
        raise NotADirectoryError(redact(f"Not a directory: {path.name}"))
    entries = []
    for p in sorted(path.iterdir()):
        if not _is_within_roots(p, roots):
            continue
        stat = p.stat()
        entries.append(
            {
                "name": p.name,
                "path": str(p),
                "is_dir": p.is_dir(),
                "size": stat.st_size,
                "modified": stat.st_mtime,
            }
        )
    return {"entries": entries, "count": len(entries)}


def delete_file(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments["path"])
    if path in roots:
        raise PermissionError("Cannot delete workspace root")
    if path.is_file() or path.is_symlink():
        path.unlink()
        return {"deleted": True, "path": str(path)}
    elif path.is_dir():
        import shutil

        shutil.rmtree(path)
        return {"deleted": True, "path": str(path)}
    else:
        raise FileNotFoundError(redact(f"Not found: {path.name}"))


def make_dir(arguments: dict) -> Any:
    path, roots = _resolve_contained(arguments["path"])
    path.mkdir(parents=True, exist_ok=True)
    if not _is_within_roots(path, roots):
        raise PermissionError("Created directory escaped allowed roots")
    return {"created": True, "path": str(path)}


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="files.read",
            description="Read file content",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "content": {"type": "string"},
                    "size": {"type": "integer"},
                },
            },
            permissions=["fs.read"],
            risk="low",
            executor=read_file,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="files.write",
            description="Write file content (overwrites)",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "written": {"type": "integer"},
                    "path": {"type": "string"},
                },
            },
            permissions=["fs.write"],
            risk="medium",
            executor=write_file,
            idempotent=False,
        )
    )
    registry.register(
        Capability(
            name="files.append",
            description="Append to file",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "appended": {"type": "integer"},
                    "path": {"type": "string"},
                },
            },
            permissions=["fs.write"],
            risk="medium",
            executor=append_file,
            idempotent=False,
        )
    )
    registry.register(
        Capability(
            name="files.list",
            description="List directory entries",
            input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
            output_schema={
                "type": "object",
                "properties": {
                    "entries": {"type": "array"},
                    "count": {"type": "integer"},
                },
            },
            permissions=["fs.read"],
            risk="low",
            executor=list_dir,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="files.delete",
            description="Delete file or directory",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "deleted": {"type": "boolean"},
                    "path": {"type": "string"},
                },
            },
            permissions=["fs.write"],
            risk="high",
            executor=delete_file,
            idempotent=False,
        )
    )
    registry.register(
        Capability(
            name="files.mkdir",
            description="Create directory",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "created": {"type": "boolean"},
                    "path": {"type": "string"},
                },
            },
            permissions=["fs.write"],
            risk="low",
            executor=make_dir,
            idempotent=True,
        )
    )
