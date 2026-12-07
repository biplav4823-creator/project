import os
import pathlib
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify


def _resolve(path: str) -> pathlib.Path:
    return pathlib.Path(path).expanduser().resolve()


def read_file(arguments: dict) -> Any:
    path = _resolve(arguments["path"])
    if not path.is_file():
        raise FileNotFoundError(f"Not a file: {path}")
    return {"content": path.read_text(encoding="utf-8"), "size": path.stat().st_size}


def write_file(arguments: dict) -> Any:
    path = _resolve(arguments["path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    content = arguments.get("content", "")
    path.write_text(content, encoding="utf-8")
    return {"written": path.stat().st_size, "path": str(path)}


def append_file(arguments: dict) -> Any:
    path = _resolve(arguments["path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    content = arguments.get("content", "")
    with path.open("a", encoding="utf-8") as f:
        f.write(content)
    return {"appended": len(content), "path": str(path)}


def list_dir(arguments: dict) -> Any:
    path = _resolve(arguments.get("path", "."))
    if not path.is_dir():
        raise NotADirectoryError(f"Not a directory: {path}")
    entries = []
    for p in sorted(path.iterdir()):
        stat = p.stat()
        entries.append({
            "name": p.name,
            "path": str(p),
            "is_dir": p.is_dir(),
            "size": stat.st_size,
            "modified": stat.st_mtime,
        })
    return {"entries": entries, "count": len(entries)}


def delete_file(arguments: dict) -> Any:
    path = _resolve(arguments["path"])
    if path.is_file():
        path.unlink()
        return {"deleted": True, "path": str(path)}
    elif path.is_dir():
        import shutil
        shutil.rmtree(path)
        return {"deleted": True, "path": str(path)}
    else:
        raise FileNotFoundError(f"Not found: {path}")


def make_dir(arguments: dict) -> Any:
    path = _resolve(arguments["path"])
    path.mkdir(parents=True, exist_ok=True)
    return {"created": True, "path": str(path)}


def register(registry: CapabilityRegistry) -> None:
    registry.register(Capability(
        name="files.read",
        description="Read file content",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        output_schema={"type": "object", "properties": {"content": {"type": "string"}, "size": {"type": "integer"}}},
        permissions=["fs.read"],
        risk="low",
        executor=read_file,
        idempotent=True,
    ))
    registry.register(Capability(
        name="files.write",
        description="Write file content (overwrites)",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path"]},
        output_schema={"type": "object", "properties": {"written": {"type": "integer"}, "path": {"type": "string"}}},
        permissions=["fs.write"],
        risk="medium",
        executor=write_file,
        idempotent=False,
    ))
    registry.register(Capability(
        name="files.append",
        description="Append to file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path"]},
        output_schema={"type": "object", "properties": {"appended": {"type": "integer"}, "path": {"type": "string"}}},
        permissions=["fs.write"],
        risk="medium",
        executor=append_file,
        idempotent=False,
    ))
    registry.register(Capability(
        name="files.list",
        description="List directory contents",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": []},
        output_schema={"type": "object", "properties": {"entries": {"type": "array"}, "count": {"type": "integer"}}},
        permissions=["fs.read"],
        risk="low",
        executor=list_dir,
        idempotent=True,
    ))
    registry.register(Capability(
        name="files.delete",
        description="Delete file or directory",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        output_schema={"type": "object", "properties": {"deleted": {"type": "boolean"}, "path": {"type": "string"}}},
        permissions=["fs.write"],
        risk="high",
        executor=delete_file,
        idempotent=True,
    ))
    registry.register(Capability(
        name="files.mkdir",
        description="Create directory",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        output_schema={"type": "object", "properties": {"created": {"type": "boolean"}, "path": {"type": "string"}}},
        permissions=["fs.write"],
        risk="medium",
        executor=make_dir,
        idempotent=True,
    ))