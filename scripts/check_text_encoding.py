#!/usr/bin/env python3
"""Check tracked text files for UTF-8 BOMs and scoped CRLF line endings.

Usage:
    python scripts/check_text_encoding.py [PATH ...]

With no paths, checks every file reported by ``git ls-files``.
With explicit paths, checks exactly those files (both checks apply
to explicitly listed files). Exit codes: 0 clean, 1 violations,
2 usage or I/O error. Output is sorted and deterministic.
"""

import subprocess
import sys
from pathlib import Path, PurePosixPath

TEXT_SUFFIXES = {
    ".py",
    ".md",
    ".yml",
    ".yaml",
    ".txt",
    ".toml",
    ".ini",
    ".cfg",
    ".ps1",
    ".bat",
    ".cmd",
}
TEXT_NAMES = {
    ".editorconfig",
    ".gitattributes",
    "ruff.toml",
    "mypy.ini",
    ".coveragerc",
    ".gitignore",
}
CRLF_NAMES = {
    ".editorconfig",
    ".gitattributes",
    "ruff.toml",
    "mypy.ini",
    ".coveragerc",
}
CRLF_PREFIXES = ("requirements/", ".github/", "scripts/")
BOM = b"\xef\xbb\xbf"


def is_textish(path):
    name = PurePosixPath(path.replace("\\", "/")).name
    if name in TEXT_NAMES:
        return True
    return PurePosixPath(name).suffix.lower() in TEXT_SUFFIXES


def crlf_in_scope(path, explicit):
    if explicit:
        return True
    posix = path.replace("\\", "/")
    if posix.startswith(CRLF_PREFIXES):
        return True
    return PurePosixPath(posix).name in CRLF_NAMES and "/" not in posix.strip("/")


def tracked_files():
    proc = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        print("error: git ls-files failed: " + proc.stderr.strip(), file=sys.stderr)
        raise SystemExit(2)
    return [line for line in proc.stdout.splitlines() if line]


def main(argv):
    explicit = len(argv) > 0
    files = sorted(argv) if explicit else sorted(tracked_files())
    violations = []
    io_error = False
    for path in files:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            print(path + ": IO_ERROR " + str(exc), file=sys.stderr)
            io_error = True
            continue
        if is_textish(path) and data[:3] == BOM:
            violations.append(path + ":1: BOM")
        if crlf_in_scope(path, explicit):
            segments = data.split(b"\n")
            for number, segment in enumerate(segments[:-1], start=1):
                if segment.endswith(b"\r"):
                    violations.append(path + ":" + str(number) + ": CRLF")
    for violation in violations:
        print(violation)
    if io_error:
        return 2
    if violations:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
