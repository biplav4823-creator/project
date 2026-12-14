#!/usr/bin/env python3
"""Check tracked text files for UTF-8 BOMs, CRLF line endings, and a single
trailing newline.

Usage:
    python scripts/check_text_encoding.py [PATH ...]

With no paths, checks every file reported by ``git ls-files``.
With explicit paths, checks exactly those files (all checks apply to
explicitly listed files). The CRLF check applies to every textish file
(there is no per-path scope exemption). Exit codes: 0 clean, 1 violations,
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
    ".env.example",
}
BOM = b"\xef\xbb\xbf"


def is_textish(path):
    name = PurePosixPath(path.replace("\\", "/")).name
    if name in TEXT_NAMES:
        return True
    return PurePosixPath(name).suffix.lower() in TEXT_SUFFIXES


def tracked_files():
    proc = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        print("error: git ls-files failed: " + proc.stderr.strip(), file=sys.stderr)
        raise SystemExit(2)
    return [line for line in proc.stdout.splitlines() if line]


def check_file(path, data):
    violations = []
    if data[:3] == BOM:
        violations.append(path + ":1: BOM")
    if b"\r\n" in data:
        segments = data.split(b"\n")
        for number, segment in enumerate(segments[:-1], start=1):
            if segment.endswith(b"\r"):
                violations.append(path + ":" + str(number) + ": CRLF")
    if data == b"" or not (data.endswith(b"\n") and not data.endswith(b"\n\n")):
        violations.append(path + ": missing-or-multiple trailing newline")
    return violations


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
        if not is_textish(path):
            continue
        violations.extend(check_file(path, data))
    for violation in violations:
        print(violation)
    if io_error:
        return 2
    if violations:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
