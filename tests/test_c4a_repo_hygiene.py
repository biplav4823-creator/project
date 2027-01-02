"""C4a repo hygiene gates (stdlib + pytest only).

Scope (documented): the env-var scan covers core/, tools/, capabilities/,
faculties/, voice/ and root *.py. tests/ and backups/ are EXCLUDED from the
scan scope: test-only vars (TEST_SAFE_KEY, PLANTED_SECRET) live in tests/ and
are not application configuration, and backups/ is a snapshot directory.
.env.example covers the application-configuration vars read by literal name in
that scope. System passthrough vars (_SAFE_ENV_KEYS in tools/system.py,
tools/python_tool.py) are read dynamically by iteration (no literal name in a
getenv/environ call), are OS-populated, and are intentionally not .env
configuration.
"""

import importlib.util
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_EXAMPLE = ROOT / ".env.example"
REQUIREMENTS_DIR = ROOT / "requirements"
CONSTRAINTS = REQUIREMENTS_DIR / "constraints.txt"

ENV_READ_RE = re.compile(
    r"""(?:os\.)?(?:getenv|environ\.get|environ\[)\s*["']([A-Z_][A-Z0-9_]*)["']"""
)
KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=(.*)$", re.MULTILINE)
# Repo-relative file path tokens with a known extension. Excludes URLs,
# absolute paths, globs, and Windows-style backslash paths.
PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_./\\-])
        (?:[A-Za-z0-9_.-]+/)*
        [A-Za-z0-9_.-]+\.(?:py|md|txt|toml|yml|yaml|json|ini|cfg|example)
        (?![A-Za-z0-9_.-])
    """,
    re.VERBOSE,
)
PLACEHOLDER_OK = ("change-me", "placeholder", "localhost", "example")
_ENCODING_SPEC = importlib.util.spec_from_file_location(
    "check_text_encoding", ROOT / "scripts" / "check_text_encoding.py"
)
_encoding = importlib.util.module_from_spec(_ENCODING_SPEC)
_ENCODING_SPEC.loader.exec_module(_encoding)
TEXT_SUFFIXES = _encoding.TEXT_SUFFIXES
TEXT_NAMES = _encoding.TEXT_NAMES
is_textish = _encoding.is_textish


def tracked_files():
    proc = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True
    )
    return [line for line in proc.stdout.splitlines() if line]


def code_env_vars():
    """Return {var_name: [file:line, ...]} for literal env reads in scope."""
    found = {}
    scope_dirs = ("core", "tools", "capabilities", "faculties", "voice")
    for path in sorted(ROOT.rglob("*.py")):
        rel = path.relative_to(ROOT)
        if rel.parts[0] in ("tests", "backups"):
            continue
        if rel.parts[0] not in scope_dirs and rel.parent != ROOT:
            continue
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), start=1):
            for match in ENV_READ_RE.finditer(line):
                name = match.group(1)
                found.setdefault(name, []).append(str(rel) + ":" + str(number))
    return found


def env_example_keys():
    data = ENV_EXAMPLE.read_text(encoding="utf-8")
    keys = {}
    lines = data.splitlines()
    for number, line in enumerate(lines, start=1):
        match = KEY_RE.match(line)
        if match:
            keys[match.group(1)] = (number, match.group(2))
    return keys, lines


def test_env_example_covers_code_env_vars():
    assert ENV_EXAMPLE.exists(), ".env.example is missing"
    keys, lines = env_example_keys()
    found = code_env_vars()
    missing = sorted(set(found) - set(keys))
    assert not missing, (
        "env vars read by code but absent from .env.example: " + ", ".join(missing)
    )
    # comment per var: each key line preceded within 3 lines by a # comment
    bad_comment = []
    for name, (number, _value) in keys.items():
        window = lines[max(0, number - 4) : number - 1]
        if not any(l.strip().startswith("#") for l in window):
            bad_comment.append(name)
    assert not bad_comment, (
        ".env.example keys lacking a preceding comment: " + ", ".join(bad_comment)
    )
    # no placeholder secret values
    bad_value = []
    for name, (number, value) in keys.items():
        v = value.strip()
        low = v.lower()
        if v == "":
            continue
        if not any(tok in low for tok in PLACEHOLDER_OK):
            bad_value.append((name, number, v))
    assert not bad_value, (
        ".env.example keys with non-empty non-placeholder values: " + repr(bad_value)
    )


def doc_candidates():
    """Candidate repo-relative paths referenced by README.md and docs/*.md.

    Exclusions (false-positive-prone tokens):
      - backslash (Windows) paths, e.g. EVIDENCE_LEDGER.md's ``\tools/...``.
      - bare filenames (no dir segment) other than .env.example.
      - tokens whose first path segment is not a real top-level repo directory.
        This excludes EVIDENCE_LEDGER.md typos ``ools/python_tool.py``,
        ``ools/system.py``, ``ools/files.py`` (missing leading ``t``; the
        intended ``tools/*.py`` files all exist).
    """
    candidates = []
    for doc in [ROOT / "README.md"] + sorted((ROOT / "docs").glob("*.md")):
        text = doc.read_text(encoding="utf-8")
        for match in PATH_RE.finditer(text):
            token = match.group(0)
            if "\\" in token:
                continue
            if token == ".env.example":
                candidates.append(token)
                continue
            if "/" not in token:
                continue
            if not (ROOT / token.split("/", 1)[0]).is_dir():
                continue
            candidates.append(token)
    return sorted(set(candidates))


def test_readme_and_docs_referenced_paths_exist():
    missing = [t for t in doc_candidates() if not (ROOT / t).exists()]
    assert not missing, "README/docs referenced paths missing: " + ", ".join(missing)


def test_tracked_text_files_hygiene():
    files = tracked_files()
    violations = []
    binary = []
    for path in files:
        if not is_textish(path):
            binary.append(path)
            continue
        data = (ROOT / path).read_bytes()
        if data[:3] == b"\xef\xbb\xbf":
            violations.append(path + ": BOM")
        if b"\r\n" in data:
            violations.append(path + ": CRLF")
        if data == b"" or not (data.endswith(b"\n") and not data.endswith(b"\n\n")):
            violations.append(path + ": trailing-newline")
    assert not violations, "text hygiene violations: " + "; ".join(violations)
    # documented binary/other-extension tracked files (untouched category)
    assert binary == [
        "LICENSE",
        "backups/cp20_20260926/data.json",
        "backups/cp20_20260926/mathematics.json",
        "backups/cp20_20260926/ml.json",
        "backups/cp20_20260926/scientific.json",
        "qshield_pqc/LICENSE",
        "quality-baseline.json",
    ]


def test_constraints_pin_every_direct_requirement():
    pins = {}
    for line in CONSTRAINTS.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            name = line.split("==", 1)[0].strip().lower().replace("_", "-")
            pins[name] = line.split("==", 1)[1].strip()
    direct = set()
    for req in sorted(REQUIREMENTS_DIR.glob("*.txt")):
        if req.name == "constraints.txt":
            continue
        for line in req.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "-r")):
                continue
            dep = line.split(";", 1)[0].split(",", 1)[0].split(" ", 1)[0]
            dep = dep.split("[", 1)[0].strip().lower().replace("_", "-")
            if dep:
                direct.add(dep)
    unpinned = sorted(d for d in direct if d not in pins)
    assert not unpinned, "direct deps not pinned in constraints.txt: " + ", ".join(
        unpinned
    )
    for name, version in pins.items():
        assert re.fullmatch(r"[A-Za-z0-9_.+!-]+", version), (
            "constraint not pinned: " + name + "==" + version
        )
