"""Central single-choke-point secret redaction.

Invariant: no secret reaches any sink (logs, events, StateStore, traces,
artifacts, tool output, exceptions, stdout/stderr).

Fail-closed: if redaction itself raises, redact() returns "[REDACTION_ERROR]".
"""

from __future__ import annotations

import base64
import math
import re
import urllib.parse
from collections import Counter
from typing import Any

REDACTION_PLACEHOLDER = "[REDACTED]"
REDACTION_ERROR = "[REDACTION_ERROR]"

# ---------------------------------------------------------------------------
# Compiled secret patterns (all bounded to avoid ReDoS)
# ---------------------------------------------------------------------------

# 1. Provider API keys: sk-, sk-proj-, sk-ant- (>= 8 chars after prefix)
_SK_RE = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-)?[A-Za-z0-9_-]{8,256}")

# 2. Bearer / Basic auth tokens (>= 8 chars)
_AUTH_HEADER_RE = re.compile(
    r"\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,512}", re.IGNORECASE
)

# 3. Cloud / VCS / SaaS tokens
_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_KV_RE = re.compile(
    r"(?i)\b(?:aws_secret_access_key|aws_secret_key|aws_secret|secretaccesskey)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,64}['\"]?"
)
_AWS_SECRET_40_RE = re.compile(
    r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
)
_GITHUB_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})"
)
_SLACK_RE = re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,256}")
_GOOGLE_RE = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,128}")

# 4. JWT triples (and 2-part header.payload compatibility)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\b"
)

# 5. Multi-line PEM private key blocks (bounded to 16 KiB)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----"
)

# 6. URL userinfo & connection strings (scheme://user:pass@host)
_URL_USERINFO_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s/@:]{1,64}:[^\s/@]{1,128}@[^\s/]{1,256}"
)

# 7. Key=value / JSON forms (api_key, token, password, secret, authorization)
_JSON_KV_RE = re.compile(
    r'("(?i:api[_-]?key|token|password|passwd|secret|authorization|credential|private[_-]?key)"\s*:\s*")([^"\n]{1,512})(")'
)
_TEXT_KV_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|token|password|passwd|secret|authorization|credential|private[_-]?key)\s*[:=]\s*)(?:'[^'\n]{1,512}'|\"[^\"\n]{1,512}\"|[^\s,;}\]\)\"'\n]{1,512})"
)

# 8. Newline-split known secret prefixes in tracebacks
_NEWLINE_SPLIT_SK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-)?(?:[A-Za-z0-9_-]{1,128}\r?\n){1,4}[A-Za-z0-9_-]{1,128}"
)

# 9. Encoded secret candidates (URL-encoded or Base64)
_URL_ENC_CAND_RE = re.compile(r"(?:[A-Za-z0-9_.-]|%[0-9A-Fa-f]{2}){14,512}")
_B64_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,512}={0,2}(?![A-Za-z0-9+/=])"
)

# 10. High-entropy bare token heuristic
_HIGH_ENTROPY_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_/+!@#$%^&*=-])[A-Za-z0-9_/+!@#$%^&*=-]{28,128}(?![A-Za-z0-9_/+!@#$%^&*=-])"
)
_HEX_40_64_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SNAKE_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")

# Dict-key sensitivity check (used by trace / structured payload redaction)
SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|token|secret|password|passwd|authorization|credential|cookie|private[_-]?key)",
    re.IGNORECASE,
)

_CORE_PATTERNS = (
    _PEM_RE,
    _SK_RE,
    _AUTH_HEADER_RE,
    _AWS_KEY_ID_RE,
    _AWS_SECRET_KV_RE,
    _GITHUB_RE,
    _SLACK_RE,
    _GOOGLE_RE,
    _JWT_RE,
    _URL_USERINFO_RE,
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _char_classes(s: str) -> int:
    return (
        int(any(c.islower() for c in s))
        + int(any(c.isupper() for c in s))
        + int(any(c.isdigit() for c in s))
        + int(any(not c.isalnum() for c in s))
    )


def _looks_like_secret_core(text: str) -> bool:
    return any(p.search(text) for p in _CORE_PATTERNS)


def _redact_url_encoded(match: re.Match[str]) -> str:
    raw = match.group(0)
    if "%" not in raw:
        return raw
    decoded = urllib.parse.unquote(raw)
    if decoded != raw and _looks_like_secret_core(decoded):
        return REDACTION_PLACEHOLDER
    return raw


def _redact_base64(match: re.Match[str]) -> str:
    raw = match.group(0)
    if len(raw) % 4 != 0:
        return raw
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8", errors="strict")
    except ValueError:
        return raw
    if _looks_like_secret_core(decoded):
        return REDACTION_PLACEHOLDER
    return raw


def _redact_high_entropy(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok in (REDACTION_PLACEHOLDER, REDACTION_ERROR):
        return tok
    if _HEX_40_64_RE.match(tok) or _UUID_RE.match(tok) or _SNAKE_RE.match(tok):
        return tok
    # Skip obvious POSIX/Windows path segments
    if "/" in tok and tok.count("/") >= 2 and "=" not in tok:
        return tok
    if tok.startswith(("http", "C:")):
        return tok
    ent = _shannon_entropy(tok)
    classes = _char_classes(tok)
    if (ent >= 3.8 and classes >= 3) or (
        len(tok) >= 32 and ent >= 4.0 and classes >= 2
    ):
        return REDACTION_PLACEHOLDER
    return tok


def _redact_newline_split_sk(match: re.Match[str]) -> str:
    collapsed = match.group(0).replace("\r", "").replace("\n", "")
    if _SK_RE.fullmatch(collapsed):
        return REDACTION_PLACEHOLDER
    return match.group(0)


def _redact_impl(text: str) -> str:
    # 1. Multi-line PEM & newline-split sk- secrets
    text = _PEM_RE.sub(REDACTION_PLACEHOLDER, text)
    if "\n" in text and "sk-" in text:
        text = _NEWLINE_SPLIT_SK_RE.sub(_redact_newline_split_sk, text)

    # 2. AWS pair check before AKIA is replaced
    has_aws_id = bool(_AWS_KEY_ID_RE.search(text))
    text = _AWS_KEY_ID_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _AWS_SECRET_KV_RE.sub(REDACTION_PLACEHOLDER, text)
    if has_aws_id:
        text = _AWS_SECRET_40_RE.sub(REDACTION_PLACEHOLDER, text)

    # 3. Core direct patterns
    text = _SK_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _AUTH_HEADER_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _GITHUB_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _SLACK_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _GOOGLE_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _JWT_RE.sub(REDACTION_PLACEHOLDER, text)
    text = _URL_USERINFO_RE.sub(REDACTION_PLACEHOLDER, text)

    # 4. JSON & key=value forms
    text = _JSON_KV_RE.sub(rf"\1{REDACTION_PLACEHOLDER}\3", text)
    text = _TEXT_KV_RE.sub(rf"\1{REDACTION_PLACEHOLDER}", text)

    # 5. Encoded forms (URL-encoded & Base64)
    if "%" in text:
        text = _URL_ENC_CAND_RE.sub(_redact_url_encoded, text)
    text = _B64_CAND_RE.sub(_redact_base64, text)

    # 6. High-entropy fallback heuristic
    text = _HIGH_ENTROPY_CAND_RE.sub(_redact_high_entropy, text)
    return text


def redact(text: Any) -> str:
    """Single choke point for secret redaction.

    Idempotent and fail-closed: returns "[REDACTION_ERROR]" if redaction raises.
    """
    try:
        raw = text if isinstance(text, str) else str(text)
        return _redact_impl(raw)
    except Exception:  # noqa: BLE001 -- fail-closed redaction
        return REDACTION_ERROR


def redact_value(value: Any, _depth: int = 0, max_str: int = 500) -> Any:
    """Recursively redact structured dicts/lists/strings for traces and events."""
    try:
        if _depth > 8:
            return "[TRUNCATED]"
        if isinstance(value, dict):
            return {
                str(k): (
                    REDACTION_PLACEHOLDER
                    if SECRET_KEY_RE.search(str(k))
                    else redact_value(v, _depth + 1, max_str=max_str)
                )
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [redact_value(v, _depth + 1, max_str=max_str) for v in value]
        if isinstance(value, str):
            return redact(value)[:max_str]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return f"<{type(value).__name__}>"
    except Exception:  # noqa: BLE001 -- fail-closed redaction
        return REDACTION_ERROR


def safe_error_message(exc: BaseException, cap: int = 500) -> tuple[str, bool]:
    try:
        raw = f"{type(exc).__name__}: {exc}"
    except Exception:  # noqa: BLE001 -- fail-closed redaction
        return REDACTION_ERROR, True
    redacted = redact(raw)
    return redacted[:cap], redacted != raw


def redact_error_payload(
    exc: BaseException,
    *,
    provider: str | None = None,
    retryable: bool = False,
    correlation_id: str | None = None,
    cap: int = 500,
) -> dict[str, Any]:
    """Build a secret-safe structured error payload for events and tool errors."""
    try:
        msg = safe_error_message(exc, cap=cap)[0]
    except Exception:  # noqa: BLE001 -- fail-closed redaction
        msg = REDACTION_ERROR
    return {
        "error_type": type(exc).__name__,
        "message_redacted": msg,
        "provider": provider,
        "retryable": bool(retryable),
        "correlation_id": correlation_id,
    }
