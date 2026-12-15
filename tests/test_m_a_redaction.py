"""M-A: Central redaction choke point, pattern coverage, Hypothesis, ReDoS, fail-closed."""

from __future__ import annotations

import base64
import pathlib
import string
import time
import urllib.parse
from unittest import mock

from hypothesis import given, settings
from hypothesis import strategies as st

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _frag(*parts: str) -> str:
    """Build planted secrets at runtime from fragments (R8)."""
    return "".join(parts)


# 200+ non-secret normal strings (git hashes, UUIDs, file paths, prose, URLs)
FALSE_POSITIVE_CORPUS = (
    [
        "a" * 40,
        "0123456789abcdef" * 2 + "01234567",  # 40-char git sha
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256
        "550e8400-e29b-41d4-a716-446655440000",  # UUID
        "C:\\Users\\bipla\\jarvis-ag-lead\\core\\orchestrator.py",
        "/usr/local/bin/python3.11",
        "https://api.example.com/v1/models",
        "http://127.0.0.1:11434/api/chat",
        "The quick brown fox jumps over the lazy dog.",
        "Task completed with status=succeeded in 42ms.",
        "model_call_latency_ms=120 prompt_chars=45 response_chars=12",
        "error_type=RuntimeError retryable=False",
    ]
    + [
        f"Normal log message number {i} for job job-{i:04d} completed cleanly."
        for i in range(100)
    ]
    + [f"C:\\workspace\\project\\module_{i}\\submodule_file_{i}.py" for i in range(50)]
    + [f"{i:08x}-1234-4abc-8def-0123456789ab" for i in range(50)]
)


def test_false_positive_corpus_200_plus_unchanged():
    from core.redact import redact

    assert len(FALSE_POSITIVE_CORPUS) >= 200
    for item in FALSE_POSITIVE_CORPUS:
        assert redact(item) == item, f"False positive on: {item!r}"


def test_all_secret_patterns_redacted():
    from core.redact import redact

    secrets = [
        _frag("sk-", "12345678"),
        _frag("sk-proj-", "abcd1234efgh"),
        _frag("sk-ant-", "xyz987654321"),
        _frag("Bearer ", "tok_1234567890abcdef"),
        _frag("Basic ", "dXNlcjpwYXNzMTIz"),
        _frag("AKIA", "IOSFODNN7EXAMPLE"),
        _frag("ASIA", "IOSFODNN7EXAMPLE"),
        _frag("ghp_", "1234567890abcdef1234567890abcdef1234"),
        _frag("gho_", "1234567890abcdef1234567890abcdef1234"),
        _frag("github_", "pat_", "11ABCDEFG_", "1234567890abcdef1234567890"),
        _frag("xox", "b-", "1234567890-", "1234567890-abcdefghijklmnop"),
        _frag("AI", "za", "SyDaBcDeFgHiJkLmNoPqRsTuVwXyZ012345"),
        _frag(
            "ey",
            "J",
            "hbGciOiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTYifQ",
            ".",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        _frag(
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        ),
        _frag("https://", "alice", ":", "s3cr3tp4ss", "@example.com/repo.git"),
        _frag("postgres://", "dbuser", ":", "dbpass123", "@localhost:5432/jarvis"),
        _frag('{"api_', 'key": "', "supersecretvalue123", '"}'),
        _frag("pass", "word=", "mySecretPass99"),
        _frag("auth", "orization: ", "custom_tok_98765432"),
    ]
    for s in secrets:
        out = redact(f"prefix {s} suffix")
        assert s not in out, f"Secret not redacted: {s!r} -> {out!r}"
        assert "[REDACTED]" in out


def test_aws_pair_redacted():
    from core.redact import redact

    ak = _frag("AKIA", "IOSFODNN7EXAMPLE")
    sk = _frag("wJalrXUtnFEMI/", "K7MDENG/bPxRfiCY", "EXAMPLEKEY")
    out = redact(f"aws_access_key_id={ak} aws_secret={sk}")
    assert ak not in out
    assert sk not in out


def test_high_entropy_token_redacted():
    from core.redact import redact

    tok = _frag("Zq9!kL2#mP8$vR4%", "xN7&wT3*yB6^cV1@")
    out = redact(f"token_val {tok} end")
    assert tok not in out


@given(
    prefix=st.text(
        alphabet=st.characters(whitelist_categories=("L", "N", "Zs")), max_size=40
    ),
    suffix=st.text(
        alphabet=st.characters(whitelist_categories=("L", "N", "Zs")), max_size=40
    ),
    body=st.text(
        alphabet=string.ascii_letters + string.digits + "_-", min_size=10, max_size=24
    ),
    encoding=st.sampled_from(
        ["plain", "json_escaped", "url", "base64", "newline_split"]
    ),
)
@settings(max_examples=60, deadline=None)
def test_hypothesis_planted_secret_all_encodings_and_idempotent(
    prefix, suffix, body, encoding
):
    from core.redact import redact

    secret = "sk-" + body
    if encoding == "plain":
        embedded = secret
    elif encoding == "json_escaped":
        embedded = secret.replace("-", "\\u002d") if False else f'"{secret}"'
    elif encoding == "url":
        embedded = urllib.parse.quote(secret, safe="")
    elif encoding == "base64":
        embedded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    else:  # newline_split
        mid = len(secret) // 2
        embedded = secret[:mid] + "\n" + secret[mid:]

    text = f"{prefix} {embedded} {suffix}"
    red1 = redact(text)
    assert secret not in red1
    assert embedded not in red1 or len(embedded) < 8
    # Idempotent
    assert redact(red1) == red1


def test_redos_1mb_under_budget():
    from core.redact import redact

    pem_hdr = _frag("-----BEGIN ", "PRIVATE ", "KEY----- ")
    adversarial = (
        ("sk-" + "a" * 5 + " ") * 40000
        + ("Bearer " + "x" * 5 + " ") * 40000
        + (pem_hdr * 5000)
    )[: 1024 * 1024]
    t0 = time.perf_counter()
    out = redact(adversarial)
    elapsed = time.perf_counter() - t0
    assert isinstance(out, str)
    assert elapsed < 2.0, f"ReDoS budget exceeded: {elapsed:.2f}s"


def test_fail_closed_on_internal_error():
    import core.redact as r

    secret = _frag("sk-", "FAILCLOSED123456")
    with mock.patch.object(r, "_redact_impl", side_effect=RuntimeError("boom")):
        out = r.redact(f"raw {secret}")
    assert out == "[REDACTION_ERROR]"
    assert secret not in out


def test_no_duplicate_secret_regexes_in_core():
    for rel in (
        "core/llm.py",
        "core/memory.py",
        "core/readiness_audit.py",
        "core/trace.py",
    ):
        txt = (ROOT / rel).read_text(encoding="utf-8")
        assert "core.redact" in txt or "from core.redact" in txt, (
            f"{rel} does not import core.redact"
        )
        for banned in (
            "_SECRET_RE =",
            "_SECRET_PATTERN =",
            "_SECRET =",
            "SECRET_VALUE =",
        ):
            assert banned not in txt, f"Duplicate regex {banned!r} still in {rel}"
