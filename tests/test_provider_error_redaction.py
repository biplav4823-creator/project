"""Regression: Ollama-only provider path must redact exceptions before a sink.

The CP-35/CP-59 provider tests cover the Ollama-only *success* path and the
*both-fail* path, but not the Ollama-only *failure* path. `_ask_ollama`
re-raises the original exception verbatim; before this fix that raw text
(which can contain a provider secret) was raised straight out of
`ask_messages`, violating sink #7 (exceptions) and sink #8 (stdout/stderr)
of docs/THREAT_MODEL.md.
"""
from __future__ import annotations

import base64
import urllib.parse
from unittest import mock

import pytest

from core import llm


def _planted() -> str:
    return "sk-" + "OLLAMA_ONLY_LEAK_" + "9876543210"


def _assert_redacted(sec: str, text: str) -> None:
    forms = [
        sec,
        base64.b64encode(sec.encode()).decode(),
        urllib.parse.quote(sec, safe=""),
        sec[:12],
        sec[-12:],
    ]
    for form in forms:
        assert form not in text, f"Leaked form {form!r} into exception text"


def test_ollama_only_failure_is_redacted():
    sec = _planted()
    combo = f"plain={sec} b64={base64.b64encode(sec.encode()).decode()} url={urllib.parse.quote(sec, safe='')}"
    with mock.patch.object(llm, "LLM_PROVIDER", "ollama"), \
         mock.patch.object(llm, "_ask_ollama", side_effect=RuntimeError(combo)):
        with pytest.raises(RuntimeError) as ctx:
            llm.ask_messages([{"role": "user", "content": "hi"}])
    _assert_redacted(sec, str(ctx.value))


def test_ollama_only_failure_keeps_raw_cause_for_recovery():
    sec = _planted()
    with mock.patch.object(llm, "LLM_PROVIDER", "ollama"), \
         mock.patch.object(llm, "_ask_ollama", side_effect=RuntimeError(sec)):
        with pytest.raises(RuntimeError) as ctx:
            llm.ask_messages([{"role": "user", "content": "hi"}])
    # Callers that classify/recover need the original cause intact.
    assert ctx.value.__cause__ is not None
    assert isinstance(ctx.value.__cause__, RuntimeError)
