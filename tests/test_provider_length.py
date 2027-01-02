"""Provider truncation, streaming size caps, and provider validation (T-LLM-LEN)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from core import llm


class _FakeResponse:
    """Minimal requests.Response stand-in for streaming provider bodies."""

    def __init__(
        self,
        payload: dict[str, Any],
        chunks: list[bytes] | None = None,
        content_length: int | None = None,
    ) -> None:
        self._payload = payload
        self._body = json.dumps(payload).encode("utf-8")
        self.chunks = chunks if chunks is not None else [self._body]
        self.content = b"".join(self.chunks)
        self.headers: dict[str, str] = {}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)
        elif chunks is None:
            self.headers["Content-Length"] = str(len(self._body))

    def json(self) -> dict[str, Any]:
        return self._payload

    def iter_content(self, chunk_size: int = 8192):
        del chunk_size
        yield from self.chunks

    def raise_for_status(self) -> None:
        return None


def _use_response(monkeypatch, response):
    monkeypatch.setattr(llm.requests, "post", lambda *args, **kwargs: response)


def _events():
    captured = []
    llm.set_model_event_callback(captured.append)
    return captured


@pytest.fixture(autouse=True)
def _omniroute_api_key(monkeypatch):
    monkeypatch.setattr(llm, "_api_key", lambda: "test-key")


@pytest.mark.parametrize("finish_reason", ["length", "max_tokens"])
def test_omniroute_truncated_finish_reason_raises(monkeypatch, finish_reason):
    response = _FakeResponse(
        {
            "choices": [
                {
                    "finish_reason": finish_reason,
                    "message": {"content": "partial answer"},
                }
            ]
        }
    )
    _use_response(monkeypatch, response)
    captured = _events()
    try:
        with pytest.raises(RuntimeError, match="truncated"):
            llm._ask_omniroute([{"role": "user", "content": "hi"}], "model")
    finally:
        llm.set_model_event_callback(None)
    assert captured
    assert captured[-1]["payload"]["success"] is False
    assert not [event for event in captured if event["payload"]["success"] is True]


def test_omniroute_stop_finish_reason_with_content_returns_answer(monkeypatch):
    response = _FakeResponse(
        {
            "choices": [
                {"finish_reason": "stop", "message": {"content": "complete answer"}}
            ]
        }
    )
    _use_response(monkeypatch, response)
    assert llm._ask_omniroute([{"role": "user", "content": "hi"}], "model") == (
        "complete answer"
    )


def test_omniroute_tool_calls_finish_reason_with_content_returns_answer(
    monkeypatch,
):
    response = _FakeResponse(
        {
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {"content": "tool answer"},
                }
            ]
        }
    )
    _use_response(monkeypatch, response)
    assert llm._ask_omniroute([{"role": "user", "content": "hi"}], "model") == (
        "tool answer"
    )


def test_omniroute_streamed_response_over_size_cap_raises(monkeypatch):
    monkeypatch.setattr(llm, "MAX_RESPONSE_BYTES", 100)
    response = _FakeResponse(
        {"choices": [{"message": {"content": "x"}}]},
        chunks=[b"a" * 60, b"b" * 60],
        content_length=10,
    )
    _use_response(monkeypatch, response)
    with pytest.raises(RuntimeError, match="size cap"):
        llm._ask_omniroute([{"role": "user", "content": "hi"}], "model")


def test_ollama_streamed_response_over_size_cap_raises(monkeypatch):
    monkeypatch.setattr(llm, "MAX_RESPONSE_BYTES", 100)
    response = _FakeResponse(
        {"message": {"content": "x"}},
        chunks=[b"a" * 60, b"b" * 60],
        content_length=10,
    )
    _use_response(monkeypatch, response)
    with pytest.raises(RuntimeError, match="size cap"):
        llm._ask_ollama([{"role": "user", "content": "hi"}])


def test_ask_messages_rejects_unknown_provider_before_request(monkeypatch):
    monkeypatch.setattr(llm, "LLM_PROVIDER", "ollmam")
    calls = []
    monkeypatch.setattr(
        llm.requests, "post", lambda *args, **kwargs: calls.append(args)
    )
    with pytest.raises(ValueError, match="Unknown LLM_PROVIDER"):
        llm.ask_messages([{"role": "user", "content": "hi"}])
    assert calls == []


@pytest.mark.parametrize(
    ("provider", "payload", "expected"),
    [
        ("ollama", {"message": {"content": "ollama answer"}}, "ollama answer"),
        (
            "omniroute",
            {
                "choices": [
                    {"finish_reason": "stop", "message": {"content": "omni answer"}}
                ]
            },
            "omni answer",
        ),
    ],
)
def test_ask_messages_accepts_configured_providers(
    monkeypatch, provider, payload, expected
):
    monkeypatch.setattr(llm, "LLM_PROVIDER", provider)
    _use_response(monkeypatch, _FakeResponse(payload))
    assert llm.ask_messages([{"role": "user", "content": "hi"}]) == expected
