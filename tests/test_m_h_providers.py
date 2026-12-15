"""M-H: Provider adversarial HTTP mocks, secret safety, timeouts, provider_tool (T-M-H-PROV)."""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
from contextlib import contextmanager
from unittest import mock

import pytest
import requests

import core.llm_diagnostics as diag
from core import llm
from tools import provider_tool
from tools.provider_tool import (
    ollama_health,
    ollama_models,
    omniroute_health,
    provider_health,
)

PLANTED_SECRET = "sk-" + "M_H_PLANTED_" + "9876543210"


def _forbidden_forms(sec: str):
    return [
        sec,
        base64.b64encode(sec.encode()).decode(),
        urllib.parse.quote(sec, safe=""),
        sec[:12],
        sec[-12:],
    ]


def _mock_response(
    status=200,
    payload=None,
    json_side_effect=None,
    text=None,
    raise_for_status_side_effect=None,
):
    resp = mock.Mock(spec=requests.Response)
    resp.status_code = status
    if json_side_effect:
        resp.json.side_effect = json_side_effect
    elif payload is not None:
        resp.json.return_value = payload
    else:
        resp.json.return_value = {}
    if text is not None:
        resp.text = text
    if raise_for_status_side_effect is not None:
        resp.raise_for_status.side_effect = raise_for_status_side_effect
    else:
        resp.raise_for_status.return_value = None
    return resp


@contextmanager
def _capture_model_events():
    captured = []
    token = llm.set_model_event_callback(captured.append)
    try:
        yield captured
    finally:
        llm.set_model_event_callback(None)


def _assert_no_secret(text: str, secret: str = PLANTED_SECRET) -> None:
    for form in _forbidden_forms(secret):
        assert form not in text, f"secret form leaked in output: {form[:24]!r}..."


class TestLlmDiagnosticsMocked:
    """core.llm_diagnostics under adversarial HTTP mocks (T-M-H-PROV)."""

    def test_401_secret_body_not_ready_no_leak(self):
        response = _mock_response(
            401, {"error": PLANTED_SECRET, "message": "unauthorized"}
        )
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="key")
        assert result["status"] in (
            "authentication_required",
            "authentication_rejected",
        )
        assert result["reachable"] is True
        assert result["status"] != "ready"
        _assert_no_secret(str(result))

    def test_500_server_error_not_ready(self):
        response = _mock_response(500, {"error": "boom"})
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="")
        assert result["status"] == "server_error"
        assert result["reachable"] is True
        assert result["status"] != "ready"

    def test_timeout_not_ready(self):
        with mock.patch.object(
            diag.requests, "get", side_effect=requests.Timeout("slow")
        ):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="")
        assert result["status"] == "timeout"
        assert result["reachable"] is False

    def test_connection_error_unreachable(self):
        with mock.patch.object(
            diag.requests, "get", side_effect=requests.ConnectionError("refused")
        ):
            result = diag.probe_omniroute("http://127.0.0.1:9/v1", api_key="")
        assert result["status"] == "unreachable"
        assert result["reachable"] is False

    def test_malformed_json_not_ready(self):
        response = _mock_response(200)
        response.json.side_effect = ValueError("Expecting value")
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="")
        assert result["status"] == "invalid_response"
        assert result["reachable"] is True
        assert result["status"] != "ready"

    def test_unexpected_schema_not_ready(self):
        response = _mock_response(200, {"unexpected": []})
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="")
        assert result["status"] == "invalid_response"
        assert result["reachable"] is True
        assert result["status"] != "ready"

    def test_missing_key_authentication_required(self):
        response = _mock_response(401, {"error": "private"})
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="")
        assert result["status"] == "authentication_required"
        assert result["reachable"] is True
        assert result["api_key_configured"] is False

    def test_rejected_key_authentication_rejected(self):
        response = _mock_response(403, {"error": "private"})
        with mock.patch.object(diag.requests, "get", return_value=response):
            result = diag.probe_omniroute("http://gateway.test/v1", api_key="bad-key")
        assert result["status"] == "authentication_rejected"
        assert result["reachable"] is True
        assert result["api_key_configured"] is True

    @pytest.mark.parametrize(
        "url",
        [
            "https://user:secret-pass@gateway.test/v1",
            "https://gateway.test/v1?token=hidden",
            "https://gateway.test/v1#fragment",
        ],
    )
    def test_credential_query_fragment_urls_rejected(self, url):
        with mock.patch.object(diag.requests, "get") as get:
            result = diag.probe_omniroute(url, api_key="never-print-this")
        assert result["status"] == "invalid_configuration"
        assert result["reachable"] is False
        get.assert_not_called()
        for needle in ("secret-pass", "hidden", "never-print-this"):
            assert needle not in str(result)


class TestLlmCoreMocked:
    """core.llm (_ask_omniroute / _ask_ollama) under adversarial mocks."""

    def test_ask_omniroute_error_status_no_secret_leak(self):
        response = _mock_response(401, {"error": PLANTED_SECRET})
        response.raise_for_status.side_effect = requests.HTTPError(
            "401", response=response
        )
        with (
            mock.patch.object(llm.requests, "post", return_value=response),
            mock.patch.object(llm, "_api_key", return_value="sk-real-key-12345678"),
        ):
            with _capture_model_events() as captured:
                with pytest.raises(Exception) as excinfo:
                    llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
        assert PLANTED_SECRET not in str(excinfo.value)
        for event in captured:
            _assert_no_secret(json.dumps(event["payload"]))

    def test_ask_ollama_secret_bearing_exception_no_leak(self):
        with (
            mock.patch.object(
                llm.requests,
                "post",
                side_effect=requests.ConnectionError(
                    PLANTED_SECRET + " connection refused"
                ),
            ),
            _capture_model_events() as captured,
            pytest.raises(Exception) as excinfo,
        ):
            llm._ask_ollama([{"role": "user", "content": "hi"}])
        assert PLANTED_SECRET not in str(excinfo.value)
        for event in captured:
            _assert_no_secret(json.dumps(event["payload"]))

    def test_raised_error_chain_contains_no_planted_secret_for_both_providers(self):
        def chain_messages(exc):
            seen = set()
            stack = [exc]
            messages = []
            while stack:
                current = stack.pop()
                if current is None or id(current) in seen:
                    continue
                seen.add(id(current))
                messages.append(str(current))
                stack.append(current.__cause__)
                stack.append(current.__context__)
            return messages

        def assert_chain_clean(exc):
            _assert_no_secret("\n".join(chain_messages(exc)))

        with (
            mock.patch.object(
                llm.requests,
                "post",
                side_effect=requests.ConnectionError(
                    f"gateway refused {PLANTED_SECRET}"
                ),
            ),
            mock.patch.object(llm, "_api_key", return_value="sk-real-key-12345678"),
        ):
            with pytest.raises(RuntimeError) as excinfo:
                llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
        assert_chain_clean(excinfo.value)

        with (
            mock.patch.object(
                llm.requests,
                "post",
                side_effect=RuntimeError(f"upstream failed {PLANTED_SECRET}"),
            ),
            mock.patch.object(llm, "_api_key", return_value="sk-real-key-12345678"),
        ):
            with pytest.raises(RuntimeError) as excinfo:
                llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
        assert_chain_clean(excinfo.value)

        with (
            mock.patch.object(
                llm.requests,
                "post",
                side_effect=requests.ConnectionError(
                    PLANTED_SECRET + " connection refused"
                ),
            ),
            pytest.raises(Exception) as excinfo,
        ):
            llm._ask_ollama([{"role": "user", "content": "hi"}])
        assert_chain_clean(excinfo.value)

        with (
            mock.patch.object(llm, "LLM_PROVIDER", "omniroute"),
            mock.patch.object(
                llm, "_ask_omniroute", side_effect=RuntimeError(PLANTED_SECRET)
            ),
            mock.patch.object(
                llm, "_ask_ollama", side_effect=RuntimeError(PLANTED_SECRET)
            ),
            pytest.raises(RuntimeError) as excinfo,
        ):
            llm.ask_messages([{"role": "user", "content": "hi"}])
        assert_chain_clean(excinfo.value)

    def test_ask_omniroute_success_returns_text_and_success_event(self):
        response = _mock_response(
            200, {"choices": [{"message": {"content": "gateway reply"}}]}
        )
        with (
            mock.patch.object(llm.requests, "post", return_value=response),
            mock.patch.object(llm, "_api_key", return_value="sk-real-key-12345678"),
        ):
            with _capture_model_events() as captured:
                answer = llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
        assert answer == "gateway reply"
        success_events = [e for e in captured if e["payload"].get("success") is True]
        assert len(success_events) == 1
        assert success_events[0]["payload"]["response_chars"] == len("gateway reply")

    def test_ask_ollama_success_returns_text_and_success_event(self):
        response = _mock_response(200, {"message": {"content": "local reply"}})
        with mock.patch.object(llm.requests, "post", return_value=response):
            with _capture_model_events() as captured:
                answer = llm._ask_ollama([{"role": "user", "content": "hi"}])
        assert answer == "local reply"
        success_events = [e for e in captured if e["payload"].get("success") is True]
        assert len(success_events) == 1

    def test_ask_omniroute_empty_content_raises_typed_error(self):
        response = _mock_response(200, {"choices": [{"message": {"content": ""}}]})
        with (
            mock.patch.object(llm.requests, "post", return_value=response),
            mock.patch.object(llm, "_api_key", return_value="sk-real-key-12345678"),
        ):
            with pytest.raises(RuntimeError):
                llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")

    def test_ask_ollama_empty_content_raises_typed_error(self):
        response = _mock_response(200, {"message": {"content": "   "}})
        with mock.patch.object(llm.requests, "post", return_value=response):
            with pytest.raises(RuntimeError):
                llm._ask_ollama([{"role": "user", "content": "hi"}])

    def test_slow_mock_bounded_timeout_error(self):
        def slow_post(*a, **k):
            time.sleep(2)
            raise requests.Timeout("read timeout")

        with mock.patch.object(llm.requests, "post", side_effect=slow_post):
            with _capture_model_events() as captured:
                start = time.perf_counter()
                with pytest.raises(Exception):
                    llm._ask_ollama([{"role": "user", "content": "hi"}])
                elapsed = time.perf_counter() - start
        assert elapsed < 5.0, f"slow mock not bounded: {elapsed:.2f}s"


class TestProviderToolMocked:
    """provider_tool structured returns under mocks."""

    def test_provider_health_structured(self):
        with mock.patch.object(
            provider_tool,
            "diagnose_providers",
            return_value={
                "active_provider": "omniroute",
                "omniroute": {},
                "ollama": {},
            },
        ):
            result = provider_health({})
        assert "active_provider" in result
        assert "omniroute" in result
        assert "ollama" in result

    def test_ollama_health_structured(self):
        with mock.patch.object(
            provider_tool,
            "probe_ollama",
            return_value={
                "status": "ready",
                "reachable": True,
                "model_count": 2,
                "models": ["a", "b"],
            },
        ):
            result = ollama_health({})
        assert result["status"] == "ready"
        assert result["reachable"] is True

    def test_omniroute_health_structured(self):
        with mock.patch.object(
            provider_tool,
            "probe_omniroute",
            return_value={"status": "authentication_required", "reachable": True},
        ):
            result = omniroute_health({})
        assert result["status"] == "authentication_required"

    def test_ollama_models_structured(self):
        with mock.patch.object(
            provider_tool,
            "probe_ollama",
            return_value={
                "status": "ready",
                "reachable": True,
                "models": ["m1", "m2"],
                "model_count": 2,
            },
        ):
            result = ollama_models({})
        assert result["models"] == ["m1", "m2"]
        assert result["count"] == 2


def test_oversized_payload_cap_llm_and_diagnostics():
    """Response size cap enforced; no planted secret leaks."""
    import core.llm as _llm
    import core.llm_diagnostics as _diag

    big = (PLANTED_SECRET + " ").encode() * 200
    resp = _mock_response(200, {"choices": [{"message": {"content": "ok"}}]})
    resp.content = big
    resp.headers = {"Content-Length": str(len(big))}
    with (
        mock.patch.object(_llm, "MAX_RESPONSE_BYTES", 1024),
        mock.patch.object(_llm.requests, "post", return_value=resp),
        mock.patch.object(_llm, "_api_key", return_value="sk-real-key-12345678"),
    ):
        with _capture_model_events() as captured:
            with pytest.raises(RuntimeError) as excinfo:
                _llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
    assert "size cap" in str(excinfo.value)
    _assert_no_secret(str(excinfo.value))
    for event in captured:
        _assert_no_secret(json.dumps(event["payload"]))
    seen = set()
    stack = [excinfo.value]
    msgs = []
    while stack:
        c = stack.pop()
        if c is None or id(c) in seen:
            continue
        seen.add(id(c))
        msgs.append(str(c))
        stack.append(c.__cause__)
        stack.append(c.__context__)
    _assert_no_secret("\n".join(msgs))

    resp2 = _mock_response(200, {"message": {"content": "ok"}})
    resp2.content = big
    resp2.headers = {"Content-Length": str(len(big))}
    with (
        mock.patch.object(_llm, "MAX_RESPONSE_BYTES", 1024),
        mock.patch.object(_llm.requests, "post", return_value=resp2),
    ):
        with _capture_model_events() as captured:
            with pytest.raises(RuntimeError) as excinfo:
                _llm._ask_ollama([{"role": "user", "content": "hi"}])
    assert "size cap" in str(excinfo.value)
    _assert_no_secret(str(excinfo.value))

    resp3 = _mock_response(200, {"data": [{"id": "m"}]})
    resp3.content = big
    resp3.headers = {"Content-Length": str(len(big))}
    with (
        mock.patch.object(_diag, "MAX_RESPONSE_BYTES", 1024),
        mock.patch.object(_diag.requests, "get", return_value=resp3),
    ):
        result = _diag.probe_omniroute("http://gateway.test/v1", api_key="key")
    assert result["status"] != "ready"
    assert "size cap" in result["detail"]
    _assert_no_secret(json.dumps(result))

    resp4 = _mock_response(200, {"models": [{"name": "m"}]})
    resp4.content = big
    resp4.headers = {"Content-Length": str(len(big))}
    with (
        mock.patch.object(_diag, "MAX_RESPONSE_BYTES", 1024),
        mock.patch.object(_diag.requests, "get", return_value=resp4),
    ):
        result = _diag.probe_ollama("http://127.0.0.1:11434")
    assert result["status"] != "ready"
    assert "size cap" in result["detail"]
    _assert_no_secret(json.dumps(result))
