import contextvars
import os
import time
from collections.abc import Callable
from typing import Any

import requests

from core.redact import redact, redact_error_payload, redact_value, safe_error_message

from .config import (
    LLM_PROVIDER,
    OLLAMA_MODEL,
    OLLAMA_URL,
    OMNIROUTE_BASE_URL,
    OMNIROUTE_MODEL,
)

# Optional callback for model-call event emission
_model_event_callback: Callable[[dict], None] | None = None

# Context variable for current job_id
_current_job_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "job_id", default="unknown"
)

# Generous upper bound on provider JSON responses; guards against oversized payloads.
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


def set_model_event_callback(callback: Callable[[dict], None] | None) -> None:
    """Set a callback to receive model-call events for observability."""
    global _model_event_callback
    _model_event_callback = callback


def set_job_id(job_id: str) -> contextvars.Token:
    """Set the current job ID for model-call events."""
    return _current_job_id.set(job_id)


def reset_job_id(token: contextvars.Token) -> None:
    """Reset the current job ID."""
    _current_job_id.reset(token)


def _emit_model_event(
    provider: str,
    model: str,
    prompt_chars: int,
    response_chars: int,
    latency_ms: int,
    success: bool,
    error: Any = None,
) -> None:
    """Emit a model-call event if callback is registered."""
    if _model_event_callback:
        try:
            err_payload = None
            if error is not None:
                if isinstance(error, BaseException):
                    retryable = isinstance(
                        error, (requests.Timeout, requests.ConnectionError)
                    )
                    err_payload = redact_error_payload(
                        error,
                        provider=provider,
                        retryable=retryable,
                        correlation_id=_current_job_id.get(),
                    )
                elif isinstance(error, dict):
                    err_payload = redact_value(error)
                else:
                    err_payload = redact_error_payload(
                        RuntimeError(redact(error)),
                        provider=provider,
                        retryable=False,
                        correlation_id=_current_job_id.get(),
                    )
            _model_event_callback(
                {
                    "event_type": "model_call",
                    "job_id": _current_job_id.get(),
                    "payload": {
                        "provider": provider,
                        "model": model,
                        "prompt_chars": prompt_chars,
                        "response_chars": response_chars,
                        "latency_ms": latency_ms,
                        "success": success,
                        "error": err_payload,
                    },
                }
            )
        except Exception:  # noqa: BLE001, S110 -- provider fallback/telemetry-never-break
            pass  # Never let event emission break the main flow


_active_model = OMNIROUTE_MODEL


def _api_key():
    key = os.getenv("OMNIROUTE_API_KEY", "").strip()
    if not key:
        raise RuntimeError("OMNIROUTE_API_KEY is not set in this terminal.")
    return key


def _request_omniroute(operation, request):
    """Make an OmniRoute request with actionable, secret-safe errors."""
    pending_error = None
    try:
        response = request()
        response.raise_for_status()
        return response
    except requests.Timeout:
        pending_error = RuntimeError(
            f"OmniRoute {operation} timed out. Check gateway health "
            "and provider response time."
        )
    except requests.ConnectionError:
        pending_error = RuntimeError(
            f"OmniRoute {operation} failed: cannot connect to "
            f"{OMNIROUTE_BASE_URL}. Check that the gateway is running "
            "and OMNIROUTE_BASE_URL is correct."
        )
    except requests.HTTPError as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        status_text = f"HTTP {status}" if status is not None else "an HTTP error"
        pending_error = RuntimeError(
            f"OmniRoute {operation} failed with {status_text}. "
            "Check the API key, endpoint path, and gateway logs."
        )
    raise pending_error from None


def _error_summary(error):
    """Return concise diagnostic text without exposing response bodies."""
    if isinstance(error, RuntimeError):
        return _scrub(error)
    if isinstance(error, requests.Timeout):
        return "request timed out"
    if isinstance(error, requests.ConnectionError):
        return "connection failed; the service may be stopped or unreachable"
    if isinstance(error, requests.HTTPError):
        status = getattr(getattr(error, "response", None), "status_code", None)
        return f"HTTP {status}" if status is not None else "HTTP error"
    return type(error).__name__


def list_omniroute_models():
    response = _request_omniroute(
        "model discovery",
        lambda: requests.get(
            f"{OMNIROUTE_BASE_URL}/models",
            headers={"Authorization": f"Bearer {_api_key()}"},
            timeout=30,
        ),
    )
    data = response.json()
    return sorted(
        {
            item["id"]
            for item in data.get("data", [])
            if isinstance(item, dict) and item.get("id")
        }
    )


def get_active_model():
    return _active_model


def set_active_model(model_id):
    global _active_model
    model_id = model_id.strip()
    if not model_id:
        return False
    if model_id not in set(list_omniroute_models()):
        return False
    _active_model = model_id
    return True


def _response_size(response):
    headers = getattr(response, "headers", None)
    size = None
    if headers is not None and hasattr(headers, "get"):
        try:
            cl = headers.get("Content-Length")
            if cl is None:
                cl = headers.get("content-length")
            if cl is not None:
                size = int(cl)
        except (TypeError, ValueError, AttributeError):
            size = None
    if size is None:
        content = getattr(response, "content", None)
        if isinstance(content, (bytes, bytearray, str)):
            size = len(content)
        else:
            size = 0
    return size


def _ask_omniroute(messages, model):
    start = time.monotonic()
    prompt_chars = sum(len(m.get("content", "")) for m in messages)
    pending_error = None
    try:
        response = _request_omniroute(
            "chat completion",
            lambda: requests.post(
                f"{OMNIROUTE_BASE_URL}/chat/completions",
                headers={
                    "Authorization": f"Bearer {_api_key()}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "messages": messages,
                    "stream": False,
                    "max_tokens": 2048,
                },
                timeout=120,
            ),
        )
        _size = _response_size(response)
        if _size > MAX_RESPONSE_BYTES:
            raise RuntimeError(f"Provider response exceeded size cap ({_size} bytes)")
        data = response.json()
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("OmniRoute returned no completion choices.")

        content = (choices[0].get("message") or {}).get("content")
        if isinstance(content, str) and content.strip():
            answer = content.strip()
        elif isinstance(content, list):
            parts = [
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and part.get("type") == "text"
            ]
            answer = "\n".join(part for part in parts if part).strip()
            if not answer:
                raise RuntimeError("Selected model returned no text response.")
        else:
            raise RuntimeError("Selected model returned no text response.")

        latency_ms = int((time.monotonic() - start) * 1000)
        _emit_model_event(
            "omniroute", model, prompt_chars, len(answer), latency_ms, True
        )
        return answer
    except Exception as e:
        latency_ms = int((time.monotonic() - start) * 1000)
        err = redact_error_payload(
            e,
            provider="omniroute",
            retryable=isinstance(e, (requests.Timeout, requests.ConnectionError)),
            correlation_id=_current_job_id.get(),
        )
        _emit_model_event("omniroute", model, prompt_chars, 0, latency_ms, False, err)
        redacted_message, changed = safe_error_message(e)
        if changed:
            pending_error = RuntimeError(redacted_message)
        else:
            raise
    if pending_error is not None:
        raise pending_error from None


def _ask_ollama(messages, ollama_url=None, ollama_model=None):
    start = time.monotonic()
    prompt_chars = sum(len(m.get("content", "")) for m in messages)
    model = ollama_model or OLLAMA_MODEL
    url = (ollama_url or OLLAMA_URL).rstrip("/")
    if not url.endswith("/api/chat"):
        url += "/api/chat"
    pending_error = None
    try:
        response = requests.post(
            url,
            json={"model": model, "messages": messages, "stream": False},
            timeout=120,
        )
        response.raise_for_status()
        _size = _response_size(response)
        if _size > MAX_RESPONSE_BYTES:
            raise RuntimeError(f"Provider response exceeded size cap ({_size} bytes)")
        answer = ((response.json().get("message") or {}).get("content") or "").strip()
        if not answer:
            raise RuntimeError("Ollama returned no text response.")

        latency_ms = int((time.monotonic() - start) * 1000)
        _emit_model_event("ollama", model, prompt_chars, len(answer), latency_ms, True)
        return answer
    except Exception as e:
        latency_ms = int((time.monotonic() - start) * 1000)
        err = redact_error_payload(
            e,
            provider="ollama",
            retryable=isinstance(e, (requests.Timeout, requests.ConnectionError)),
            correlation_id=_current_job_id.get(),
        )
        _emit_model_event("ollama", model, prompt_chars, 0, latency_ms, False, err)
        redacted_message, changed = safe_error_message(e)
        if changed:
            pending_error = RuntimeError(redacted_message)
        else:
            raise
    if pending_error is not None:
        raise pending_error from None


_LAST_PROVIDER = {"provider": None, "model": None}


def _scrub(text):
    return redact(text)


def _attributed(provider, model, answer):
    _LAST_PROVIDER["provider"] = provider
    _LAST_PROVIDER["model"] = model
    return answer


def last_provider():
    """Provider/model that produced the most recent successful answer."""
    return dict(_LAST_PROVIDER)


def ask_messages(messages, ollama_url=None, ollama_model=None):
    if LLM_PROVIDER == "ollama":
        pending_error = None
        try:
            return _attributed(
                "ollama",
                ollama_model or OLLAMA_MODEL,
                _ask_ollama(messages, ollama_url, ollama_model),
            )
        except Exception as caught:
            redacted_message, changed = safe_error_message(caught)
            if changed:
                pending_error = RuntimeError(redacted_message)
            else:
                raise
        if pending_error is not None:
            raise pending_error from None
    pending_message = None
    try:
        _model = get_active_model()
        return _attributed("omniroute", _model, _ask_omniroute(messages, _model))
    except Exception as omni_error:  # noqa: BLE001 -- provider fallback/telemetry-never-break
        omni_summary = _error_summary(omni_error)
        try:
            return _attributed(
                "ollama",
                ollama_model or OLLAMA_MODEL,
                _ask_ollama(messages, ollama_url, ollama_model),
            )
        except Exception as ollama_error:  # noqa: BLE001 -- provider fallback/telemetry-never-break
            pending_message = (
                "Both OmniRoute and Ollama failed. "
                f"OmniRoute: {omni_summary}; "
                f"Ollama: {_error_summary(ollama_error)}"
            )
    raise RuntimeError(
        _scrub(pending_message or "Both OmniRoute and Ollama failed.")
    ) from None


def ask_ollama(prompt, system=None):
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    return ask_messages(messages)
